#!/usr/bin/env python3
"""
ShieldGuard AV - Educational Desktop Antivirus for Windows 10 & 11
100% Python standard library (zero extra pip packages needed).

Features:
- Full PC Scan (all drives), Quick Scan, and Custom File/Folder Scan
- Real-Time Download Guard (automatically watches Downloads + custom folders)
- Quarantine Zone (compresses + XOR-neutralizes files as read-only .sgq vault items)
- Multi-layer detection:
    * SHA-256 & MD5 hash signatures (EICAR standard test + custom user hashes)
    * Recursive ZIP archive scanning (up to 2 levels deep with zip-bomb limits)
    * Double-extension & Unicode Right-to-Left Override (RLO) trick detection
    * Spoofed PE executable detection (MZ/PE hidden inside .jpg/.pdf/.txt/etc.)
    * Heuristic script/binary scoring engine
- Protected OS path safety guard (alerts instead of deleting core Windows files)
- Restore, permanently delete, or inspect quarantined items
- Built-in Safe Demo Test button (100% harmless test file)

IMPORTANT NOTE:
ShieldGuard AV is a lightweight educational/prototype scanner. It is NOT a
replacement for Windows Defender or commercial antivirus software against real,
modern malware. When testing malware concepts in a VM, always use VM snapshots,
disconnect the network, and prefer safe test files like EICAR.
"""

import ctypes
import datetime
import hashlib
import io
import json
import math
import os
import platform
import queue
import re
import secrets
import shutil
import stat
import string
import subprocess
import sys
import threading
import time
import uuid
import zipfile
import zlib
from collections import Counter
from pathlib import Path

APP_NAME = "ShieldGuard AV"
APP_VERSION = "1.0.0"
IS_WINDOWS = os.name == "nt"

# ---------------------------------------------------------------------------
# Paths & Persistent Storage
# ---------------------------------------------------------------------------
def get_app_data_dir() -> Path:
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home())
        return Path(base) / "ShieldGuardAV"
    return Path.home() / ".shieldguard_av"


def get_self_path() -> Path:
    try:
        if getattr(sys, "frozen", False):
            return Path(sys.executable).resolve()
        return Path(__file__).resolve()
    except Exception:
        return Path(sys.argv[0]).resolve()


def get_default_downloads_dir() -> Path:
    if IS_WINDOWS:
        try:
            # Query actual Windows Downloads folder (works even if redirected to D:\Downloads)
            import winreg
            subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                val, _ = winreg.QueryValueEx(key, "{374DE290-123F-4565-9164-39C4925E467B}")
                p = Path(val)
                if p.exists():
                    return p
        except Exception:
            pass
    return Path.home() / "Downloads"


def get_all_drives() -> list[str]:
    if IS_WINDOWS:
        drives = []
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for i, letter in enumerate(string.ascii_uppercase):
                if bitmask & (1 << i):
                    root = f"{letter}:\\"
                    try:
                        drive_type = ctypes.windll.kernel32.GetDriveTypeW(root)
                        # 2=Removable, 3=Fixed, 4=Network, 6=RAMDisk (skip 0/1/5 empty CD)
                        if drive_type in (2, 3, 6) and os.path.exists(root):
                            drives.append(root)
                    except Exception:
                        if os.path.exists(root):
                            drives.append(root)
        except Exception:
            for letter in string.ascii_uppercase:
                root = f"{letter}:\\"
                if os.path.exists(root):
                    drives.append(root)
        return drives or ["C:\\"]
    return ["/"]


def get_quick_scan_paths() -> list[str]:
    candidates = [str(get_default_downloads_dir())]
    home = Path.home()
    for sub in ("Desktop", "Documents", "Pictures"):
        p = home / sub
        if p.exists():
            candidates.append(str(p))
    for env_var in ("TEMP", "TMP"):
        val = os.environ.get(env_var)
        if val and os.path.exists(val):
            candidates.append(val)
    if IS_WINDOWS:
        win_temp = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp"
        if win_temp.exists():
            candidates.append(str(win_temp))
        appdata = os.environ.get("APPDATA")
        if appdata:
            startup = Path(appdata) / r"Microsoft\Windows\Start Menu\Programs\Startup"
            if startup.exists():
                candidates.append(str(startup))
        pub = os.environ.get("PUBLIC")
        if pub and Path(pub).exists():
            candidates.append(pub)
    # Deduplicate while preserving order
    seen = set()
    unique = []
    for c in candidates:
        norm = os.path.normcase(os.path.abspath(c))
        if norm not in seen:
            seen.add(norm)
            unique.append(os.path.abspath(c))
    return unique


def is_protected_os_path(path_str: str) -> bool:
    """Prevent accidental auto-quarantine of critical Windows OS files."""
    if not IS_WINDOWS:
        return False
    norm = os.path.normcase(os.path.abspath(path_str))
    win_root = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    protected_prefixes = (
        os.path.join(win_root, "system32") + os.sep,
        os.path.join(win_root, "syswow64") + os.sep,
        os.path.join(win_root, "winsxs") + os.sep,
        os.path.join(win_root, "boot") + os.sep,
        os.path.join(win_root, "servicing") + os.sep,
        os.path.join(win_root, "drivers") + os.sep,
    )
    if norm.startswith(protected_prefixes):
        return True
    if "\\system volume information\\" in norm:
        return True
    base = os.path.basename(norm)
    if norm == os.path.join(win_root, "explorer.exe") or base in (
        "ntoskrnl.exe", "hal.dll", "csrss.exe", "lsass.exe",
        "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
    ):
        return True
    return False


def format_bytes(num_bytes: int) -> str:
    n = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024.0
    return f"{n:.2f} PB"


def safe_open_folder(path_str: str) -> bool:
    try:
        target = os.path.abspath(path_str)
        if not os.path.exists(target):
            return False
        if IS_WINDOWS:
            if os.path.isfile(target):
                subprocess.Popen(["explorer", "/select,", target])
            else:
                os.startfile(target)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", target if os.path.isdir(target) else os.path.dirname(target)])
        else:
            subprocess.Popen(["xdg-open", target if os.path.isdir(target) else os.path.dirname(target)])
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Built-in Threat Signatures (hashes only — zero raw malware code!)
# ---------------------------------------------------------------------------
# EICAR standard anti-malware test file hashes (never stored as raw string)
EICAR_SHA256_68 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_SHA256_69 = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267"

SAFE_DEMO_MARKER_BYTES = (
    b"SHIELDGUARD-SAFE-DEMO-TEST-MARKER-V1\n"
    b"This file is 100% harmless. It only tests ShieldGuard AV detection & quarantine.\n"
)
SAFE_DEMO_SHA256 = hashlib.sha256(SAFE_DEMO_MARKER_BYTES).hexdigest()

BUILTIN_SHA256_SIGNATURES = {
    EICAR_SHA256_68: ("Test.EICAR-Standard-AV-Test", "Critical"),
    EICAR_SHA256_69: ("Test.EICAR-Standard-AV-Test (LF)", "Critical"),
    SAFE_DEMO_SHA256: ("Test.ShieldGuard-Safe-Demo", "High"),
}

BUILTIN_MD5_SIGNATURES = {
    "44d88612fea8a8f36de82e1278abb02f": ("Test.EICAR-Standard-AV-Test", "Critical"),
    "69630e4574ec6798239b091cda43dca0": ("Test.EICAR-Standard-AV-Test (LF)", "Critical"),
    hashlib.md5(SAFE_DEMO_MARKER_BYTES).hexdigest(): ("Test.ShieldGuard-Safe-Demo", "High"),
}

# File extensions commonly abused for scripts, droppers, and double-extension tricks
EXEC_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".ps1", ".psm1", ".hta", ".wsf", ".wsh", ".com", ".pif", ".msi",
    ".lnk", ".cpl", ".reg", ".jar", ".dll",
}

DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".mp3", ".mp4",
    ".wav", ".avi", ".mkv", ".mov", ".csv", ".rtf", ".odt", ".zip", ".rar",
}

NON_EXEC_HEADER_CHECK = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".pdf",
    ".txt", ".csv", ".log", ".mp3", ".mp4", ".wav", ".avi", ".mkv",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf",
}

SCRIPT_TEXT_EXTENSIONS = {
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
    ".hta", ".wsf", ".wsh", ".reg", ".py", ".txt", ".scr",
}

TEMP_DOWNLOAD_EXTS = {
    ".crdownload", ".part", ".tmp", ".opdownload", ".partial", ".download",
}

BIDI_CHARS = {"\u202e", "\u202d", "\u202c", "\u202b", "\u202a", "\u2066", "\u2067", "\u2068", "\u2069"}

# Readable, transparent heuristic rules: (rule_name, score, description, compiled_regex_list, mode)
# mode="all": all regexes in list must match; mode="any": at least one must match
HEURISTIC_RULES = [
    (
        "Heuristic.DefenderTamper",
        60,
        "Attempts to disable or exclude Windows Defender protection",
        [re.compile(r"set-mppreference", re.I), re.compile(r"disablerealtimemonitoring", re.I)],
        "all",
    ),
    (
        "Heuristic.DefenderExclusion",
        50,
        "Adds stealth exclusions to Windows Defender",
        [re.compile(r"add-mppreference", re.I), re.compile(r"-exclusion(path|process|extension)", re.I)],
        "all",
    ),
    (
        "Heuristic.RansomwareBehavior.ShadowDelete",
        75,
        "Attempts to delete Windows Volume Shadow Copies (backup destruction)",
        [re.compile(r"vssadmin\s+delete\s+shadows", re.I)],
        "any",
    ),
    (
        "Heuristic.RansomwareBehavior.RecoveryDisable",
        70,
        "Attempts to disable Windows recovery or delete backups",
        [re.compile(r"(wbadmin\s+delete\s+(catalog|systemstatebackup)|bcdedit\s+.*recoveryenabled\s+no)", re.I)],
        "any",
    ),
    (
        "Heuristic.SuspiciousPowerShell",
        65,
        "Obfuscated PowerShell download/execution chain",
        [
            re.compile(r"(-enc\b|-encodedcommand\b|frombase64string)", re.I),
            re.compile(r"(-w\s+hidden|-windowstyle\s+hidden|\biex\b|invoke-expression|downloadstring)", re.I),
        ],
        "all",
    ),
    (
        "Heuristic.LOLBinDownloader",
        55,
        "Uses Windows system utility to fetch remote payloads",
        [re.compile(r"(certutil\s+.*-urlcache|bitsadmin\s+.*\/transfer|mshta\s+https?:|regsvr32\s+.*\/i:https?:)", re.I)],
        "any",
    ),
    (
        "Heuristic.ScriptDropper",
        60,
        "Script combines WScript execution with HTTP/stream file drop",
        [
            re.compile(r"wscript\.shell", re.I),
            re.compile(r"(xmlhttp|adodb\.stream|downloadfile|savetofile)", re.I),
        ],
        "all",
    ),
    (
        "Heuristic.DestructiveCommand",
        80,
        "Contains destructive system wipe or format command",
        [re.compile(r"(del\s+\/f\s+\/s\s+\/q\s+c:\\|rmdir\s+\/s\s+\/q\s+c:\\|rd\s+\/s\s+\/q\s+c:\\|format\s+c:\s*\/)", re.I)],
        "any",
    ),
    (
        "Heuristic.BatchForkBomb",
        75,
        "Contains self-replicating process flood (fork bomb)",
        [re.compile(r"%0\s*\|\s*%0")],
        "any",
    ),
    (
        "Heuristic.CredentialStealerIndicator",
        70,
        "References browser/token stores together with webhook exfiltration",
        [
            re.compile(r"(discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot)", re.I),
            re.compile(r"(login data|local storage\\leveldb|getasynckeystate|cryptunprotectdata)", re.I),
        ],
        "all",
    ),
    (
        "Heuristic.PersistenceRunKey",
        30,
        "Modifies Windows startup Run registry key",
        [re.compile(r"currentversion\\run\b", re.I), re.compile(r"(appdata|temp|programdata|users\\public)", re.I)],
        "all",
    ),
]


# ---------------------------------------------------------------------------
# Configuration Manager
# ---------------------------------------------------------------------------
class ConfigManager:
    DEFAULT_CONFIG = {
        "sensitivity": "Standard",  # Standard (70), Strict (50), Aggressive (35)
        "scan_archives": True,
        "skip_large_files": False,  # False = scan EVERY file as requested
        "large_file_limit_mb": 500,
        "auto_quarantine": True,
        "download_guard_enabled": True,
        "watch_folders": [],
        "allowlist": [],
        "custom_hashes": {},  # hash_lower -> threat_name
        "stats": {
            "total_files_scanned": 0,
            "total_threats_found": 0,
            "last_scan_time": "Never",
        },
    }

    def __init__(self, app_dir: Path):
        self.app_dir = app_dir
        self.app_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = app_dir / "config.json"
        self.lock = threading.Lock()
        self.data = self._load()
        if not self.data.get("watch_folders"):
            dl = str(get_default_downloads_dir())
            self.data["watch_folders"] = [dl]
            self.save()

    def _load(self) -> dict:
        cfg = json.loads(json.dumps(self.DEFAULT_CONFIG))
        if self.config_path.exists():
            try:
                loaded = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    for k, v in loaded.items():
                        if k == "stats" and isinstance(v, dict):
                            cfg["stats"].update(v)
                        else:
                            cfg[k] = v
            except Exception:
                pass
        return cfg

    def save(self):
        with self.lock:
            try:
                tmp = self.config_path.with_suffix(".tmp")
                tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
                tmp.replace(self.config_path)
            except Exception:
                pass

    def get(self, key, default=None):
        with self.lock:
            return self.data.get(key, default)

    def set(self, key, value):
        with self.lock:
            self.data[key] = value
        self.save()

    def threshold(self) -> int:
        sens = self.get("sensitivity", "Standard")
        return {"Standard": 70, "Strict": 50, "Aggressive": 35}.get(sens, 70)

    def add_scan_stats(self, files_count: int, threats_count: int, mark_last_scan: bool = False):
        with self.lock:
            st = self.data.setdefault("stats", {})
            st["total_files_scanned"] = int(st.get("total_files_scanned", 0)) + files_count
            st["total_threats_found"] = int(st.get("total_threats_found", 0)) + threats_count
            if mark_last_scan:
                st["last_scan_time"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.save()


# ---------------------------------------------------------------------------
# Quarantine Vault (Neutralizes files completely via zlib + XOR + read-only)
# ---------------------------------------------------------------------------
class QuarantineManager:
    MAGIC = b"SGQV1\x00"

    def __init__(self, app_dir: Path):
        self.vault_dir = app_dir / "Quarantine"
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.vault_dir / "quarantine_index.json"
        self.lock = threading.Lock()
        self.entries = self._load_index()

    def _load_index(self) -> list[dict]:
        if self.index_path.exists():
            try:
                data = json.loads(self.index_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    return data
            except Exception:
                pass
        return []

    def _save_index(self):
        try:
            tmp = self.index_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.entries, indent=2), encoding="utf-8")
            tmp.replace(self.index_path)
        except Exception:
            pass

    @staticmethod
    def _xor_bytes(data: bytes, key: bytes) -> bytes:
        if not data:
            return b""
        key_len = len(key)
        # Fast repeating-key XOR using Python big int or bytearray chunking
        repeats = (len(data) + key_len - 1) // key_len
        full_key = (key * repeats)[:len(data)]
        return (int.from_bytes(data, "big") ^ int.from_bytes(full_key, "big")).to_bytes(len(data), "big")

    def quarantine_file(self, file_path: str, threat_name: str, risk: str, reason: str, sha256_hex: str) -> tuple[bool, str]:
        src = Path(file_path)
        if not src.exists() or not src.is_file():
            return False, "File no longer exists."
        if is_protected_os_path(str(src)):
            return False, "Protected Windows OS file — Alert Only (not auto-quarantined)."

        entry_id = uuid.uuid4().hex[:12]
        vault_file = self.vault_dir / f"{entry_id}.sgq"
        key = secrets.token_bytes(32)
        orig_size = 0

        try:
            # Make writable in case source has read-only flag
            try:
                os.chmod(src, stat.S_IWRITE | stat.S_IREAD)
            except Exception:
                pass

            orig_size = src.stat().st_size
            # Stream-neutralize in 2 MB chunks so even huge files stay low-RAM
            with open(src, "rb") as fin, open(vault_file, "wb") as fout:
                fout.write(self.MAGIC)
                fout.write(key)
                compressor = zlib.compressobj(level=6)
                while True:
                    chunk = fin.read(2 * 1024 * 1024)
                    if not chunk:
                        break
                    comp = compressor.compress(chunk)
                    if comp:
                        enc = self._xor_bytes(comp, key)
                        fout.write(len(enc).to_bytes(4, "big"))
                        fout.write(enc)
                tail = compressor.flush()
                if tail:
                    enc = self._xor_bytes(tail, key)
                    fout.write(len(enc).to_bytes(4, "big"))
                    fout.write(enc)

            # Lock vault file as read-only so it cannot be tampered with easily
            try:
                os.chmod(vault_file, stat.S_IREAD)
            except Exception:
                pass

            # Remove original file from its active location
            src.unlink()

            entry = {
                "id": entry_id,
                "original_name": src.name,
                "original_path": str(src.resolve()),
                "vault_file": vault_file.name,
                "threat_name": threat_name,
                "risk": risk,
                "reason": reason,
                "sha256": sha256_hex,
                "size": orig_size,
                "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            with self.lock:
                self.entries.append(entry)
                self._save_index()
            return True, f"Neutralized & moved to Quarantine ({vault_file.name})."
        except Exception as e:
            # Cleanup partial vault file if something failed
            if vault_file.exists():
                try:
                    os.chmod(vault_file, stat.S_IWRITE | stat.S_IREAD)
                    vault_file.unlink()
                except Exception:
                    pass
            return False, f"Quarantine failed: {e}"

    def restore_entry(self, entry_id: str, dest_dir: str | None = None) -> tuple[bool, str]:
        with self.lock:
            entry = next((e for e in self.entries if e["id"] == entry_id), None)
        if not entry:
            return False, "Quarantine entry not found."

        vault_file = self.vault_dir / entry["vault_file"]
        if not vault_file.exists():
            return False, "Vault data file is missing."

        target = Path(dest_dir) / entry["original_name"] if dest_dir else Path(entry["original_path"])
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                stem, suf = target.stem, target.suffix
                target = target.with_name(f"{stem}_restored_{entry_id[:4]}{suf}")

            with open(vault_file, "rb") as fin, open(target, "wb") as fout:
                magic = fin.read(len(self.MAGIC))
                if magic != self.MAGIC:
                    return False, "Invalid vault file format."
                key = fin.read(32)
                decompressor = zlib.decompressobj()
                while True:
                    len_bytes = fin.read(4)
                    if not len_bytes:
                        break
                    block_len = int.from_bytes(len_bytes, "big")
                    enc = fin.read(block_len)
                    if len(enc) != block_len:
                        return False, "Corrupted vault block."
                    comp = self._xor_bytes(enc, key)
                    fout.write(decompressor.decompress(comp))
                fout.write(decompressor.flush())

            # Remove vault file safely
            try:
                os.chmod(vault_file, stat.S_IWRITE | stat.S_IREAD)
                vault_file.unlink()
            except Exception:
                pass

            with self.lock:
                self.entries = [e for e in self.entries if e["id"] != entry_id]
                self._save_index()
            return True, f"Restored to: {target}"
        except Exception as e:
            return False, f"Restore failed: {e}"

    def delete_entry(self, entry_id: str) -> tuple[bool, str]:
        with self.lock:
            entry = next((e for e in self.entries if e["id"] == entry_id), None)
        if not entry:
            return False, "Entry not found."
        vault_file = self.vault_dir / entry["vault_file"]
        try:
            if vault_file.exists():
                os.chmod(vault_file, stat.S_IWRITE | stat.S_IREAD)
                # Overwrite small/medium header bytes before unlinking
                try:
                    sz = vault_file.stat().st_size
                    with open(vault_file, "r+b") as f:
                        f.write(b"\x00" * min(sz, 65536))
                except Exception:
                    pass
                vault_file.unlink()
            with self.lock:
                self.entries = [e for e in self.entries if e["id"] != entry_id]
                self._save_index()
            return True, f"Permanently deleted {entry['original_name']}."
        except Exception as e:
            return False, f"Delete failed: {e}"

    def delete_all(self) -> int:
        with self.lock:
            ids = [e["id"] for e in self.entries]
        deleted = 0
        for eid in ids:
            ok, _ = self.delete_entry(eid)
            if ok:
                deleted += 1
        return deleted

    def list_entries(self) -> list[dict]:
        with self.lock:
            return list(self.entries)


# ---------------------------------------------------------------------------
# Multi-layer Detection Engine
# ---------------------------------------------------------------------------
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_pe_executable(header_bytes: bytes) -> bool:
    if len(header_bytes) < 64 or header_bytes[:2] != b"MZ":
        return False
    pe_offset = int.from_bytes(header_bytes[0x3C:0x40], "little")
    if pe_offset <= 0 or pe_offset + 4 > len(header_bytes):
        return False
    return header_bytes[pe_offset:pe_offset + 4] == b"PE\x00\x00"


class ScanResult:
    def __init__(self, path: str, sha256: str, size: int, is_threat: bool,
                 threat_name: str = "", risk: str = "Clean", score: int = 0,
                 reason: str = "", protected_os: bool = False):
        self.path = path
        self.sha256 = sha256
        self.size = size
        self.is_threat = is_threat
        self.threat_name = threat_name
        self.risk = risk
        self.score = score
        self.reason = reason
        self.protected_os = protected_os
        self.action = "None"


class ScanEngine:
    MAX_ARCHIVE_DEPTH = 2
    MAX_ARCHIVE_MEMBERS = 200
    MAX_MEMBER_SIZE = 20 * 1024 * 1024       # 20 MB per file inside zip
    MAX_ARCHIVE_TOTAL_READ = 50 * 1024 * 1024  # 50 MB total zip-bomb cap

    def __init__(self, config: ConfigManager, app_dir: Path):
        self.config = config
        self.app_dir_norm = os.path.normcase(os.path.abspath(str(app_dir)))
        self.self_path_norm = os.path.normcase(os.path.abspath(str(get_self_path())))

    def is_excluded(self, path_str: str) -> bool:
        norm = os.path.normcase(os.path.abspath(path_str))
        if norm == self.self_path_norm:
            return True
        if norm == self.app_dir_norm or norm.startswith(self.app_dir_norm + os.sep):
            return True
        for allowed in self.config.get("allowlist", []):
            anorm = os.path.normcase(os.path.abspath(allowed))
            if norm == anorm or norm.startswith(anorm + os.sep):
                return True
        return False

    def _lookup_hash(self, sha256_hex: str, md5_hex: str) -> tuple[str, str] | None:
        if sha256_hex in BUILTIN_SHA256_SIGNATURES:
            return BUILTIN_SHA256_SIGNATURES[sha256_hex]
        if md5_hex in BUILTIN_MD5_SIGNATURES:
            return BUILTIN_MD5_SIGNATURES[md5_hex]
        custom = self.config.get("custom_hashes", {})
        if sha256_hex in custom:
            return (custom[sha256_hex] or "Custom.HashMatch", "Critical")
        if md5_hex in custom:
            return (custom[md5_hex] or "Custom.HashMatch", "Critical")
        return None

    def _analyze_bytes_and_name(self, filename: str, full_path: str, head_bytes: bytes,
                                total_size: int, sha256_hex: str, md5_hex: str) -> tuple[bool, str, str, int, list[str]]:
        # 1. Hash match (always critical)
        hit = self._lookup_hash(sha256_hex, md5_hex)
        if hit:
            return True, hit[0], hit[1], 100, [f"Known signature hash match ({sha256_hex[:12]}...)"]

        # EICAR trailing-whitespace variant check (68..128 bytes starting with EICAR 68B)
        if 68 <= total_size <= 128 and len(head_bytes) >= 68:
            prefix_hash = hashlib.sha256(head_bytes[:68]).hexdigest()
            if prefix_hash == EICAR_SHA256_68 and head_bytes[68:].strip() == b"":
                return True, "Test.EICAR-Standard-AV-Test (Variant)", "Critical", 100, [
                    "Matches standard EICAR antivirus test file prefix"
                ]

        score = 0
        reasons = []
        top_threat = ""

        # 2. Right-to-Left Override Unicode trick
        if any(ch in filename for ch in BIDI_CHARS):
            score += 80
            reasons.append("Filename contains hidden Unicode BiDi/RLO spoofing character")
            top_threat = top_threat or "Suspicious.FilenameSpoof.RLO"

        # 3. Double extension trick (e.g., invoice.pdf.exe)
        lower_name = filename.lower()
        parts = lower_name.split(".")
        if len(parts) >= 3:
            last_ext = "." + parts[-1]
            prev_ext = "." + parts[-2]
            if last_ext in EXEC_EXTENSIONS and prev_ext in DECOY_EXTENSIONS:
                score += 75
                reasons.append(f"Suspicious double extension ({prev_ext}{last_ext})")
                top_threat = top_threat or "Suspicious.DoubleExtension"
        ext = os.path.splitext(lower_name)[1]

        # 4. Spoofed PE executable disguised as non-executable (e.g., .jpg/.pdf/.txt with MZ/PE)
        if ext in NON_EXEC_HEADER_CHECK and is_pe_executable(head_bytes):
            score += 85
            reasons.append(f"Real Windows PE executable disguised as '{ext}'")
            top_threat = top_threat or "Heuristic.SpoofedExecutable"

        # 5. Heuristic text/script rules
        if ext in SCRIPT_TEXT_EXTENSIONS or is_pe_executable(head_bytes):
            try:
                text = head_bytes.decode("latin-1", errors="ignore")
                # Also handle UTF-16LE strings commonly embedded in Windows scripts/PEs
                if b"\x00" in head_bytes[:4096]:
                    text += "\n" + head_bytes.decode("utf-16le", errors="ignore")
            except Exception:
                text = ""

            if text:
                for rule_name, rule_score, desc, regex_list, mode in HEURISTIC_RULES:
                    if mode == "all":
                        matched = all(r.search(text) for r in regex_list)
                    else:
                        matched = any(r.search(text) for r in regex_list)
                    if matched:
                        score += rule_score
                        reasons.append(desc)
                        if not top_threat:
                            top_threat = rule_name

        # 6. Mild entropy bonus for packed tiny executables in high-risk folders
        if ext in (".exe", ".scr", ".dll", ".com") and 2048 <= total_size <= 2 * 1024 * 1024:
            lp = full_path.lower()
            in_risky_dir = any(tok in lp for tok in ("\\downloads\\", "\\temp\\", "\\public\\", "/downloads/", "/tmp/"))
            if in_risky_dir and head_bytes:
                ent = shannon_entropy(head_bytes[:262144])
                if ent > 7.35:
                    score += 20
                    reasons.append(f"High entropy ({ent:.2f}) packed executable in temporary/download folder")
                    if not top_threat:
                        top_threat = "Heuristic.PackedExecutable"

        threshold = self.config.threshold()
        if score >= threshold:
            risk = "Critical" if score >= 95 else ("High" if score >= 70 else "Medium")
            return True, top_threat or "Heuristic.SuspiciousFile", risk, score, reasons
        return False, "", "Clean", score, reasons

    def _scan_zip_bytes(self, zip_bytes: bytes, virtual_path: str, depth: int, total_budget: list[int]):
        if depth > self.MAX_ARCHIVE_DEPTH:
            return None
        try:
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                infos = zf.infolist()[:self.MAX_ARCHIVE_MEMBERS]
                for info in infos:
                    if info.is_dir():
                        continue
                    if info.flag_bits & 0x1:  # encrypted zip member
                        continue
                    if info.file_size > self.MAX_MEMBER_SIZE:
                        continue
                    if total_budget[0] + info.file_size > self.MAX_ARCHIVE_TOTAL_READ:
                        break
                    try:
                        data = zf.read(info.filename)
                    except (RuntimeError, zipfile.BadZipFile, zlib.error, OSError):
                        continue
                    total_budget[0] += len(data)
                    m_sha = hashlib.sha256(data).hexdigest()
                    m_md5 = hashlib.md5(data).hexdigest()
                    m_name = os.path.basename(info.filename)
                    m_path = f"{virtual_path}::{info.filename}"

                    is_t, t_name, risk, score, reasons = self._analyze_bytes_and_name(
                        m_name, m_path, data[:2 * 1024 * 1024], len(data), m_sha, m_md5
                    )
                    if is_t:
                        return (t_name + " [Inside ZIP]", risk, score, f"Archive member '{info.filename}': " + "; ".join(reasons))

                    if info.filename.lower().endswith(".zip") and depth < self.MAX_ARCHIVE_DEPTH:
                        nested = self._scan_zip_bytes(data, m_path, depth + 1, total_budget)
                        if nested:
                            return nested
        except (zipfile.BadZipFile, zlib.error, OSError, ValueError):
            return None
        return None

    def scan_file(self, file_path: str) -> ScanResult | None:
        if self.is_excluded(file_path):
            return None
        try:
            st = os.stat(file_path)
            if not stat.S_ISREG(st.st_mode):
                return None
            file_size = st.st_size
        except OSError:
            return None

        if self.config.get("skip_large_files", False):
            limit_bytes = int(self.config.get("large_file_limit_mb", 500)) * 1024 * 1024
            if file_size > limit_bytes:
                return ScanResult(file_path, "", file_size, False)

        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        head_buf = bytearray()
        max_head = 2 * 1024 * 1024  # 2 MB for heuristics/header checks

        try:
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    sha256.update(chunk)
                    md5.update(chunk)
                    if len(head_buf) < max_head:
                        need = max_head - len(head_buf)
                        head_buf.extend(chunk[:need])
        except OSError:
            return None

        sha_hex = sha256.hexdigest()
        md5_hex = md5.hexdigest()
        head_bytes = bytes(head_buf)
        filename = os.path.basename(file_path)

        is_t, t_name, risk, score, reasons = self._analyze_bytes_and_name(
            filename, file_path, head_bytes, file_size, sha_hex, md5_hex
        )

        # Scan inside ZIP archives if clean so far
        if not is_t and self.config.get("scan_archives", True):
            if filename.lower().endswith(".zip") and file_size <= self.MAX_ARCHIVE_TOTAL_READ:
                try:
                    with open(file_path, "rb") as zf_in:
                        zdata = zf_in.read()
                    hit = self._scan_zip_bytes(zdata, file_path, 1, [0])
                    if hit:
                        is_t = True
                        t_name, risk, score, reason_str = hit
                        reasons = [reason_str]
                except OSError:
                    pass

        return ScanResult(
            path=file_path,
            sha256=sha_hex,
            size=file_size,
            is_threat=is_t,
            threat_name=t_name,
            risk=risk,
            score=score,
            reason="; ".join(reasons),
            protected_os=is_protected_os_path(file_path),
        )


# ---------------------------------------------------------------------------
# Background Real-Time Download Guard
# ---------------------------------------------------------------------------
class DownloadGuard(threading.Thread):
    def __init__(self, engine: ScanEngine, quarantine: QuarantineManager,
                 config: ConfigManager, ui_queue: queue.Queue):
        super().__init__(daemon=True)
        self.engine = engine
        self.quarantine = quarantine
        self.config = config
        self.ui_queue = ui_queue
        self.stop_event = threading.Event()
        self.seen_files: dict[str, tuple[int, int]] = {}  # norm_path -> (size, mtime_ns)
        self.pending: dict[str, tuple[int, int, float]] = {}  # wait until stable
        self._baseline_done = False

    def _collect_current(self) -> dict[str, tuple[str, int, int]]:
        found = {}
        for folder in list(self.config.get("watch_folders", [])):
            if not folder or not os.path.isdir(folder):
                continue
            try:
                with os.scandir(folder) as it:
                    for entry in it:
                        try:
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            ext = os.path.splitext(entry.name)[1].lower()
                            if ext in TEMP_DOWNLOAD_EXTS:
                                continue
                            st = entry.stat(follow_symlinks=False)
                            norm = os.path.normcase(os.path.abspath(entry.path))
                            found[norm] = (entry.path, st.st_size, st.st_mtime_ns)
                        except OSError:
                            continue
            except OSError:
                continue
        return found

    def reset_baseline(self):
        self._baseline_done = False
        self.seen_files.clear()
        self.pending.clear()

    def run(self):
        while not self.stop_event.is_set():
            if not self.config.get("download_guard_enabled", True):
                time.sleep(0.8)
                continue

            current = self._collect_current()
            if not self._baseline_done:
                for norm, (_, sz, mt) in current.items():
                    self.seen_files[norm] = (sz, mt)
                self._baseline_done = True
                time.sleep(0.8)
                continue

            # Clean out deleted files from tracking
            for norm in list(self.seen_files.keys()):
                if norm not in current:
                    self.seen_files.pop(norm, None)
            for norm in list(self.pending.keys()):
                if norm not in current:
                    self.pending.pop(norm, None)

            now = time.monotonic()
            for norm, (real_path, sz, mt) in current.items():
                if self.seen_files.get(norm) == (sz, mt):
                    continue

                if self.engine.is_excluded(real_path):
                    self.seen_files[norm] = (sz, mt)
                    continue

                # Ensure file finished writing (stable size/mtime for >= 0.7s)
                prev = self.pending.get(norm)
                if prev is None or prev[0] != sz or prev[1] != mt:
                    self.pending[norm] = (sz, mt, now)
                    continue
                if now - prev[2] < 0.7:
                    continue

                # Ready to scan!
                self.pending.pop(norm, None)
                result = self.engine.scan_file(real_path)
                if result is None:
                    # Possibly still locked by browser; retry next cycle
                    continue

                self.seen_files[norm] = (sz, mt)
                self.config.add_scan_stats(1, 1 if result.is_threat else 0)

                if result.is_threat:
                    if self.config.get("auto_quarantine", True) and not result.protected_os:
                        ok, msg = self.quarantine.quarantine_file(
                            result.path, result.threat_name, result.risk, result.reason, result.sha256
                        )
                        result.action = "Quarantined" if ok else f"Failed ({msg})"
                    elif result.protected_os:
                        result.action = "Alert Only (OS File)"
                    else:
                        result.action = "Detected (Not Quarantined)"
                    self.ui_queue.put(("dg_threat", result))
                else:
                    self.ui_queue.put(("dg_clean", result))

            time.sleep(0.8)


# ---------------------------------------------------------------------------
# Background File Scanner Worker
# ---------------------------------------------------------------------------
class ScanWorker(threading.Thread):
    def __init__(self, targets: list[str], engine: ScanEngine, quarantine: QuarantineManager,
                 config: ConfigManager, ui_queue: queue.Queue, mode_name: str):
        super().__init__(daemon=True)
        self.targets = targets
        self.engine = engine
        self.quarantine = quarantine
        self.config = config
        self.ui_queue = ui_queue
        self.mode_name = mode_name
        self.stop_event = threading.Event()
        self.pause_event = threading.Event()
        self.pause_event.set()  # set = running

    def _iter_files(self):
        for target in self.targets:
            if self.stop_event.is_set():
                return
            if os.path.isfile(target):
                yield target
            elif os.path.isdir(target):
                for root, dirs, files in os.walk(target, topdown=True, followlinks=False):
                    if self.stop_event.is_set():
                        return
                    # Prune excluded folders early so Full Scan stays fast
                    pruned = []
                    for d in dirs:
                        full_d = os.path.join(root, d)
                        if not self.engine.is_excluded(full_d):
                            pruned.append(d)
                    dirs[:] = pruned
                    for fname in files:
                        if self.stop_event.is_set():
                            return
                        yield os.path.join(root, fname)

    def run(self):
        start_t = time.monotonic()
        scanned = 0
        threats = 0
        quarantined = 0
        total_bytes = 0
        skipped = 0
        last_ui_push = 0.0

        self.ui_queue.put(("scan_started", self.mode_name))

        for path in self._iter_files():
            if self.stop_event.is_set():
                break
            while not self.pause_event.is_set():
                if self.stop_event.is_set():
                    break
                time.sleep(0.15)
            if self.stop_event.is_set():
                break

            res = self.engine.scan_file(path)
            if res is None:
                skipped += 1
            else:
                scanned += 1
                total_bytes += res.size
                if res.is_threat:
                    threats += 1
                    if self.config.get("auto_quarantine", True) and not res.protected_os:
                        ok, msg = self.quarantine.quarantine_file(
                            res.path, res.threat_name, res.risk, res.reason, res.sha256
                        )
                        if ok:
                            quarantined += 1
                            res.action = "Quarantined"
                        else:
                            res.action = f"Alert ({msg})"
                    elif res.protected_os:
                        res.action = "Alert Only (OS File)"
                    else:
                        res.action = "Detected"
                    self.ui_queue.put(("scan_threat", res))

            now = time.monotonic()
            if now - last_ui_push >= 0.08:
                elapsed = max(0.01, now - start_t)
                self.ui_queue.put(("scan_progress", {
                    "current": path,
                    "scanned": scanned,
                    "threats": threats,
                    "quarantined": quarantined,
                    "bytes": total_bytes,
                    "skipped": skipped,
                    "elapsed": elapsed,
                    "rate": scanned / elapsed,
                }))
                last_ui_push = now

        elapsed = max(0.01, time.monotonic() - start_t)
        self.config.add_scan_stats(scanned, threats, mark_last_scan=True)
        self.ui_queue.put(("scan_finished", {
            "mode": self.mode_name,
            "stopped": self.stop_event.is_set(),
            "scanned": scanned,
            "threats": threats,
            "quarantined": quarantined,
            "bytes": total_bytes,
            "skipped": skipped,
            "elapsed": elapsed,
            "rate": scanned / elapsed,
        }))


# ---------------------------------------------------------------------------
# Modern Dark-Mode Tkinter GUI
# ---------------------------------------------------------------------------
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

BG_DARK = "#0d1117"
BG_SIDEBAR = "#0b0f14"
BG_CARD = "#161b22"
BG_CARD_ALT = "#1c232d"
BORDER = "#2a323f"
TEXT_PRIMARY = "#f0f6fc"
TEXT_MUTED = "#8b949e"
ACCENT = "#38bdf8"
ACCENT_BTN = "#1f6feb"
ACCENT_BTN_HOVER = "#2c7ef2"
GREEN = "#22c55e"
AMBER = "#f59e0b"
RED = "#ef4444"


class ShieldGuardApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"{APP_NAME} v{APP_VERSION} — Windows 10/11 Security Suite")
        self.root.geometry("1120x710")
        self.root.minsize(980, 620)
        self.root.configure(bg=BG_DARK)

        # Try setting window icon if present next to script/exe
        self._load_icon()

        # Core modules
        self.app_dir = get_app_data_dir()
        self.config = ConfigManager(self.app_dir)
        self.quarantine = QuarantineManager(self.app_dir)
        self.engine = ScanEngine(self.config, self.app_dir)
        self.ui_queue: queue.Queue = queue.Queue()
        self.scan_worker: ScanWorker | None = None
        self.scan_results: list[ScanResult] = []
        self.dg_events: list[str] = []
        self.activity_lines: list[tuple[str, str]] = []

        self._setup_styles()
        self._build_layout()
        self._center_window()

        # Start real-time Download Guard
        self.guard = DownloadGuard(self.engine, self.quarantine, self.config, self.ui_queue)
        self.guard.start()

        self.add_activity("ShieldGuard AV started. Download Guard is active.", GREEN)
        self.refresh_dashboard()
        self.refresh_quarantine_table()
        self.refresh_settings_lists()

        self.root.after(100, self._poll_queue)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _load_icon(self):
        try:
            base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
            ico = base / "shieldguard.ico"
            if IS_WINDOWS and ico.exists():
                self.root.iconbitmap(str(ico))
        except Exception:
            pass

    def _center_window(self):
        self.root.update_idletasks()
        w, h = 1120, 710
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.root.geometry(f"{w}x{h}+{x}+{y}")

    def _setup_styles(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        style.configure("TFrame", background=BG_DARK)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("TLabel", background=BG_DARK, foreground=TEXT_PRIMARY, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=BG_CARD, foreground=TEXT_PRIMARY, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=BG_CARD, foreground=TEXT_MUTED, font=("Segoe UI", 9))

        style.configure(
            "Treeview",
            background=BG_CARD,
            fieldbackground=BG_CARD,
            foreground=TEXT_PRIMARY,
            borderwidth=0,
            rowheight=28,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=BG_CARD_ALT,
            foreground=ACCENT,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        style.map("Treeview", background=[("selected", "#1f3a5f")], foreground=[("selected", "#ffffff")])
        style.configure(
            "Green.Horizontal.TProgressbar",
            troughcolor=BG_CARD_ALT,
            background=ACCENT,
            bordercolor=BORDER,
            lightcolor=ACCENT,
            darkcolor=ACCENT,
            thickness=14,
        )
        style.configure(
            "TCombobox",
            fieldbackground=BG_CARD_ALT,
            background=BG_CARD_ALT,
            foreground=TEXT_PRIMARY,
            arrowcolor=ACCENT,
        )

    def _make_btn(self, parent, text, cmd, bg=ACCENT_BTN, fg="#ffffff", width=None, padx=14, pady=8, font_size=10, bold=True):
        btn = tk.Button(
            parent,
            text=text,
            command=cmd,
            bg=bg,
            fg=fg,
            activebackground=ACCENT_BTN_HOVER if bg == ACCENT_BTN else BG_CARD_ALT,
            activeforeground="#ffffff",
            relief="flat",
            bd=0,
            padx=padx,
            pady=pady,
            cursor="hand2",
            font=("Segoe UI", font_size, "bold" if bold else "normal"),
        )
        if width:
            btn.configure(width=width)
        return btn

    def _build_layout(self):
        # Sidebar
        self.sidebar = tk.Frame(self.root, bg=BG_SIDEBAR, width=230)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        # Logo area
        logo_frame = tk.Frame(self.sidebar, bg=BG_SIDEBAR)
        logo_frame.pack(fill="x", pady=(20, 16), padx=16)

        canvas = tk.Canvas(logo_frame, width=44, height=44, bg=BG_SIDEBAR, highlightthickness=0)
        canvas.pack(side="left")
        canvas.create_polygon(22, 3, 40, 10, 38, 27, 22, 41, 6, 27, 4, 10,
                              fill="#0ea5e9", outline="#38bdf8", width=1.5)
        canvas.create_polygon(22, 8, 35, 13, 33, 25, 22, 36, 11, 25, 9, 13,
                              fill=BG_DARK, outline="")
        canvas.create_line(15, 22, 20, 27, 30, 16, fill=GREEN, width=3.5, capstyle="round", joinstyle="round")

        title_box = tk.Frame(logo_frame, bg=BG_SIDEBAR)
        title_box.pack(side="left", padx=(10, 0))
        tk.Label(title_box, text="ShieldGuard", bg=BG_SIDEBAR, fg=TEXT_PRIMARY, font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(title_box, text="ANTIVIRUS v1.0", bg=BG_SIDEBAR, fg=ACCENT, font=("Segoe UI", 8, "bold")).pack(anchor="w")

        tk.Frame(self.sidebar, bg=BORDER, height=1).pack(fill="x", padx=16, pady=(0, 12))

        # Nav buttons
        self.nav_buttons = {}
        nav_items = [
            ("dashboard", "  Dashboard"),
            ("scanner", "  Scan PC"),
            ("guard", "  Download Guard"),
            ("quarantine", "  Quarantine Zone"),
            ("settings", "  Signatures & Settings"),
            ("about", "  VM Test Guide"),
        ]
        for key, label in nav_items:
            b = tk.Button(
                self.sidebar,
                text=label,
                anchor="w",
                command=lambda k=key: self.show_page(k),
                bg=BG_SIDEBAR,
                fg=TEXT_MUTED,
                activebackground=BG_CARD,
                activeforeground=TEXT_PRIMARY,
                relief="flat",
                bd=0,
                padx=20,
                pady=11,
                cursor="hand2",
                font=("Segoe UI", 10, "bold"),
            )
            b.pack(fill="x", padx=8, pady=2)
            self.nav_buttons[key] = b

        # Bottom protection pill
        pill = tk.Frame(self.sidebar, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1)
        pill.pack(side="bottom", fill="x", padx=14, pady=16)
        self.side_status_dot = tk.Label(pill, text="●", bg=BG_CARD, fg=GREEN, font=("Segoe UI", 12))
        self.side_status_dot.pack(side="left", padx=(10, 6), pady=8)
        self.side_status_lbl = tk.Label(pill, text="Real-Time: ON", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 9, "bold"))
        self.side_status_lbl.pack(side="left", pady=8)

        # Divider
        tk.Frame(self.root, bg=BORDER, width=1).pack(side="left", fill="y")

        # Main Content Container
        self.content = tk.Frame(self.root, bg=BG_DARK)
        self.content.pack(side="left", fill="both", expand=True)

        self.pages = {}
        self.pages["dashboard"] = self._build_dashboard_page()
        self.pages["scanner"] = self._build_scanner_page()
        self.pages["guard"] = self._build_guard_page()
        self.pages["quarantine"] = self._build_quarantine_page()
        self.pages["settings"] = self._build_settings_page()
        self.pages["about"] = self._build_about_page()

        self.show_page("dashboard")

    def show_page(self, key: str):
        for k, frame in self.pages.items():
            frame.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(bg="#18263a", fg=ACCENT)
            else:
                btn.configure(bg=BG_SIDEBAR, fg=TEXT_MUTED)
        if key == "dashboard":
            self.refresh_dashboard()
        elif key == "quarantine":
            self.refresh_quarantine_table()
        elif key == "settings":
            self.refresh_settings_lists()

    # -------------------- PAGE 1: DASHBOARD --------------------
    def _build_dashboard_page(self):
        p = tk.Frame(self.content, bg=BG_DARK, padx=26, pady=22)

        tk.Label(p, text="Security Overview", bg=BG_DARK, fg=TEXT_PRIMARY, font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(p, text="Windows 10/11 file scanning, real-time download protection, and isolated quarantine.",
                 bg=BG_DARK, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 16))

        # Status Hero Banner
        self.hero_frame = tk.Frame(p, bg="#0f2920", highlightbackground=GREEN, highlightthickness=1, padx=20, pady=18)
        self.hero_frame.pack(fill="x", pady=(0, 16))

        hero_left = tk.Frame(self.hero_frame, bg="#0f2920")
        hero_left.pack(side="left", fill="x", expand=True)
        self.hero_title = tk.Label(hero_left, text="System Protected — Download Guard Active",
                                   bg="#0f2920", fg=TEXT_PRIMARY, font=("Segoe UI", 14, "bold"))
        self.hero_title.pack(anchor="w")
        self.hero_sub = tk.Label(hero_left, text="Monitoring incoming files in Downloads automatically.",
                                 bg="#0f2920", fg="#a7f3d0", font=("Segoe UI", 9))
        self.hero_sub.pack(anchor="w", pady=(3, 0))
        self.hero_left = hero_left

        self._make_btn(self.hero_frame, "Full PC Scan", lambda: self.start_quick_from_dash("full"), bg=ACCENT_BTN).pack(side="right", padx=(8, 0))
        self._make_btn(self.hero_frame, "Quick Scan", lambda: self.start_quick_from_dash("quick"), bg="#1f3a5f").pack(side="right")

        # KPI Row
        kpi_row = tk.Frame(p, bg=BG_DARK)
        kpi_row.pack(fill="x", pady=(0, 16))
        self.kpi_labels = {}
        cards = [
            ("scanned", "Total Files Scanned", "0", ACCENT),
            ("threats", "Threats Caught", "0", RED),
            ("quarantine", "In Quarantine Vault", "0", AMBER),
            ("guard", "Download Guard", "ON", GREEN),
        ]
        for i, (k, title, val, color) in enumerate(cards):
            c = tk.Frame(kpi_row, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=14)
            c.pack(side="left", fill="x", expand=True, padx=(0 if i == 0 else 10, 0))
            tk.Label(c, text=title, bg=BG_CARD, fg=TEXT_MUTED, font=("Segoe UI", 9)).pack(anchor="w")
            lbl = tk.Label(c, text=val, bg=BG_CARD, fg=color, font=("Segoe UI", 22, "bold"))
            lbl.pack(anchor="w", pady=(4, 0))
            self.kpi_labels[k] = lbl

        # Quick Actions
        act_row = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=18, pady=14)
        act_row.pack(fill="x", pady=(0, 16))
        tk.Label(act_row, text="Quick Actions", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 11, "bold")).pack(side="left", padx=(0, 16))
        self._make_btn(act_row, "Scan Custom Folder", self.action_scan_folder, bg=BG_CARD_ALT, font_size=9).pack(side="left", padx=4)
        self._make_btn(act_row, "Scan Single File", self.action_scan_file, bg=BG_CARD_ALT, font_size=9).pack(side="left", padx=4)
        self._make_btn(act_row, "Open Quarantine", lambda: self.show_page("quarantine"), bg=BG_CARD_ALT, font_size=9).pack(side="left", padx=4)
        self._make_btn(act_row, "Run Safe Demo Test", self.run_safe_demo_test, bg="#155e75", font_size=9).pack(side="right", padx=4)

        # Activity Feed
        log_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=12)
        log_card.pack(fill="both", expand=True)
        hdr = tk.Frame(log_card, bg=BG_CARD)
        hdr.pack(fill="x", pady=(0, 8))
        tk.Label(hdr, text="Recent Security Activity", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 11, "bold")).pack(side="left")
        self.last_scan_lbl = tk.Label(hdr, text="Last scan: Never", bg=BG_CARD, fg=TEXT_MUTED, font=("Segoe UI", 9))
        self.last_scan_lbl.pack(side="right")

        self.activity_box = tk.Text(
            log_card, bg="#0d1117", fg=TEXT_PRIMARY, insertbackground=TEXT_PRIMARY,
            relief="flat", bd=0, font=("Consolas", 9), wrap="word", state="disabled", padx=10, pady=8
        )
        self.activity_box.pack(fill="both", expand=True)
        self.activity_box.tag_configure(GREEN, foreground=GREEN)
        self.activity_box.tag_configure(AMBER, foreground=AMBER)
        self.activity_box.tag_configure(RED, foreground=RED)
        self.activity_box.tag_configure(ACCENT, foreground=ACCENT)
        self.activity_box.tag_configure(TEXT_MUTED, foreground=TEXT_MUTED)
        return p

    # -------------------- PAGE 2: SCANNER --------------------
    def _build_scanner_page(self):
        p = tk.Frame(self.content, bg=BG_DARK, padx=26, pady=22)

        tk.Label(p, text="Malware Scanner", bg=BG_DARK, fg=TEXT_PRIMARY, font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(p, text="Scan every file across all drives, common Windows folders, or any file/folder you pick.",
                 bg=BG_DARK, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 16))

        btn_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=14)
        btn_card.pack(fill="x", pady=(0, 14))
        self.btn_quick_scan = self._make_btn(btn_card, "Quick Scan", lambda: self.start_scan("quick"), bg="#1f3a5f")
        self.btn_quick_scan.pack(side="left", padx=(0, 8))
        self.btn_full_scan = self._make_btn(btn_card, "Full PC Scan (All Drives)", lambda: self.start_scan("full"), bg=ACCENT_BTN)
        self.btn_full_scan.pack(side="left", padx=(0, 8))
        self._make_btn(btn_card, "Custom Folder...", self.action_scan_folder, bg=BG_CARD_ALT).pack(side="left", padx=(0, 8))
        self._make_btn(btn_card, "Single File...", self.action_scan_file, bg=BG_CARD_ALT).pack(side="left")

        self.btn_stop = self._make_btn(btn_card, "Stop", self.stop_scan, bg="#7f1d1d", font_size=9)
        self.btn_stop.pack(side="right", padx=(6, 0))
        self.btn_stop.configure(state="disabled")
        self.btn_pause = self._make_btn(btn_card, "Pause", self.toggle_pause_scan, bg=BG_CARD_ALT, font_size=9)
        self.btn_pause.pack(side="right")
        self.btn_pause.configure(state="disabled")

        # Progress Card
        prog_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=14)
        prog_card.pack(fill="x", pady=(0, 14))

        self.scan_status_lbl = tk.Label(prog_card, text="Ready to scan.", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 11, "bold"))
        self.scan_status_lbl.pack(anchor="w")

        self.scan_prog = ttk.Progressbar(prog_card, style="Green.Horizontal.TProgressbar", mode="indeterminate")
        self.scan_prog.pack(fill="x", pady=(8, 6))

        self.scan_current_lbl = tk.Label(prog_card, text="—", bg=BG_CARD, fg=TEXT_MUTED, font=("Consolas", 8), anchor="w")
        self.scan_current_lbl.pack(fill="x")

        self.scan_metrics_lbl = tk.Label(
            prog_card, text="Scanned: 0 files  |  Size: 0 B  |  Threats: 0  |  Quarantined: 0  |  Skipped/Locked: 0  |  Speed: 0 files/s",
            bg=BG_CARD, fg=ACCENT, font=("Segoe UI", 9, "bold")
        )
        self.scan_metrics_lbl.pack(anchor="w", pady=(6, 0))

        # Results table
        res_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
        res_card.pack(fill="both", expand=True)

        rhdr = tk.Frame(res_card, bg=BG_CARD)
        rhdr.pack(fill="x", pady=(0, 8))
        tk.Label(rhdr, text="Scan Detections", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 11, "bold")).pack(side="left")
        self._make_btn(rhdr, "Quarantine Selected", self.quarantine_selected_result, bg="#9a3412", font_size=9, padx=10, pady=5).pack(side="right", padx=(6, 0))
        self._make_btn(rhdr, "Export Report", self.export_scan_report, bg=BG_CARD_ALT, font_size=9, padx=10, pady=5).pack(side="right", padx=(6, 0))
        self._make_btn(rhdr, "Clear List", self.clear_scan_results, bg=BG_CARD_ALT, font_size=9, padx=10, pady=5).pack(side="right")

        cols = ("risk", "threat", "action", "path", "reason")
        tree_wrap = tk.Frame(res_card, bg=BG_CARD)
        tree_wrap.pack(fill="both", expand=True)
        self.scan_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", selectmode="browse")
        self.scan_tree.heading("risk", text="Risk")
        self.scan_tree.heading("threat", text="Threat Name")
        self.scan_tree.heading("action", text="Action")
        self.scan_tree.heading("path", text="File Path")
        self.scan_tree.heading("reason", text="Detection Reason")
        self.scan_tree.column("risk", width=75, anchor="center")
        self.scan_tree.column("threat", width=185)
        self.scan_tree.column("action", width=110, anchor="center")
        self.scan_tree.column("path", width=260)
        self.scan_tree.column("reason", width=220)
        vsb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.scan_tree.yview)
        self.scan_tree.configure(yscrollcommand=vsb.set)
        self.scan_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        return p

    # -------------------- PAGE 3: DOWNLOAD GUARD --------------------
    def _build_guard_page(self):
        p = tk.Frame(self.content, bg=BG_DARK, padx=26, pady=22)

        tk.Label(p, text="Real-Time Download Guard", bg=BG_DARK, fg=TEXT_PRIMARY, font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(p, text="Automatically scans every new or finished download and quarantines suspicious files.",
                 bg=BG_DARK, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 16))

        top_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=18, pady=14)
        top_card.pack(fill="x", pady=(0, 14))

        self.dg_var = tk.BooleanVar(value=self.config.get("download_guard_enabled", True))
        tk.Checkbutton(
            top_card, text="Enable Real-Time Download Guard", variable=self.dg_var,
            command=self._toggle_dg, bg=BG_CARD, fg=TEXT_PRIMARY, selectcolor=BG_DARK,
            activebackground=BG_CARD, activeforeground=TEXT_PRIMARY, font=("Segoe UI", 11, "bold")
        ).pack(side="left")

        self.aq_var = tk.BooleanVar(value=self.config.get("auto_quarantine", True))
        tk.Checkbutton(
            top_card, text="Auto-Quarantine Detected Threats", variable=self.aq_var,
            command=self._toggle_aq, bg=BG_CARD, fg=ACCENT, selectcolor=BG_DARK,
            activebackground=BG_CARD, activeforeground=ACCENT, font=("Segoe UI", 10, "bold")
        ).pack(side="left", padx=(24, 0))

        self._make_btn(top_card, "Run Safe Demo Test", self.run_safe_demo_test, bg="#155e75", font_size=9).pack(side="right")

        # Watched folders
        wf_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=12)
        wf_card.pack(fill="x", pady=(0, 14))
        wfh = tk.Frame(wf_card, bg=BG_CARD)
        wfh.pack(fill="x", pady=(0, 8))
        tk.Label(wfh, text="Watched Folders", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 11, "bold")).pack(side="left")
        self._make_btn(wfh, "Remove Selected", self.remove_watch_folder, bg=BG_CARD_ALT, font_size=9, padx=10, pady=4).pack(side="right", padx=(6, 0))
        self._make_btn(wfh, "Add Folder...", self.add_watch_folder, bg=ACCENT_BTN, font_size=9, padx=10, pady=4).pack(side="right", padx=(6, 0))
        self._make_btn(wfh, "Scan All Watched Now", self.scan_watched_now, bg="#1f3a5f", font_size=9, padx=10, pady=4).pack(side="right")

        self.watch_listbox = tk.Listbox(
            wf_card, bg=BG_DARK, fg=TEXT_PRIMARY, selectbackground="#1f3a5f",
            height=4, relief="flat", bd=0, font=("Consolas", 9), highlightthickness=1, highlightbackground=BORDER
        )
        self.watch_listbox.pack(fill="x")

        # Live Guard Log
        ev_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=12)
        ev_card.pack(fill="both", expand=True)
        tk.Label(ev_card, text="Live Download Guard Feed", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 8))
        self.dg_log_box = tk.Text(
            ev_card, bg=BG_DARK, fg=TEXT_PRIMARY, relief="flat", bd=0,
            font=("Consolas", 9), state="disabled", padx=10, pady=8, wrap="word"
        )
        self.dg_log_box.pack(fill="both", expand=True)
        self.dg_log_box.tag_configure("clean", foreground=GREEN)
        self.dg_log_box.tag_configure("threat", foreground=RED)
        self.dg_log_box.tag_configure("info", foreground=ACCENT)
        return p

    # -------------------- PAGE 4: QUARANTINE --------------------
    def _build_quarantine_page(self):
        p = tk.Frame(self.content, bg=BG_DARK, padx=26, pady=22)

        tk.Label(p, text="Quarantine Zone", bg=BG_DARK, fg=TEXT_PRIMARY, font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(
            p,
            text="Suspicious files are compressed, XOR-scrambled (.sgq), removed from their original folder, and locked read-only so they cannot run.",
            bg=BG_DARK, fg=TEXT_MUTED, font=("Segoe UI", 10)
        ).pack(anchor="w", pady=(2, 14))

        bar = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=10)
        bar.pack(fill="x", pady=(0, 12))
        self._make_btn(bar, "Restore Selected", self.restore_selected_q, bg="#1f3a5f", font_size=9).pack(side="left", padx=(0, 8))
        self._make_btn(bar, "Delete Permanently", self.delete_selected_q, bg="#991b1b", font_size=9).pack(side="left", padx=(0, 8))
        self._make_btn(bar, "Empty Quarantine", self.delete_all_q, bg="#7f1d1d", font_size=9).pack(side="left", padx=(0, 8))
        self._make_btn(bar, "Open Vault Folder", lambda: safe_open_folder(str(self.quarantine.vault_dir)), bg=BG_CARD_ALT, font_size=9).pack(side="right")
        self._make_btn(bar, "Refresh", self.refresh_quarantine_table, bg=BG_CARD_ALT, font_size=9).pack(side="right", padx=(0, 6))

        table_card = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=12)
        table_card.pack(fill="both", expand=True)

        cols = ("id", "name", "threat", "risk", "size", "date", "origin")
        self.q_tree = ttk.Treeview(table_card, columns=cols, show="headings", selectmode="browse")
        self.q_tree.heading("id", text="ID")
        self.q_tree.heading("name", text="Original File")
        self.q_tree.heading("threat", text="Detected Threat")
        self.q_tree.heading("risk", text="Risk")
        self.q_tree.heading("size", text="Size")
        self.q_tree.heading("date", text="Quarantined At")
        self.q_tree.heading("origin", text="Original Path")
        self.q_tree.column("id", width=90, anchor="center")
        self.q_tree.column("name", width=155)
        self.q_tree.column("threat", width=180)
        self.q_tree.column("risk", width=70, anchor="center")
        self.q_tree.column("size", width=75, anchor="e")
        self.q_tree.column("date", width=130, anchor="center")
        self.q_tree.column("origin", width=230)
        vsb = ttk.Scrollbar(table_card, orient="vertical", command=self.q_tree.yview)
        self.q_tree.configure(yscrollcommand=vsb.set)
        self.q_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.q_info_lbl = tk.Label(p, text=f"Vault location: {self.quarantine.vault_dir}", bg=BG_DARK, fg=TEXT_MUTED, font=("Consolas", 8))
        self.q_info_lbl.pack(anchor="w", pady=(8, 0))
        return p

    # -------------------- PAGE 5: SETTINGS & SIGNATURES --------------------
    def _build_settings_page(self):
        p = tk.Frame(self.content, bg=BG_DARK, padx=26, pady=22)

        tk.Label(p, text="Signatures & Settings", bg=BG_DARK, fg=TEXT_PRIMARY, font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(p, text="Adjust scanner sensitivity, archive depth, custom malware hashes, and exclusions.",
                 bg=BG_DARK, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 14))

        # Engine Options
        opt = tk.Frame(p, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=16, pady=14)
        opt.pack(fill="x", pady=(0, 12))

        row1 = tk.Frame(opt, bg=BG_CARD)
        row1.pack(fill="x", pady=(0, 8))
        tk.Label(row1, text="Heuristic Sensitivity:", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 10, "bold")).pack(side="left")
        self.sens_var = tk.StringVar(value=self.config.get("sensitivity", "Standard"))
        cb = ttk.Combobox(row1, textvariable=self.sens_var, values=["Standard", "Strict", "Aggressive"], state="readonly", width=14)
        cb.pack(side="left", padx=(10, 20))
        cb.bind("<<ComboboxSelected>>", lambda _e: self._save_settings())
        tk.Label(row1, text="(Standard = fewest false positives | Strict/Aggressive = catches more suspicious scripts)",
                 bg=BG_CARD, fg=TEXT_MUTED, font=("Segoe UI", 8)).pack(side="left")

        self.zip_var = tk.BooleanVar(value=self.config.get("scan_archives", True))
        tk.Checkbutton(
            opt, text="Scan inside .ZIP archives (up to 2 levels deep, safe bomb protection)",
            variable=self.zip_var, command=self._save_settings,
            bg=BG_CARD, fg=TEXT_PRIMARY, selectcolor=BG_DARK, activebackground=BG_CARD, font=("Segoe UI", 9)
        ).pack(anchor="w", pady=2)

        self.skip_large_var = tk.BooleanVar(value=self.config.get("skip_large_files", False))
        tk.Checkbutton(
            opt, text="Speed mode: skip files larger than 500 MB (leave unchecked to scan EVERY file)",
            variable=self.skip_large_var, command=self._save_settings,
            bg=BG_CARD, fg=TEXT_PRIMARY, selectcolor=BG_DARK, activebackground=BG_CARD, font=("Segoe UI", 9)
        ).pack(anchor="w", pady=2)

        # Two-column bottom: Custom Hashes | Allowlist
        cols = tk.Frame(p, bg=BG_DARK)
        cols.pack(fill="both", expand=True)

        # Custom Hashes
        hc = tk.Frame(cols, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
        hc.pack(side="left", fill="both", expand=True, padx=(0, 8))
        tk.Label(hc, text="Custom Hash Signatures (SHA-256 / MD5)", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        tk.Label(hc, text=f"Built-in signatures: {len(BUILTIN_SHA256_SIGNATURES)} SHA-256, {len(BUILTIN_MD5_SIGNATURES)} MD5, {len(HEURISTIC_RULES)} heuristic rules",
                 bg=BG_CARD, fg=ACCENT, font=("Segoe UI", 8)).pack(anchor="w", pady=(2, 8))

        add_h_row = tk.Frame(hc, bg=BG_CARD)
        add_h_row.pack(fill="x", pady=(0, 6))
        self.hash_entry = tk.Entry(add_h_row, bg=BG_DARK, fg=TEXT_PRIMARY, insertbackground=TEXT_PRIMARY, relief="flat", font=("Consolas", 9))
        self.hash_entry.pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 6))
        self._make_btn(add_h_row, "Add", self.add_custom_hash, bg=ACCENT_BTN, font_size=8, padx=10, pady=4).pack(side="left")

        self.hash_listbox = tk.Listbox(hc, bg=BG_DARK, fg=TEXT_PRIMARY, relief="flat", font=("Consolas", 8), selectbackground="#1f3a5f")
        self.hash_listbox.pack(fill="both", expand=True, pady=(0, 8))

        hbtn_row = tk.Frame(hc, bg=BG_CARD)
        hbtn_row.pack(fill="x")
        self._make_btn(hbtn_row, "Import .txt Hash List", self.import_hash_list, bg=BG_CARD_ALT, font_size=8, padx=10, pady=4).pack(side="left")
        self._make_btn(hbtn_row, "Remove Selected", self.remove_custom_hash, bg="#7f1d1d", font_size=8, padx=10, pady=4).pack(side="right")

        # Allowlist
        al = tk.Frame(cols, bg=BG_CARD, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=12)
        al.pack(side="left", fill="both", expand=True, padx=(8, 0))
        tk.Label(al, text="Allowlist / Exclusions", bg=BG_CARD, fg=TEXT_PRIMARY, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        tk.Label(al, text="ShieldGuard always excludes itself and its Quarantine folder automatically.",
                 bg=BG_CARD, fg=TEXT_MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(2, 8))

        self.allow_listbox = tk.Listbox(al, bg=BG_DARK, fg=TEXT_PRIMARY, relief="flat", font=("Consolas", 8), selectbackground="#1f3a5f")
        self.allow_listbox.pack(fill="both", expand=True, pady=(0, 8))

        abtn_row = tk.Frame(al, bg=BG_CARD)
        abtn_row.pack(fill="x")
        self._make_btn(abtn_row, "Add Folder...", self.add_allow_folder, bg=ACCENT_BTN, font_size=8, padx=10, pady=4).pack(side="left", padx=(0, 4))
        self._make_btn(abtn_row, "Add File...", self.add_allow_file, bg=BG_CARD_ALT, font_size=8, padx=10, pady=4).pack(side="left")
        self._make_btn(abtn_row, "Remove", self.remove_allow_item, bg="#7f1d1d", font_size=8, padx=10, pady=4).pack(side="right")
        return p

    # -------------------- PAGE 6: VM TEST GUIDE / ABOUT --------------------
    def _build_about_page(self):
        p = tk.Frame(self.content, bg=BG_DARK, padx=26, pady=22)

        tk.Label(p, text="Safe VM Testing Guide & About", bg=BG_DARK, fg=TEXT_PRIMARY, font=("Segoe UI", 20, "bold")).pack(anchor="w")
        tk.Label(p, text="How to test ShieldGuard AV safely without risking your real Windows PC.",
                 bg=BG_DARK, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 16))

        guide = tk.Text(
            p, bg=BG_CARD, fg=TEXT_PRIMARY, relief="flat", bd=0, wrap="word",
            font=("Segoe UI", 10), padx=20, pady=16, highlightbackground=BORDER, highlightthickness=1
        )
        guide.pack(fill="both", expand=True)
        content = (
            "IMPORTANT SAFETY DISCLAIMER\n"
            "• ShieldGuard AV is an educational prototype antivirus built in pure Python.\n"
            "• It does NOT replace Windows Defender or commercial antivirus products against real zero-day malware, rootkits, or ransomware.\n"
            "• Keep Windows Defender turned ON on your main PC!\n\n"
            "3 SAFE WAYS TO TEST SHIELDGUARD AV\n"
            "1. Built-in Safe Demo Test (Easiest — 100% Harmless)\n"
            "   Click 'Run Safe Demo Test' on the Dashboard or Download Guard page. It creates a harmless\n"
            "   text file inside Downloads. Download Guard catches it in ~1 second and quarantines it!\n\n"
            "2. Official EICAR Anti-Malware Test File (Industry Standard)\n"
            "   Inside your Virtual Machine, open a browser and visit:\n"
            "   https://www.eicar.org/download-anti-malware-testfile/\n"
            "   Try downloading eicar.com, eicar.com.txt, eicar.com.zip, and eicar.com-2.zip!\n"
            "   ShieldGuard AV checks SHA-256/MD5 hashes and scans inside nested ZIPs up to 2 levels deep.\n"
            "   (Note: Pause Windows Defender inside the VM only if Defender intercepts EICAR first.)\n\n"
            "3. Fake Extension / Spoof Test (Harmless)\n"
            "   Create an empty file named test.pdf.exe or photo.jpg.bat in Downloads.\n"
            "   ShieldGuard AV detects the suspicious double extension and quarantines it!\n\n"
            "IF YOU TEST ANYTHING STRONGER IN A VIRTUAL MACHINE\n"
            "• Always take a clean VM Snapshot BEFORE testing so you can revert in one click.\n"
            "• Disconnect the VM network adapter (or use Host-Only mode) and disable Shared Folders\n"
            "  and Shared Clipboard/Drag-and-Drop so nothing can escape to your real PC.\n"
            "• You can also add custom SHA-256/MD5 malware hashes inside 'Signatures & Settings'.\n"
        )
        guide.insert("1.0", content)
        guide.configure(state="disabled")
        return p

    # -------------------- UI HELPERS & UPDATES --------------------
    def add_activity(self, message: str, color: str = TEXT_PRIMARY):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.activity_box.configure(state="normal")
        self.activity_box.insert("1.0", f"[{ts}] {message}\n", color)
        self.activity_box.configure(state="disabled")

    def add_dg_log(self, message: str, tag: str = "info"):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.dg_log_box.configure(state="normal")
        self.dg_log_box.insert("1.0", f"[{ts}] {message}\n", tag)
        self.dg_log_box.configure(state="disabled")

    def refresh_dashboard(self):
        stats = self.config.get("stats", {})
        self.kpi_labels["scanned"].configure(text=f"{int(stats.get('total_files_scanned', 0)):,}")
        self.kpi_labels["threats"].configure(text=f"{int(stats.get('total_threats_found', 0)):,}")
        self.kpi_labels["quarantine"].configure(text=str(len(self.quarantine.list_entries())))
        dg_on = self.config.get("download_guard_enabled", True)
        self.kpi_labels["guard"].configure(text="ON" if dg_on else "OFF", fg=GREEN if dg_on else RED)
        self.side_status_dot.configure(fg=GREEN if dg_on else RED)
        self.side_status_lbl.configure(text=f"Real-Time: {'ON' if dg_on else 'OFF'}")
        self.last_scan_lbl.configure(text=f"Last scan: {stats.get('last_scan_time', 'Never')}")

        if dg_on:
            self.hero_frame.configure(bg="#0f2920", highlightbackground=GREEN)
            self.hero_left.configure(bg="#0f2920")
            self.hero_title.configure(bg="#0f2920", text="System Protected — Download Guard Active")
            self.hero_sub.configure(bg="#0f2920", fg="#a7f3d0",
                                    text=f"Watching {len(self.config.get('watch_folders', []))} folder(s) • Auto-Quarantine: {'ON' if self.config.get('auto_quarantine', True) else 'OFF'}")
        else:
            self.hero_frame.configure(bg="#2d1414", highlightbackground=RED)
            self.hero_left.configure(bg="#2d1414")
            self.hero_title.configure(bg="#2d1414", text="Download Guard Paused")
            self.hero_sub.configure(bg="#2d1414", fg="#fecaca",
                                    text="New downloads are NOT being scanned automatically right now.")

    def refresh_quarantine_table(self):
        for item in self.q_tree.get_children():
            self.q_tree.delete(item)
        for e in self.quarantine.list_entries():
            self.q_tree.insert("", "end", values=(
                e["id"], e["original_name"], e["threat_name"], e["risk"],
                format_bytes(e["size"]), e["date"], e["original_path"]
            ))

    def refresh_settings_lists(self):
        self.watch_listbox.delete(0, "end")
        for f in self.config.get("watch_folders", []):
            self.watch_listbox.insert("end", f)

        self.hash_listbox.delete(0, "end")
        for h, name in sorted(self.config.get("custom_hashes", {}).items()):
            self.hash_listbox.insert("end", f"{h}  ->  {name}")

        self.allow_listbox.delete(0, "end")
        for a in self.config.get("allowlist", []):
            self.allow_listbox.insert("end", a)

    # -------------------- ACTIONS: SCANNING --------------------
    def start_quick_from_dash(self, mode: str):
        self.show_page("scanner")
        self.start_scan(mode)

    def start_scan(self, mode: str, custom_targets: list[str] | None = None):
        if self.scan_worker and self.scan_worker.is_alive():
            messagebox.showinfo(APP_NAME, "A scan is already running. Stop it first to start a new scan.")
            return
        if custom_targets is not None:
            targets = custom_targets
            label = "Custom Scan"
        elif mode == "full":
            targets = get_all_drives()
            label = f"Full PC Scan ({', '.join(targets)})"
        else:
            targets = get_quick_scan_paths()
            label = "Quick Scan"

        self.scan_worker = ScanWorker(targets, self.engine, self.quarantine, self.config, self.ui_queue, label)
        self.scan_worker.start()

    def action_scan_folder(self):
        folder = filedialog.askdirectory(title="Select Folder to Scan")
        if folder:
            self.show_page("scanner")
            self.start_scan("custom", [folder])

    def action_scan_file(self):
        path = filedialog.askopenfilename(title="Select File to Scan")
        if path:
            self.show_page("scanner")
            self.start_scan("custom", [path])

    def scan_watched_now(self):
        folders = list(self.config.get("watch_folders", []))
        if not folders:
            messagebox.showinfo(APP_NAME, "No watched folders configured.")
            return
        self.show_page("scanner")
        self.start_scan("custom", folders)

    def stop_scan(self):
        if self.scan_worker and self.scan_worker.is_alive():
            self.scan_worker.stop_event.set()
            self.scan_worker.pause_event.set()
            self.scan_status_lbl.configure(text="Stopping scan...")

    def toggle_pause_scan(self):
        if not (self.scan_worker and self.scan_worker.is_alive()):
            return
        if self.scan_worker.pause_event.is_set():
            self.scan_worker.pause_event.clear()
            self.btn_pause.configure(text="Resume")
            self.scan_status_lbl.configure(text="Scan paused.")
        else:
            self.scan_worker.pause_event.set()
            self.btn_pause.configure(text="Pause")
            self.scan_status_lbl.configure(text="Resuming scan...")

    def quarantine_selected_result(self):
        sel = self.scan_tree.selection()
        if not sel:
            return
        vals = self.scan_tree.item(sel[0], "values")
        target_path = vals[3]
        match = next((r for r in self.scan_results if r.path == target_path), None)
        if not match:
            return
        if match.protected_os:
            if not messagebox.askyesno(
                "Protected Windows File",
                f"This looks like a core Windows system file:\n{match.path}\n\nQuarantining it may break Windows!\nAre you 100% sure?"
            ):
                return
        ok, msg = self.quarantine.quarantine_file(match.path, match.threat_name, match.risk, match.reason, match.sha256)
        if ok:
            match.action = "Quarantined"
            self.scan_tree.item(sel[0], values=(match.risk, match.threat_name, match.action, match.path, match.reason))
            self.add_activity(f"Manually quarantined: {match.path}", AMBER)
            self.refresh_quarantine_table()
            self.refresh_dashboard()
        else:
            messagebox.showwarning(APP_NAME, msg)

    def clear_scan_results(self):
        self.scan_results.clear()
        for item in self.scan_tree.get_children():
            self.scan_tree.delete(item)

    def export_scan_report(self):
        if not self.scan_results:
            messagebox.showinfo(APP_NAME, "No detections to export yet.")
            return
        out = filedialog.asksaveasfilename(
            title="Save Scan Report",
            defaultextension=".txt",
            initialfile="ShieldGuardAV_Report.txt",
            filetypes=[("Text File", "*.txt"), ("JSON File", "*.json")]
        )
        if not out:
            return
        try:
            if out.lower().endswith(".json"):
                payload = [{
                    "path": r.path, "threat": r.threat_name, "risk": r.risk,
                    "score": r.score, "action": r.action, "sha256": r.sha256, "reason": r.reason
                } for r in self.scan_results]
                Path(out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
            else:
                lines = [f"ShieldGuard AV Scan Report — {datetime.datetime.now()}", "=" * 60, ""]
                for r in self.scan_results:
                    lines.append(f"[{r.risk}] {r.threat_name} | Action: {r.action}")
                    lines.append(f"  File:   {r.path}")
                    lines.append(f"  SHA256: {r.sha256}")
                    lines.append(f"  Reason: {r.reason}\n")
                Path(out).write_text("\n".join(lines), encoding="utf-8")
            messagebox.showinfo(APP_NAME, f"Report saved to:\n{out}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Failed to save report: {e}")

    # -------------------- ACTIONS: DOWNLOAD GUARD --------------------
    def _toggle_dg(self):
        val = self.dg_var.get()
        self.config.set("download_guard_enabled", val)
        if val:
            self.guard.reset_baseline()
            self.add_activity("Download Guard turned ON.", GREEN)
            self.add_dg_log("Download Guard enabled — watching configured folders.", "info")
        else:
            self.add_activity("Download Guard turned OFF.", RED)
            self.add_dg_log("Download Guard paused.", "info")
        self.refresh_dashboard()

    def _toggle_aq(self):
        val = self.aq_var.get()
        self.config.set("auto_quarantine", val)
        self.add_activity(f"Auto-Quarantine set to {'ON' if val else 'OFF'}.", ACCENT)
        self.refresh_dashboard()

    def add_watch_folder(self):
        folder = filedialog.askdirectory(title="Select Folder to Watch in Real Time")
        if folder:
            wf = list(self.config.get("watch_folders", []))
            if folder not in wf:
                wf.append(folder)
                self.config.set("watch_folders", wf)
                self.guard.reset_baseline()
                self.refresh_settings_lists()
                self.refresh_dashboard()

    def remove_watch_folder(self):
        sel = self.watch_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        wf = list(self.config.get("watch_folders", []))
        if 0 <= idx < len(wf):
            wf.pop(idx)
            self.config.set("watch_folders", wf)
            self.guard.reset_baseline()
            self.refresh_settings_lists()
            self.refresh_dashboard()

    def run_safe_demo_test(self):
        if not self.config.get("download_guard_enabled", True):
            if messagebox.askyesno(APP_NAME, "Download Guard is currently OFF. Turn it ON and run the Safe Demo Test?"):
                self.dg_var.set(True)
                self._toggle_dg()
            else:
                return
        wf = self.config.get("watch_folders", [])
        target_dir = Path(wf[0]) if wf and os.path.isdir(wf[0]) else get_default_downloads_dir()
        target_dir.mkdir(parents=True, exist_ok=True)
        demo_path = target_dir / f"ShieldGuard_Safe_Demo_{int(time.time()) % 10000}.txt"
        try:
            demo_path.write_bytes(SAFE_DEMO_MARKER_BYTES)
            self.add_activity(f"Created harmless demo file in {target_dir} to test Download Guard.", ACCENT)
            self.add_dg_log(f"Dropped safe demo test file: {demo_path.name} — watching for automatic catch...", "info")
            self.show_page("guard")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Could not write demo test file: {e}")

    # -------------------- ACTIONS: QUARANTINE --------------------
    def restore_selected_q(self):
        sel = self.q_tree.selection()
        if not sel:
            return
        vals = self.q_tree.item(sel[0], "values")
        eid, orig_name = vals[0], vals[1]
        if not messagebox.askyesno(
            "Restore Quarantined File",
            f"Are you sure you want to restore '{orig_name}'?\nOnly restore files you trust."
        ):
            return
        ok, msg = self.quarantine.restore_entry(eid)
        if ok:
            self.add_activity(f"Restored from quarantine: {orig_name}", AMBER)
            messagebox.showinfo(APP_NAME, msg)
        else:
            messagebox.showerror(APP_NAME, msg)
        self.refresh_quarantine_table()
        self.refresh_dashboard()

    def delete_selected_q(self):
        sel = self.q_tree.selection()
        if not sel:
            return
        vals = self.q_tree.item(sel[0], "values")
        eid, orig_name = vals[0], vals[1]
        if not messagebox.askyesno("Permanent Delete", f"Permanently delete '{orig_name}' from Quarantine?\nThis cannot be undone."):
            return
        ok, msg = self.quarantine.delete_entry(eid)
        if ok:
            self.add_activity(msg, GREEN)
        else:
            messagebox.showerror(APP_NAME, msg)
        self.refresh_quarantine_table()
        self.refresh_dashboard()

    def delete_all_q(self):
        entries = self.quarantine.list_entries()
        if not entries:
            return
        if not messagebox.askyesno("Empty Quarantine", f"Permanently delete ALL {len(entries)} quarantined item(s)?"):
            return
        count = self.quarantine.delete_all()
        self.add_activity(f"Emptied Quarantine Vault ({count} item(s) permanently deleted).", GREEN)
        self.refresh_quarantine_table()
        self.refresh_dashboard()

    # -------------------- ACTIONS: SETTINGS & SIGNATURES --------------------
    def _save_settings(self):
        self.config.set("sensitivity", self.sens_var.get())
        self.config.set("scan_archives", self.zip_var.get())
        self.config.set("skip_large_files", self.skip_large_var.get())
        self.add_activity(f"Settings updated (Sensitivity: {self.sens_var.get()}).", ACCENT)

    def add_custom_hash(self):
        raw = self.hash_entry.get().strip().lower()
        if len(raw) not in (32, 64) or not all(c in "0123456789abcdef" for c in raw):
            messagebox.showwarning(APP_NAME, "Enter a valid MD5 (32 hex chars) or SHA-256 (64 hex chars) hash.")
            return
        hashes = dict(self.config.get("custom_hashes", {}))
        hashes[raw] = "Custom.UserSignature"
        self.config.set("custom_hashes", hashes)
        self.hash_entry.delete(0, "end")
        self.refresh_settings_lists()

    def import_hash_list(self):
        path = filedialog.askopenfilename(title="Import Hash List (.txt)", filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")])
        if not path:
            return
        added = 0
        hashes = dict(self.config.get("custom_hashes", {}))
        try:
            for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
                token = line.strip().split()[0].lower() if line.strip() and not line.strip().startswith("#") else ""
                if len(token) in (32, 64) and all(c in "0123456789abcdef" for c in token):
                    hashes[token] = "Custom.ImportedHash"
                    added += 1
            self.config.set("custom_hashes", hashes)
            self.refresh_settings_lists()
            messagebox.showinfo(APP_NAME, f"Imported {added} valid hash signature(s).")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Import failed: {e}")

    def remove_custom_hash(self):
        sel = self.hash_listbox.curselection()
        if not sel:
            return
        txt = self.hash_listbox.get(sel[0])
        h = txt.split("->")[0].strip().lower()
        hashes = dict(self.config.get("custom_hashes", {}))
        hashes.pop(h, None)
        self.config.set("custom_hashes", hashes)
        self.refresh_settings_lists()

    def add_allow_folder(self):
        folder = filedialog.askdirectory(title="Exclude Folder from Scans")
        if folder:
            al = list(self.config.get("allowlist", []))
            if folder not in al:
                al.append(folder)
                self.config.set("allowlist", al)
                self.refresh_settings_lists()

    def add_allow_file(self):
        path = filedialog.askopenfilename(title="Exclude File from Scans")
        if path:
            al = list(self.config.get("allowlist", []))
            if path not in al:
                al.append(path)
                self.config.set("allowlist", al)
                self.refresh_settings_lists()

    def remove_allow_item(self):
        sel = self.allow_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        al = list(self.config.get("allowlist", []))
        if 0 <= idx < len(al):
            al.pop(idx)
            self.config.set("allowlist", al)
            self.refresh_settings_lists()

    # -------------------- QUEUE POLLING --------------------
    def _poll_queue(self):
        try:
            while True:
                kind, data = self.ui_queue.get_nowait()
                if kind == "scan_started":
                    self.scan_prog.start(10)
                    self.scan_status_lbl.configure(text=f"Running {data}...", fg=ACCENT)
                    self.btn_stop.configure(state="normal")
                    self.btn_pause.configure(state="normal", text="Pause")
                    self.add_activity(f"Started {data}.", ACCENT)

                elif kind == "scan_progress":
                    cur = data["current"]
                    if len(cur) > 105:
                        cur = "..." + cur[-102:]
                    self.scan_current_lbl.configure(text=cur)
                    self.scan_metrics_lbl.configure(
                        text=(
                            f"Scanned: {data['scanned']:,} files  |  Size: {format_bytes(data['bytes'])}  |  "
                            f"Threats: {data['threats']}  |  Quarantined: {data['quarantined']}  |  "
                            f"Skipped/Locked: {data['skipped']}  |  Speed: {data['rate']:.1f} files/s"
                        )
                    )

                elif kind == "scan_threat":
                    r: ScanResult = data
                    self.scan_results.append(r)
                    self.scan_tree.insert("", 0, values=(r.risk, r.threat_name, r.action, r.path, r.reason))
                    self.add_activity(f"Threat found ({r.action}): {os.path.basename(r.path)} [{r.threat_name}]", RED)
                    self.refresh_quarantine_table()

                elif kind == "scan_finished":
                    self.scan_prog.stop()
                    self.btn_stop.configure(state="disabled")
                    self.btn_pause.configure(state="disabled", text="Pause")
                    verb = "stopped" if data["stopped"] else "completed"
                    col = RED if data["threats"] > 0 else GREEN
                    self.scan_status_lbl.configure(
                        text=f"{data['mode']} {verb} in {data['elapsed']:.1f}s — {data['threats']} threat(s) found.",
                        fg=col
                    )
                    self.scan_current_lbl.configure(text="Done.")
                    self.scan_metrics_lbl.configure(
                        text=(
                            f"Scanned: {data['scanned']:,} files  |  Size: {format_bytes(data['bytes'])}  |  "
                            f"Threats: {data['threats']}  |  Quarantined: {data['quarantined']}  |  "
                            f"Skipped/Locked: {data['skipped']}  |  Speed: {data['rate']:.1f} files/s"
                        )
                    )
                    self.add_activity(
                        f"{data['mode']} {verb}: {data['scanned']:,} files scanned, {data['threats']} threat(s), {data['quarantined']} quarantined.",
                        col
                    )
                    self.refresh_dashboard()
                    self.refresh_quarantine_table()

                elif kind == "dg_clean":
                    r: ScanResult = data
                    self.add_dg_log(f"CLEAN: {os.path.basename(r.path)} ({format_bytes(r.size)})", "clean")
                    self.refresh_dashboard()

                elif kind == "dg_threat":
                    r: ScanResult = data
                    msg = f"THREAT BLOCKED: {os.path.basename(r.path)} -> {r.threat_name} | Action: {r.action}"
                    self.add_dg_log(msg, "threat")
                    self.add_activity(msg, RED)
                    self.scan_results.append(r)
                    self.scan_tree.insert("", 0, values=(r.risk, r.threat_name, r.action, r.path, r.reason))
                    self.refresh_quarantine_table()
                    self.refresh_dashboard()
                    messagebox.showwarning(
                        f"{APP_NAME} — Threat Blocked!",
                        f"Download Guard detected a suspicious file!\n\n"
                        f"File: {os.path.basename(r.path)}\n"
                        f"Threat: {r.threat_name}\n"
                        f"Risk: {r.risk}\n"
                        f"Action: {r.action}\n\n"
                        f"Reason: {r.reason}"
                    )
        except queue.Empty:
            pass
        self.root.after(100, self._poll_queue)

    def _on_close(self):
        if self.scan_worker and self.scan_worker.is_alive():
            if not messagebox.askyesno(APP_NAME, "A scan is still running. Stop it and exit?"):
                return
            self.scan_worker.stop_event.set()
            self.scan_worker.pause_event.set()
        self.guard.stop_event.set()
        self.root.destroy()


def main():
    if IS_WINDOWS:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
    root = tk.Tk()
    ShieldGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
