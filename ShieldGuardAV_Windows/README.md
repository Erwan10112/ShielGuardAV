# ShieldGuard AV (Windows 10 & 11)

Lightweight desktop antivirus built in pure Python (no coding or extra libraries required).

## Features Included
- **Full PC Scan** (scans all mounted drives), **Quick Scan**, and **Custom File/Folder Scan**
- **Real-Time Download Guard** (automatically watches `Downloads` + any folder you add, ignores unfinished `.crdownload`/`.part`/`.tmp` downloads until complete, then scans immediately!)
- **Quarantine Zone** (`%LOCALAPPDATA%\ShieldGuardAV\Quarantine`) — compresses, XOR-scrambles into `.sgq`, marks read-only, and removes the original file so suspicious items cannot run!
- **Restore & Permanent Delete** inside the Quarantine tab
- **Multi-layer Detection:**
  - SHA-256 & MD5 hash signatures (EICAR standard test + custom user hashes + `.txt` import)
  - Recursive `.zip` archive scanning (up to 2 levels deep with zip-bomb caps)
  - Double-extension traps (like `invoice.pdf.exe`) & Unicode RLO filename spoofing
  - Spoofed Windows executables (`MZ/PE`) hidden inside `.jpg`, `.pdf`, `.txt`, etc.
  - Heuristic script & binary rules (Defender tampering, shadow copy deletion, obfuscated PowerShell, LOLBin downloaders, destructive batch commands, fork bombs, etc.)
- **Protected OS Guard** — alerts instead of auto-quarantining core Windows files in `System32` / `SysWOW64` / `WinSxS`
- **Built-in Safe Demo Test button** to test Download Guard & Quarantine instantly with zero risk!

---

## How to Get `ShieldGuardAV.exe` (No Coding Needed!)

### Option 1: Double-Click Builder (Fastest on Windows 10/11)
1. Extract this entire ZIP into a folder.
2. If you don't already have Python, install Python 3.12 from https://www.python.org/downloads/ and **check "Add python.exe to PATH"**.
3. Double-click **`build_exe.bat`**.
4. Wait ~30–60 seconds — it installs PyInstaller, builds **`dist\ShieldGuardAV.exe`** with the shield icon, and opens the folder automatically!

### Option 2: Build the `.exe` in the Cloud with GitHub Actions (Zero Installs!)
1. Create a free GitHub repository and upload all files from this ZIP (keeping the `.github/workflows/build-exe.yml` folder intact!).
2. Go to the **Actions** tab → click **Build ShieldGuardAV Windows EXE** → click **Run workflow**.
3. Wait ~1 minute and download **`ShieldGuardAV-Windows-EXE`** from Artifacts — unzip to get **`ShieldGuardAV.exe`**!

### Option 3: Run Directly (No `.exe` Needed)
Just double-click `shieldguard_av.py` (or run `python shieldguard_av.py` in Command Prompt).

---

## How to Test Safely in a Virtual Machine
1. **Start with the Safe Demo Test:** Click **Run Safe Demo Test** inside ShieldGuard AV — it creates a harmless text file in `Downloads` and Download Guard catches and quarantines it automatically.
2. **Test the Industry-Standard EICAR File:** Inside your VM browser, visit https://www.eicar.org/download-anti-malware-testfile/ and try downloading `eicar.com`, `eicar.com.txt`, `eicar.com.zip`, and `eicar.com-2.zip`!
3. **Test Fake Double Extensions:** Create an empty file named `homework.pdf.exe` in `Downloads`.
4. **If testing anything else in a VM:** Take a VM **Snapshot** first, disconnect the VM's network adapter (or use Host-Only mode), and disable Shared Folders / Clipboard / Drag-and-Drop!

---

## Important Note
ShieldGuard AV is an **educational prototype**, NOT a replacement for Windows Defender or commercial antivirus products against real zero-day malware. Keep Windows Defender ON on your main PC!
