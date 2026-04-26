# Reality Scanner

A network path diagnostic tool that helps detect two common censorship/traffic-shaping patterns:

- TCP/TLS interference (possible middlebox RST injection)
- UDP flow throttling (and whether port-hopping recovers performance)

The project includes:

- `gui_scanner.py`: CustomTkinter desktop app (primary UX)
- `realityscanner.py`: terminal/CLI diagnostic runner
- `build_scanner.py`: helper script to package the GUI into a Windows executable with PyInstaller

## What This Scanner Does

1. Runs a TCP handshake to a target host (default port 443).
2. Sends a crafted TLS ClientHello containing your SNI.
3. Sniffs for suspicious RST behavior.
4. Sends simulated UDP bursts and estimates throttling behavior.
5. Generates a recommendation:
   - UDP-QUIC path (when UDP is stable or recoverable)
   - TCP-TLS path (when UDP is degraded but TCP/TLS appears clean)

## Important Notes

- Administrative/root privileges are required for raw socket operations.
- The GUI auto-elevates to Administrator on Windows.
- On Windows, Npcap is required. The GUI can auto-download and launch the installer.
- This is a diagnostic utility. It does not guarantee full real-world throughput characteristics.

## 0 to 100 Setup Guide

## 0. Prerequisites

### Windows

- Python 3.10+ (recommended: 3.11)
- Administrator account permissions
- Internet access (for Npcap auto-install, if needed)

### Linux

- Python 3.10+
- Root/sudo access
- Tkinter system package installed

Ubuntu/Debian example:

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-tk
```

## 1. Clone or Open the Project

```bash
git clone <your-private-repo-url>
cd "new scanner -reality"
```

## 2. Create and Activate a Virtual Environment

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Linux/macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

## 3. Install Dependencies

Runtime only:

```bash
pip install -r requirements.txt
```

Runtime + build tooling:

```bash
pip install -r requirements-dev.txt
```

## 4. Run the GUI Scanner (Recommended)

```bash
python gui_scanner.py
```

- Enter target IP and target SNI.
- Click INITIATE SCAN.
- Review module-by-module output and final recommendation.

## 5. Run the CLI Scanner (Optional)

```bash
python realityscanner.py
```

Useful for quick terminal diagnostics and scripting.

## 6. Build a Windows Executable

```bash
python build_scanner.py
```

Output executable location:

- `dist/gui_scanner.exe` (or `dist/gui_scanner` on some platforms)

Run the built app as Administrator.

## 7. Troubleshooting

### A. Permission Errors / Raw Socket Errors

- Windows: run as Administrator.
- Linux: run with `sudo`.

### B. Npcap Missing on Windows

- Let GUI complete the auto-installer flow.
- If blocked by policy, install Npcap manually from official website.

### C. Import Errors

- Confirm virtual environment is active.
- Re-run dependency install:

```bash
pip install -r requirements-dev.txt
```

### D. Build Fails

- Ensure PyInstaller is installed.
- Delete `build/` and `dist/` then rebuild.

## 8. Project Hygiene (Already Applied)

This repository now includes:

- `.gitignore` for Python/build/editor artifacts
- `requirements.txt` and `requirements-dev.txt`
- this `README.md` as a complete operational guide

## 9. Publish to a Private GitHub Repository

You have two paths:

### Path A: GitHub CLI (Fastest)

1. Authenticate once:

```bash
gh auth login
```

2. Initialize repo locally (if not already initialized):

```bash
git init
git add .
git commit -m "Initial commit: Reality Scanner"
```

3. Create and push private repository:

```bash
gh repo create reality-scanner --private --source . --remote origin --push
```

### Path B: GitHub Website + Git Commands

1. Create a new private repo from GitHub web UI.
2. Run:

```bash
git init
git add .
git commit -m "Initial commit: Reality Scanner"
git branch -M main
git remote add origin <your-private-repo-url>
git push -u origin main
```

## 10. Suggested Next Improvements

- Add real packet-loss measurement based on response stats instead of simulated thresholds.
- Move scanner logic to a reusable core module and keep GUI/CLI as thin interfaces.
- Add unit tests for report recommendation logic.
- Add a signed release pipeline for executable distribution.
