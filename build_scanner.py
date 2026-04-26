import os
import subprocess
import sys

def build():
    print("Starting build process for Network Path Diagnostic Scanner...")
    
    # Ensure pyinstaller is installed
    try:
        import PyInstaller
    except ImportError:
        print("PyInstaller not found. Installing via pip...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])
    
    # PyInstaller compiler arguments
    # --onefile: Packages everything into a single .exe
    # --noconsole: Hides the command prompt window when the app runs
    # --uac-admin: Bakes an Administrator manifest into the .exe
    # --hidden-import=scapy: Ensures scapy is bundled correctly
    
    command = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",
        "--noconsole",
        "--uac-admin",
        "--hidden-import=scapy",
        "gui_scanner.py"
    ]
    
    print("\nExecuting PyInstaller command:")
    print(" ".join(command))
    
    try:
        subprocess.check_call(command)
        print("\n========================================================")
        print("Build complete! The executable is located in the 'dist' folder.")
        print("========================================================")
    except subprocess.CalledProcessError as e:
        print(f"\n[!] Build failed with error: {e}")

if __name__ == "__main__":
    build()
