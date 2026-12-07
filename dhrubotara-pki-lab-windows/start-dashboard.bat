@echo off
REM Windows launcher: runs the dashboard inside WSL2 (Ubuntu). Project must live in the WSL home folder (see SETUP_WINDOWS.md).
wsl bash -lc "cd ~/dhrubotara-pki-lab && python3 dashboard/server.py"
