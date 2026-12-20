@echo off
cd /d "%~dp0"
REM Opens the console in a SEPARATE throwaway Chrome/Edge profile that trusts only this lab root (course rule: never in your everyday browser/Windows).
py -3 winlab.py browser
