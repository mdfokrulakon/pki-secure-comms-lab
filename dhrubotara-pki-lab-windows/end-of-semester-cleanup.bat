@echo off
cd /d "%~dp0"
REM End-of-semester cleanup required by the course: destroys lab CA keys and removes the lab browser profile.
py -3 winlab.py destroy
pause
