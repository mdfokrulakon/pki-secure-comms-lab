@echo off
cd /d "%~dp0"
if not exist pki\issuing.crt ( py -3 winlab.py init )
start "" http://localhost:8800
py -3 winlab.py
