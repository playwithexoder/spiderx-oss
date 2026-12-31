@echo off
setlocal
cd /d "%~dp0"
if "%SPIDERX_OSS_PORT%"=="" set SPIDERX_OSS_PORT=5007
echo Starting SpiderX OSS v1.0.0 on http://127.0.0.1:%SPIDERX_OSS_PORT% ...
start "" "http://127.0.0.1:%SPIDERX_OSS_PORT%"
python app.py
pause
