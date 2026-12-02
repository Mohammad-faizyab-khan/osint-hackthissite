@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  python free_osint.py www.hackthissite.org --apex hackthissite.org --max-ips 5
) else (
  py -3 free_osint.py www.hackthissite.org --apex hackthissite.org --max-ips 5
)
echo.
echo Review the report and source access methods before submission.
pause
