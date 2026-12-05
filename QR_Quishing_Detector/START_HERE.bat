@echo off
cd /d "%~dp0"
where py >nul 2>nul && (py run.py %* & goto :end)
python run.py %*
:end
pause
