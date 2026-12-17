@echo off
rem Tests, then builds dist\Harvest.exe
cd /d "%~dp0.."
set PYTHONPATH=src
python -m unittest discover -s tests || goto fail
python -m PyInstaller --noconfirm --onefile --windowed --name Harvest --collect-all tkinterdnd2 --paths src --specpath build src\harvest\__main__.py || goto fail
echo Done: dist\Harvest.exe
pause
exit /b 0
:fail
echo Build FAILED. Read the error above.
pause
exit /b 1
