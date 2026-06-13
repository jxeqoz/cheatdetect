@echo off
setlocal
cd /d "%~dp0"
where cl >nul 2>nul
if errorlevel 1 (
  echo [!] Run this from a "x64 Native Tools Command Prompt for VS".
  exit /b 1
)
if not exist build mkdir build
cl /nologo /std:c++17 /O2 /EHsc /W3 /DNDEBUG ^
  /Iinclude ^
  src\main.cpp src\util.cpp src\pe.cpp src\scanner.cpp src\overlay.cpp src\handles.cpp src\memscan.cpp ^
  /Fe:build\cheatdetect.exe /Fo:build\ ^
  /link user32.lib bcrypt.lib
if errorlevel 1 ( echo [!] build failed & exit /b 1 )
echo [+] build\cheatdetect.exe
