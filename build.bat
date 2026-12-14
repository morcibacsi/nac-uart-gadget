@echo off
:: Build nac-uart-gadget.
:: Output: build\nac-uart-gadget.uf2
setlocal
set BUILDDIR=%~dp0build
if not exist "%BUILDDIR%" mkdir "%BUILDDIR%"
cd /d "%BUILDDIR%"
cmake .. || exit /b 1
cmake --build .
