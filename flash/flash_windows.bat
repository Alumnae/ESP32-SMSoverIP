@echo off
setlocal
set "DIR=%~dp0"
set "PORT=%~1"

if "%PORT%"=="" (
  set /p PORT=Enter COM port (e.g. COM3): 
)

if "%PORT%"=="" (
  echo Usage: flash_windows.bat COMx
  exit /b 1
)

where esptool.exe >nul 2>&1
if %errorlevel%==0 (
  set "ESPTOOL=esptool.exe"
) else (
  set "ESPTOOL=python -m esptool"
)

echo Flashing ESP32-S3 on %PORT%...
%ESPTOOL% --chip esp32s3 --port %PORT% --baud 230400 ^
  --before default_reset --after hard_reset write_flash -z ^
  --flash_mode dio --flash_freq 80m --flash_size 16MB ^
  0x0000 "%DIR%bootloader.bin" ^
  0x8000 "%DIR%partitions.bin" ^
  0xe000 "%DIR%boot_app0.bin" ^
  0x10000 "%DIR%firmware.bin"

echo.
echo Done! If Wi-Fi is not configured, connect to AP ESP32-SMSoverIP (http://192.168.4.1/)
pause
