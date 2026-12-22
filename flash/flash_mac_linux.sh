#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${1:-}"

if [[ -z "$PORT" ]]; then
  for cand in /dev/cu.usbserial-* /dev/cu.usbmodem* /dev/ttyUSB* /dev/ttyACM*; do
    if [[ -e "$cand" ]]; then
      PORT="$cand"
      break
    fi
  done
fi

if [[ -z "$PORT" ]]; then
  echo "未检测到串口 / No serial port detected."
  echo "用法 / Usage: $0 <SERIAL_PORT>  (e.g. /dev/cu.usbserial-310 or /dev/ttyUSB0)"
  exit 1
fi

if command -v esptool.py >/dev/null 2>&1; then
  ESPTOOL=(esptool.py)
elif command -v esptool >/dev/null 2>&1; then
  ESPTOOL=(esptool)
elif command -v uvx >/dev/null 2>&1; then
  ESPTOOL=(uvx --from esptool esptool.py)
else
  ESPTOOL=(python3 -m esptool)
fi

echo "正在刷入 ESP32-S3 ($PORT) / Flashing ESP32-S3 ($PORT)..."
"${ESPTOOL[@]}" --chip esp32s3 --port "$PORT" --baud 230400 \
  --before default_reset --after hard_reset write_flash -z \
  --flash_mode dio --flash_freq 80m --flash_size 16MB \
  0x0000 "$DIR/bootloader.bin" \
  0x8000 "$DIR/partitions.bin" \
  0xe000 "$DIR/boot_app0.bin" \
  0x10000 "$DIR/firmware.bin"

echo "完成 / Done! 若未配置 Wi-Fi，请连接热点 ESP32-SMSoverIP (http://192.168.4.1/)"
