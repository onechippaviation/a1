#!/usr/bin/env bash
# One-shot setup for the A1 Recorder on Linux Mint / Ubuntu / Debian.
# Run it as your normal user (NOT with sudo):   bash setup_linux.sh
set -e

if [ "$EUID" -eq 0 ]; then
  echo "Please run this as your normal user, not root. It will ask for your password when needed."
  exit 1
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -f "$HERE/a1_recorder.py" ] || [ ! -f "$HERE/a1_dashboard.py" ] || [ ! -f "$HERE/a1_guard.py" ] || [ ! -f "$HERE/a1_print.py" ] || [ ! -f "$HERE/dashboard.html" ]; then
  echo "a1_recorder.py, a1_dashboard.py, a1_guard.py, a1_print.py and dashboard.html must be in the same folder as this script."
  exit 1
fi

echo "=== A1 Recorder setup ==="
echo "You'll need the info from your printer's screen: Settings > Network (IP and Access Code)."
echo
read -rp "Printer IP address (e.g. 192.168.1.50): " IP
read -rp "Printer access code (8 characters): " CODE
read -rp "Printer serial number (optional, press Enter to skip): " SERIAL
DEFAULT_FOLDER="$HOME/Videos/A1Recorder"
read -rp "Where to save videos [$DEFAULT_FOLDER]: " FOLDER
FOLDER="${FOLDER:-$DEFAULT_FOLDER}"
read -rp "Max disk space to use, in GB [20]: " MAXGB
MAXGB="${MAXGB:-20}"

if [ -z "$IP" ] || [ -z "$CODE" ]; then
  echo "IP and access code are required."
  exit 1
fi

echo
echo ">>> Installing software (you may be asked for your password)..."
sudo apt-get update -qq || echo ">>> (apt reported a warning about one software source - continuing anyway)"
sudo apt-get install -y python3-venv python3-pip zip

APP="$HOME/a1recorder"
mkdir -p "$APP" "$FOLDER"
cp "$HERE/a1_recorder.py" "$HERE/a1_dashboard.py" "$HERE/a1_guard.py" "$HERE/a1_print.py" "$HERE/dashboard.html" "$APP/"
python3 -m venv "$APP/venv"
if ! "$APP/venv/bin/pip" install --quiet opencv-python-headless numpy paho-mqtt \
   || ! "$APP/venv/bin/python" -c "import cv2, numpy, paho.mqtt.client" 2>/dev/null; then
  echo ">>> The downloaded OpenCV doesn't work on this PC (common on very old machines)."
  echo ">>> Using the Linux Mint packages instead..."
  sudo apt-get install -y python3-opencv python3-numpy python3-paho-mqtt
  rm -rf "$APP/venv"
  python3 -m venv --system-site-packages "$APP/venv"
  "$APP/venv/bin/python" -c "import cv2, numpy, paho.mqtt.client" \
    || { echo "Could not get OpenCV working on this PC. Tell Claude what the error says."; exit 1; }
fi

echo ">>> Saving your settings..."
mkdir -p "$HOME/A1Recorder"
A1_IP="$IP" A1_CODE="$CODE" A1_SERIAL="$SERIAL" A1_FOLDER="$FOLDER" A1_MAXGB="$MAXGB" \
python3 - <<'PY'
import json, os
from pathlib import Path
cfg = {
    "ip": os.environ["A1_IP"],
    "access_code": os.environ["A1_CODE"],
    "serial": os.environ["A1_SERIAL"],
    "folder": os.environ["A1_FOLDER"],
    "segment_minutes": 5,
    "max_gb": float(os.environ["A1_MAXGB"]),
    "fps": 2,
    "only_while_printing": False,
    "autostart": True,
    "allow_controls": False,
}
p = Path.home() / "A1Recorder" / "config.json"
p.write_text(json.dumps(cfg, indent=2))
os.chmod(p, 0o600)
PY

echo ">>> Creating the export helper..."
cat > "$APP/export.sh" <<EOF
#!/usr/bin/env bash
# Usage: ~/a1recorder/export.sh 60   -> zips the last 60 minutes of video + events.log
MIN=\${1:-60}
cd "$FOLDER"
OUT="clip_\$(date +%Y%m%d_%H%M).zip"
(find . -maxdepth 1 -name 'A1_*.mp4' -mmin -"\$MIN" | sed 's|^\./||'; [ -f events.log ] && echo events.log) | zip -0 "\$OUT" -@
echo "Created $FOLDER/\$OUT"
EOF
chmod +x "$APP/export.sh"

echo ">>> Installing the background services..."
sudo tee /etc/systemd/system/a1recorder.service >/dev/null <<EOF
[Unit]
Description=A1 Recorder
After=network-online.target
Wants=network-online.target

[Service]
User=$USER
WorkingDirectory=$APP
ExecStart=$APP/venv/bin/python a1_dashboard.py --port 8090
Restart=always
RestartSec=10
KillSignal=SIGINT
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
EOF

# the dashboard replaces the old download-only page
sudo systemctl disable --now a1recorder-web.service >/dev/null 2>&1 || true
sudo rm -f /etc/systemd/system/a1recorder-web.service

echo ">>> Turning off sleep/suspend so it records 24/7..."
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null 2>&1 || true
sudo mkdir -p /etc/systemd/logind.conf.d
sudo tee /etc/systemd/logind.conf.d/a1recorder.conf >/dev/null <<EOF
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
EOF

sudo systemctl daemon-reload
sudo systemctl enable a1recorder.service
sudo systemctl restart a1recorder.service
sudo systemctl restart systemd-logind >/dev/null 2>&1 || true

sleep 12
echo
echo "=== Status ==="
journalctl -u a1recorder -n 5 --no-pager || true
TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
echo
echo "Done!"
echo "  Videos are saved in:   $FOLDER"
if [ -n "$TS_IP" ]; then
  echo "  Dashboard:             http://$TS_IP:8090   (open from any device on your Tailscale)"
else
  echo "  Tailscale isn't connected yet. Run 'sudo tailscale up', then the dashboard will appear on port 8090."
fi
echo "  Zip the last hour:     ~/a1recorder/export.sh 60"
echo "  Watch the live log:    journalctl -u a1recorder -f"
