#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Pinga53 intelligence layer: dedicated venv + the live-stream scanner + timer.
# The model (.joblib) is trained OFF-BOX (the resolver CPU is too small) and
# shipped to /var/lib/pinga53/intel/; see engine/intel/README.md.
set -Eeuo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)

install -d -o root -g scamwall -m 0750 /var/lib/pinga53/intel
install -d -m 0755 /usr/local/lib/pinga53
install -m 0644 "$ROOT/intel/scamwall_intel.py" /usr/local/lib/pinga53/scamwall_intel.py
install -m 0755 "$ROOT/scripts/scamwall-intel-scan" /usr/local/sbin/scamwall-intel-scan

python3 -m venv /opt/pinga53/intel/venv
/opt/pinga53/intel/venv/bin/pip install --quiet --upgrade pip
/opt/pinga53/intel/venv/bin/pip install --quiet -r "$ROOT/intel/requirements.txt"

install -m 0644 "$ROOT/systemd/pinga53-intel-scan.service" /etc/systemd/system/
install -m 0644 "$ROOT/systemd/pinga53-intel-scan.timer"   /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pinga53-intel-scan.timer
echo "provision-intel: venv + scanner + timer installed."
echo "  Train off-box, then ship scamwall-intel.joblib + benign-etld1.txt to /var/lib/pinga53/intel/."
