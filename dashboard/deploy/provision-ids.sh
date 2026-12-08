#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# provision-ids.sh — optional IDS component for Pinga53. Installs Suricata in
# passive IDS (alert) mode on the resolver's LAN interface, tuned for modest
# hardware: 2 capture threads, a trimmed high-value ET ruleset, and EVE logging
# pared to alerts/anomalies/stats (no per-flow/DNS spam). The dashboard reads
# /var/log/suricata/eve.json and surfaces alerts under IDS / IPS.
#
# Passive IDS only — it never sits inline, so it cannot drop traffic and cannot
# disrupt DNS. On a switched LAN the resolver sees its own traffic and the DNS
# queries clients send to it (malicious lookups, tunneling, C2-over-DNS). For
# full-LAN visibility, feed Suricata a SPAN/mirror port.
#
# usage: provision-ids.sh [interface]   (interface auto-detected if omitted)
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
Y=/etc/suricata/suricata.yaml

IFACE="${1:-}"
if [ -z "$IFACE" ]; then
  IFACE=$(ip -o -4 route show to default 2>/dev/null | awk '{print $5; exit}')
  [ -n "$IFACE" ] || IFACE=$(ip -o -4 addr show 2>/dev/null | awk '$2!="lo"{print $2; exit}')
fi
[ -n "$IFACE" ] || { echo "provision-ids: could not detect interface"; exit 1; }
SUBNET=$(ip -o -4 addr show dev "$IFACE" 2>/dev/null | awk '{print $4; exit}')
echo "provision-ids: interface=$IFACE subnet=$SUBNET"

command -v suricata >/dev/null 2>&1 || apt-get install -y suricata
cp -a "$Y" "$Y.pinga53.bak.$(date +%Y%m%d%H%M%S)" 2>/dev/null || true

python3 - "$Y" "$IFACE" "${SUBNET:-10.0.0.0/8}" <<'PY'
import sys, re
p, iface, subnet = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(p).read()
# HOME_NET: include the local subnet + RFC1918
s = re.sub(r'HOME_NET:\s*"\[[^"]*\]"',
           f'HOME_NET: "[{subnet},10.0.0.0/8,192.168.0.0/16,172.16.0.0/12]"', s, count=1)
# af-packet first interface + conservative settings
s = re.sub(r'(af-packet:\s*\n\s*-\s*interface:\s*)eth0', r'\1'+iface, s, count=1)
s = s.replace('- interface: '+iface+'\n    # Number of receive threads. "auto" uses the number of cores\n    #threads: auto',
              '- interface: '+iface+'\n    threads: 2\n    checksum-checks: no', 1)
# rule path where suricata-update writes
s = re.sub(r'(?m)^default-rule-path:\s*/etc/suricata/rules',
           'default-rule-path: /var/lib/suricata/rules', s)
# include local.rules
if 'local.rules' not in s:
    s = s.replace('\n  - suricata.rules', '\n  - suricata.rules\n  - local.rules', 1)
# EVE: keep only alert / anomaly / stats (drop flow + app-layer spam on a resolver)
for t in ['http','dns','tls','files','smtp','ftp','ssh','dnp3','smb','rdp','nfs',
          'tftp','ikev2','krb5','snmp','sip','dhcp','mqtt','netflow','dnp3']:
    s = re.sub(r'(?m)^(        - '+re.escape(t)+r':.*)$', r'#\1', s)
s = re.sub(r'(?m)^        - flow$', '#        - flow', s)
open(p, "w").write(s)
print("provision-ids: suricata.yaml tuned")
PY

# fetch rules, then trim to high-value ET threat categories (light on weak CPUs)
suricata-update || true
R=/var/lib/suricata/rules/suricata.rules
if [ -f "$R" ]; then
  [ -f "$R.full" ] || cp "$R" "$R.full"
  grep -E '^(alert|drop) ' "$R.full" | grep -iE \
    'ET (MALWARE|TROJAN|EXPLOIT|EXPLOIT_KIT|CNC|ATTACK_RESPONSE|WORM|COINMINER|CRYPTOMINER|PHISHING|MOBILE_MALWARE|CURRENT_EVENTS|SCAN|DOS|SHELLCODE|HUNTING|JA3)' \
    > "$R.trim" && mv "$R.trim" "$R"
  echo "provision-ids: ruleset trimmed to $(wc -l < "$R") rules"
fi
[ -f /var/lib/suricata/rules/local.rules ] || echo '# Pinga53 local IDS rules — add custom rules here' > /var/lib/suricata/rules/local.rules

# ---- Pinga53 customization: ScamWall threat intel + branded rules ----
# Branded rule pack (SID 53000000+): the ScamWall dataset rule attributes a
# scam/malware-domain lookup to the client that made it; plus DNS-tunneling.
HERE="$(cd "$(dirname "$0")" && pwd)"
install -D -m 0644 "$HERE/../engine/suricata/pinga53.rules" /var/lib/suricata/rules/pinga53.rules 2>/dev/null \
  || install -D -m 0644 "$HERE/pinga53.rules" /var/lib/suricata/rules/pinga53.rules 2>/dev/null || true
grep -q 'pinga53.rules' "$Y" || sed -i 's/^  - suricata.rules/  - suricata.rules\n  - pinga53.rules/' "$Y"
# dataset generator (ScamWall RPZ zones -> base64 Suricata string dataset) + refresh hook
install -d -m 0755 /var/lib/suricata/datasets
install -m 0755 "$HERE/../engine/scripts/pinga53-ids-dataset" /usr/local/sbin/pinga53-ids-dataset 2>/dev/null \
  || install -m 0755 "$HERE/pinga53-ids-dataset" /usr/local/sbin/pinga53-ids-dataset 2>/dev/null || true
[ -x /usr/local/sbin/pinga53-ids-dataset ] && /usr/local/sbin/pinga53-ids-dataset || true
# enable the command socket so dataset refreshes reload rules without a restart
python3 - "$Y" <<'PY'
import sys,re
p=sys.argv[1]; s=open(p).read()
s=re.sub(r'(?ms)^unix-command:\s*\n\s*enabled:\s*\w+','unix-command:\n  enabled: yes',s,count=1)
open(p,"w").write(s)
PY
# rebuild + reload the ScamWall dataset whenever ScamWall installs a new zone
ZU=/etc/systemd/system/pinga53-scamwall-zone-install.service
if [ -f "$ZU" ] && ! grep -q 'pinga53-ids-dataset' "$ZU"; then
  python3 - "$ZU" <<'PY'
import sys
p=sys.argv[1]; lines=open(p).read().splitlines(); done=False
for i in range(len(lines)-1,-1,-1):
    if lines[i].startswith("ExecStart=") and not done:
        lines.insert(i+1,"ExecStartPost=-/usr/local/sbin/pinga53-ids-dataset --reload"); done=True; break
open(p,"w").write("\n".join(lines)+"\n")
PY
fi

# force the interface via a systemd override (passive af-packet, this IFACE only)
mkdir -p /etc/systemd/system/suricata.service.d
cat > /etc/systemd/system/suricata.service.d/override.conf <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/suricata -D --af-packet=$IFACE -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid
Restart=on-failure
RestartSec=10
EOF
# ---- Pinga53 seal: keep the IDS from ever starving the resolver ----
# Resource caps: a Suricata blowup is confined to its cgroup (OOM-kills only
# Suricata, never FTL/Unbound), and it yields CPU to DNS.
install -D -m 0644 "$HERE/../engine/suricata/pinga53-caps.conf" \
  /etc/systemd/system/suricata.service.d/pinga53-caps.conf 2>/dev/null \
  || install -D -m 0644 "$HERE/pinga53-caps.conf" \
       /etc/systemd/system/suricata.service.d/pinga53-caps.conf 2>/dev/null || true
# enable the command socket so dashboard controls can reload without a restart
python3 - "$Y" <<'PY'
import sys,re
p=sys.argv[1]; s=open(p).read()
s=re.sub(r'(?ms)^unix-command:\s*\n\s*enabled:\s*\w+','unix-command:\n  enabled: yes',s,count=1)
open(p,"w").write(s)
PY
systemctl daemon-reload
systemctl enable --now suricata

# Seal eve.json so only root and the dashboard's group can read it (the install
# puts the dashboard user in the 'scamwall' group).
if getent group scamwall >/dev/null 2>&1; then
  chgrp scamwall /var/log/suricata 2>/dev/null && chmod 0750 /var/log/suricata 2>/dev/null || true
fi
# ---- Suricata -> ScamWall ingest (the feedback loop) --------------------------
# Sorts Pinga53 IDS alerts into live threat activity + a human-reviewed
# candidate queue the dashboard surfaces. Runs as root on a 5-minute timer.
for b in pinga53-suricata-ingest pinga53-ids-editjson; do
  install -m 0755 "$HERE/../engine/scripts/$b" /usr/local/sbin/$b 2>/dev/null \
    || install -m 0755 "$HERE/$b" /usr/local/sbin/$b 2>/dev/null || true
done
install -d -o root -g scamwall -m 0750 /var/lib/pinga53/ids
for u in pinga53-suricata-ingest.service pinga53-suricata-ingest.timer; do
  install -m 0644 "$HERE/../engine/systemd/$u" /etc/systemd/system/$u 2>/dev/null \
    || install -m 0644 "$HERE/$u" /etc/systemd/system/$u 2>/dev/null || true
done
systemctl daemon-reload
systemctl enable --now pinga53-suricata-ingest.timer 2>/dev/null || true
/usr/local/sbin/pinga53-suricata-ingest 2>/dev/null || true
echo "provision-ids: Suricata->ScamWall ingest installed, timer enabled (5m)"

echo "provision-ids: Suricata enabled on $IFACE, resource-capped, eve.json sealed (detect-engine build can take a few minutes on slow CPUs)"
