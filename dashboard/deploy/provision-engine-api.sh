#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# provision-engine-api.sh — give the dashboard a dedicated resolver-engine
# (Pi-hole/FTL) application password, using FTL's LOCAL CLI password
# (/etc/pihole/cli_pw). The engine's main web password is never read or changed.
#
# Idempotent: if an app password is already configured, it does nothing.
#
# usage: provision-engine-api.sh <dashboard.env> [api-base]
set -Eeuo pipefail
export LC_ALL=C
ENV="${1:?usage: provision-engine-api.sh <dashboard.env> [api-base]}"
export API="${2:-https://127.0.0.1:8443/api}"
CLIPW_FILE=/etc/pihole/cli_pw

[ -f "$ENV" ] || { echo "provision: $ENV not found — skipping"; exit 0; }
cur=$(grep -E '^PINGA53_PIHOLE_APP_PASSWORD=' "$ENV" 2>/dev/null | cut -d= -f2- || true)
[ -z "$cur" ] || { echo "provision: engine API app password already set — skipping"; exit 0; }
[ -r "$CLIPW_FILE" ] || { echo "provision: $CLIPW_FILE not readable (FTL running with cli_pw?) — skipping"; exit 0; }

CLIPW=$(cat "$CLIPW_FILE")
SID=$(curl -sk --max-time 8 -X POST -H 'Content-Type: application/json' \
      --data "{\"password\":\"$CLIPW\"}" "$API/auth" 2>/dev/null \
      | python3 -c "import sys,json;print(json.load(sys.stdin).get('session',{}).get('sid') or '')" 2>/dev/null || true)
[ -n "$SID" ] || { echo "provision: could not open a local FTL session — skipping"; exit 0; }

read APPPW HASH < <(curl -sk --max-time 8 -H "X-FTL-SID: $SID" "$API/auth/app" 2>/dev/null \
      | python3 -c "import sys,json;a=json.load(sys.stdin)['app'];print(a['password'],a['hash'])" 2>/dev/null || true)
[ -n "${APPPW:-}" ] && [ -n "${HASH:-}" ] || { echo "provision: could not mint app password — skipping"; exit 0; }
export APPPW HASH

# internal '$' in the BALLOON hash is literal under "$HASH" (no recursive expansion)
pihole-FTL --config webserver.api.app_pwhash "$HASH" >/dev/null 2>&1 \
  || { echo "provision: could not set app_pwhash — skipping"; exit 0; }

# allow app-password sessions to modify config (local DNS records, CNAMEs)
pihole-FTL --config webserver.api.app_sudo true >/dev/null 2>&1 || true

python3 - "$ENV" <<'PY'
import os, sys
p = sys.argv[1]; pw = os.environ["APPPW"]; api = os.environ["API"]
lines = open(p).read().splitlines(); seen = set(); out = []
for ln in lines:
    if ln.startswith("PINGA53_PIHOLE_API="):
        out.append("PINGA53_PIHOLE_API=" + api); seen.add("api")
    elif ln.startswith("PINGA53_PIHOLE_APP_PASSWORD="):
        out.append("PINGA53_PIHOLE_APP_PASSWORD=" + pw); seen.add("pw")
    else:
        out.append(ln)
if "api" not in seen: out.append("PINGA53_PIHOLE_API=" + api)
if "pw" not in seen: out.append("PINGA53_PIHOLE_APP_PASSWORD=" + pw)
open(p, "w").write("\n".join(out) + "\n")
PY
unset APPPW HASH
echo "provision: engine API app password provisioned"
