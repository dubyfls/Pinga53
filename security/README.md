# Pinga53 host & TLS hardening

Two operator tools that harden the box Pinga53 runs on and the TLS it serves.
They are the concrete realization of the project's host/network/TLS security
baseline: verify identity and transport, lock the host down, keep the clock and
DNS trustworthy, and stop abuse before it reaches the resolver or dashboard.
Both are single-file and dependency-light; run them from this `security/` dir.

## 1. `https_hardening.py` — TLS, HSTS, CAA, and Certificate Transparency

Audits and hardens the HTTPS surface (the dashboard, or any public name you
front Pinga53 with) and watches Certificate Transparency so a mis-issued cert
for your domain does not go unnoticed.

```bash
# read-only audit: cert expiry/issuer, CAA records, HSTS header, HTTP->HTTPS redirect
python3 security/https_hardening.py audit   example.com

# CT watch: flags NEW certs for your domain since last run (cron it daily)
python3 security/https_hardening.py monitor example.com

# set up Let's Encrypt + Nginx HSTS + renewal, and print the CAA record to add
sudo python3 security/https_hardening.py setup example.com --email you@x.com --www --apply
```

`audit` and `monitor` change nothing and are safe to run anywhere. `monitor` is
meant for cron:

```cron
0 7 * * * python3 /opt/pinga53/security/https_hardening.py monitor example.com --state /var/lib/pinga53/ct_seen.json
```

`setup --apply` runs certbot and edits Nginx, so it needs a **public** domain
that resolves to the host and reachable port 80 for the ACME challenge. Start
HSTS short (the tool prints a 300s header first) and only raise `max-age` and add
`preload` once every subdomain is on HTTPS. Add the printed CAA record at your
DNS host so only your CA may issue — this is the DNSSEC/CAA half of the baseline.

## 2. `clambot.py` — host firewall, bot/abuse protection, upload AV

Single-file defense for the host: an nftables ban/throttle ladder (ahead of any
UFW rules), honeypot and bot/tool/headless detection, bad-mail-domain scoring,
a proof-of-work gate, and ClamAV scanning of any upload path. It fails safe:
**it installs in dry-run and blocks nothing until you flip it on.**

```bash
# install packages, user, config, systemd units; allowlist your SSH IP; start in DRY-RUN
sudo python3 security/clambot.py install --admin-ip <your-ssh-ip>

sudo python3 security/clambot.py doctor --fix     # verify perms, nft, services
python3 security/clambot.py nginx                 # print the Nginx challenge snippet
tail -f /var/log/clambot/clambot.jsonl            # watch would_ban / would_throttle

# go live only after the dry-run log looks right:
#   set "dry_run": false in /etc/clambot.json
sudo systemctl restart clambot-helper clambot
sudo python3 security/clambot.py status
sudo python3 security/clambot.py unban <ip>       # release a ban
```

### Running it on the resolver itself
- Allowlist your management IP(s) **before** going live, or run `ufw allow from
  <ip>` (clambot imports UFW `ALLOW` rules as its allowlist every 5 min). Never
  flip `dry_run` off without your own IP allowlisted.
- ClamAV's `clamd` holds the signature set in memory (~1 GB). On a small resolver
  (e.g. an Atom with 2 GB) run clambot's firewall/bot features and point upload
  scanning at a bigger host, or skip `clamav-daemon` there — watch memory after
  install and before go-live.
- Keep the resolver reachable: clambot's nft table sits at priority -10, ahead of
  other chains, so a bad allowlist can lock you out. Test from a second session.

## Where this sits in the security baseline
- TLS/HSTS/redirect + CAA + CT monitoring → transport integrity and
  certificate-issuance control.
- nftables ladder + rate/throttle + honeypots + PoW → host firewall, abuse
  resistance, and fail-closed defaults.
- ClamAV on upload paths → untrusted-file handling.
- Pair with the OS baseline (CIS/OpenSCAP + Lynis), authenticated time (chrony +
  NTS), DNSSEC-validating resolvers, and TPM-sealed disk + host keys on any host
  that holds keys or serves production.

Production changes (certbot on a live domain, flipping clambot out of dry-run,
firewall edits on the running resolver) are deliberate steps: snapshot first,
keep a second session open, and verify DNS still resolves after each change.
