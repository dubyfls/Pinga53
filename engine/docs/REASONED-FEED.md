# Pinga53 reasoned block list (feed: `pinga53-reasoned`)

Pinga53 does not ship a maintained hosts list and it does not ship the model.
It ships the **output of system reasoning**: a signed block list where every
domain earned its place through feed consensus **and** automated model reasoning,
with that reasoning attached. A collected list is therefore demonstrably reasoned
— not somebody's opinion.

The reasoning model runs only on the Pinga53 lab (the factory). What it produces
is published here for installs to consume.

## Artifacts (served by the publisher)
`<feed-base>/pinga53/reasoned/`
- `pinga53-reasoned.evidence.json` — native ScamWall **signed evidence envelope**
  (ed25519, schema 2). The authoritative domain set; a ScamWall install ingests
  this through its normal decide/rpz path.
- `pinga53-reasoned.json` — the **rich reasoned list**: every domain with its
  `score`, the `feeds` that listed it, and human-readable `reasons`. Powers the
  "why is this blocked" view no plain blocklist offers.
- `pinga53-reasoned.json.sig` — detached ed25519 signature over the rich list.
- `SHA256SUMS`, `index.json` — checksums and metadata.

## Trust / verification
Both the envelope and the rich list are signed with the Pinga53 signer
(`key_id: pinga53-local-1`). The public key is published in the ScamWall
`signers.json`. Verify before use:
- envelope: `scamwall validate-feed` against your `signers.json` + `registry.json`;
- rich list: ed25519-verify `pinga53-reasoned.json` against `.sig` with that key.
Reject on signature or expiry (`ttl`) failure.

## Subscribing an install
1. Trust the Pinga53 signer key in your `signers.json` (authorise source id
   `pinga53-reasoned`).
2. Point your fetch at `<feed-base>/pinga53/reasoned/pinga53-reasoned.evidence.json`.
3. Verify, then run it through `scamwall decide` / `scamwall rpz` as a source.
   Blocking still obeys your local policy and allow-list; the feed is evidence,
   not an order.
4. Optionally mirror `pinga53-reasoned.json` so the dashboard can show the
   reasoning behind each blocked domain.

Each entry's reasons combine the consensus evidence ("listed by N independent
threat feeds: …") with the model's lexical reasoning ("suspicious TLD",
"brand/keyword impersonation", "high-entropy label", …). That pairing — evidence
plus machine reasoning — is the Pinga53 difference.

## Subscribing with `pinga53-reasoned-sync`

`scripts/pinga53-reasoned-sync.py` is the consumer: it fetches the feed, verifies
the ed25519 signature against the pinned Pinga53 key, checks freshness, and writes
a verified RPZ zone the resolver enforces. It **fails closed** — on any fetch,
signature, or staleness failure the existing zone is left untouched.

```bash
sudo apt install -y python3-cryptography
sudo install -m 0755 scripts/pinga53-reasoned-sync.py /usr/local/sbin/pinga53-reasoned-sync

# config: copy the template, set feed_base and the pinga53-local-1 public_key_b64
# (copy it from your scamwall signers.json), and the reload command
sudo install -m 0644 engine/config/reasoned-sync.example.json /etc/pinga53/reasoned-sync.json
sudoedit /etc/pinga53/reasoned-sync.json

pinga53-reasoned-sync verify      # fetch + verify only, writes nothing
sudo pinga53-reasoned-sync sync   # verify + write the RPZ zone
```

Load the zone in Unbound (once), then let the timer keep it fresh:

```
# /etc/unbound/unbound.conf.d/pinga53-reasoned.conf
rpz:
    name: "pinga53reasoned.rpz"
    zonefile: "/etc/unbound/rpz/pinga53-reasoned.zone"
    rpz-action-override: nxdomain
    rpz-log: yes
    rpz-log-name: "pinga53-reasoned"
```

```bash
sudo install -m 0644 engine/systemd/pinga53-reasoned-sync.service /etc/systemd/system/
sudo install -m 0644 engine/systemd/pinga53-reasoned-sync.timer   /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now pinga53-reasoned-sync.timer
```

The zone honors your local allowlist (`/var/lib/scamwall/allowlist.json`): an
allowlisted domain is never written. Every entry on the list is one Pinga53's
system reasoning decided — the signature proves it came from Pinga53 unaltered.
