# ScamWall intelligence model

A calibrated classifier that scores ANY domain for maliciousness from its
lexical/structural shape — the generalisation layer that catches novel domains
(DGA, fresh phishing, typosquats) no feed lists yet. It complements, and does
not replace, ScamWall's exact-match signed consensus.

## How it is wired
- Trained on ScamWall's OWN indexed intelligence: positives = the malicious
  domains in `/var/lib/scamwall/records` (the signed feeds), negatives = Tranco
  top sites. No maintained hosts-file block list is involved.
- `scamwall-intel-scan` (systemd timer, 15 min) scores the live DNS query
  stream (FTL). Novel high-scoring domains become candidates in the dashboard
  review queue (origin=intel), merged with the Suricata behavioural lane.
- Auto-block is deliberately conservative (operator policy): a domain is blocked
  automatically only when it is near-certain (prob >= 0.99) AND a fresh, low-
  volume, single-client, non-popular, publicly-resolvable domain. Everything
  else is a human decision. Blocks go to the resolver's LOCAL deny list
  (`pihole deny`), reversible, never into the signed consensus zone.

## Safety gates (why a probabilistic model is safe to auto-block here)
A lexical model is overconfident on long-digit/hex subdomains of legitimate
infrastructure (outlook.office365.com, Amazon Echo ids under a2z.com) and on
internal/niche names. The scanner never auto-blocks (and usually never surfaces):
- internal/reserved TLDs (.invalid/.local/.eth0/...) — no valid public suffix,
- popular registrable domains (Tranco allow-list `benign-etld1.txt`),
- locally-established or heavily-queried infra (volume cap + first-seen age),
- multi-client domains.

## Training (off-box; the resolver CPU is too small)
On a machine with CPU/RAM:
    pip install -r requirements.txt
    # positives.csv: "domain[,source_count]" from ScamWall records
    # benign.csv:    Tranco "rank,domain"
    python scamwall_intel.py index positives.csv benign.csv
    python scamwall_intel.py train            # writes scamwall-intel.joblib
    python scamwall_intel.py score novel-domain.xyz
Then ship `scamwall-intel.joblib` and the Tranco `benign-etld1.txt` to
`/var/lib/pinga53/intel/` on the resolver. Retrain on a schedule as the feeds
grow. Pin the same package versions (requirements.txt) off-box and on-box so the
pickle loads identically.

## Current model
OOF ROC-AUC ~0.95. At FPR<=0.1% the recall is ~0.57 — expected for lexical-only
features (it cannot flag malicious domains that look ordinary; the signed
consensus covers those). Its value is generalisation to novel domains plus
high-precision flags for review and near-certain auto-block.
