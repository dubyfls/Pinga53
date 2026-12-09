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
