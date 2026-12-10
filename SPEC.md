# pqc-cert-survey: spec (draft, Dec 10, 2026, for Stephen's approval)

A small Python command-line tool that answers one question with data: **how many popular HTTPS sites
chain to a certification authority (CA) key on ECDSA P-256, and how many already support the hybrid
post-quantum key exchange X25519MLKEM768?** Nothing gets built until this spec is approved.

## Why, and what the browsers said

- **Chrome** (blog.google, Chrome Security Team, Dec 3, 2026) says it intends to stop trusting CA keys
  that use ECDSA P-256 (secp256r1) on **March 15, 2027**. After that date, visitors to a site whose
  certificate chains to a P-256 CA get a full-page interstitial. It tells operators to check whether
  any certificate in their chain has a P-256 CA key.
- **Edge** (blogs.windows.com, Kyle Pflug, Dec 4, 2026) says it plans to stop trusting P-256 keys in
  CA certificates on the same date, with a full-page warning, also in WebView2 apps. It tells sites to
  check the CA certificates in their chain, "including the root".
- Both recommend that sites also move **their own certificate's key** off P-256 and turn on
  **X25519MLKEM768**. Neither post distrusts site (leaf) keys, mentions P-384 or RSA, grandfathers
  older certificates, names affected CAs, or gives counts. This survey fills that last gap.

## Definition of "affected"

A site is **affected** when any **CA certificate** on its certification path (every intermediate,
plus the root it chains to, even if the server does not send the root) has an **ECDSA P-256 public
key**. That matches both posts. Three things are recorded separately and are *not* "affected":

- The site's own certificate key is P-256 (both posts recommend changing it, but neither distrusts it).
- A P-256 CA certificate appears in what the server sent but is not on the path to a trusted root.
- A CA certificate *signed with* a P-256 key, where its own key is not P-256 (that issuer is already
  counted on the path, so it is not double-counted).

The browsers say "intends" and "plans": the report calls these sites at risk under the announced
change, not broken.

## Site list and size

- **Default: the top 10,000 entries of the Tranco list**, one fixed list. Record its list ID and
  creation date in the run metadata and README so anyone can rerun the same list.
- Tranco lists registrable domains, not host names. Connect to the domain itself on port 443; if that
  fails at DNS or TCP, try `www.<domain>` once (this is the only retry).
- An exclusion file (`exclude.txt`) lets any operator who asks be removed from future runs.

## How the chain and the root are read

1. One TLS handshake, with certificate checking turned off *inside* the handshake so a misconfigured
   chain still yields data. Save every certificate the server sends (Python `get_unverified_chain()`).
2. Build the path **offline** from the site certificate, through the sent intermediates, to a root in a
   pinned trust store. Default store: a dated snapshot of the **Chrome Root Store**, the store of the
   browser that announced the change (Edge's Microsoft store is close but not identical; a Mozilla
   store run can be added for comparison). The store's source, date and SHA-256 go in the run metadata.
3. If the server does not send the root, the root is the trust-store certificate that completes the path.
   If several paths exist (cross-signed CAs), record the path OpenSSL builds and also flag whether any
   alternative path through the sent certificates touches a P-256 CA key.
4. If no path reaches a trusted root, the site is reported as `no_trusted_path` and left out of the
   headline share. The host-name check is recorded as a flag, not a failure.
5. Key type and size (RSA-2048, ECDSA P-256, P-384, Ed25519, ...) are read from each certificate with
   the `cryptography` package (one dependency, installed in a project virtual environment).

## How the key-exchange group is detected

Checked on this Mac on Dec 10, 2026: Python 3.15.2 with OpenSSL 4.1.0 can offer groups with
`SSLContext.set_groups()` (X25519MLKEM768 is available) and report the negotiated group with
`SSLSocket.group()`. One test handshake returned the group name and the full chain, so the same single
handshake records both. The client offers X25519MLKEM768 first, then X25519, P-256 and P-384, so a
server without hybrid support still completes the handshake. A site **supports the hybrid** when it
negotiates X25519MLKEM768. Fallback, if a later Python lacks `group()`: `openssl s_client -groups ...`,
which prints the negotiated TLS 1.3 group. Python, OpenSSL and the groups offered go in the run metadata.

## Polite scanning rules

- One TLS handshake per site (two only when the bare domain fails and `www.` is tried). No HTTP request
  is sent; the connection closes right after the handshake.
- At most 8 handshakes at once, a 10-second timeout each, no retries beyond the one above.
- Each domain is contacted once per run; the whole run is about 10,000 handshakes.
- Runs from Stephen's own connection, manually, not on a schedule.

## Failures

Every site gets exactly one outcome: `ok`, `dns_error`, `connect_error` (refused or unreachable),
`timeout`, `tls_error` (handshake alert or protocol mismatch, with the OpenSSL message), or
`no_trusted_path`. The summary lists the count for each, and the headline shares use **only `ok`
sites** as the denominator, with that denominator printed beside every percentage.

## Output files

`results/<run-date>/`:
- `sites.csv`, one row per site: rank, domain, host contacted, outcome, error text, TLS version,
  negotiated group, hybrid yes/no, leaf key type, then for each CA on the path (position, subject,
  key type, curve, sent or from the store), root subject, root key type, affected yes/no, P-256 in the
  sent chain off-path yes/no, host-name match yes/no.
- `summary.json` and `summary.md`: the headline numbers, failure counts, key-type tables, the CAs
  (by subject name) most often behind affected sites, and run metadata.
- `trust-store-p256.csv`: the roots in the pinned store whose own key is P-256 (no network needed).

## README results table (filled in only from a real run)

| Measure | Count | Share of `ok` sites |
|---|---|---|
| Sites in list / handshakes attempted / `ok` | | |
| Affected: a P-256 CA key on the path | | |
| ... of which the P-256 key is an intermediate / the root | | |
| Site's own key is P-256 (not affected, change recommended) | | |
| Negotiated X25519MLKEM768 | | |
| Failures by outcome | | |

Plus the list ID and date, the trust store and date, the run date, and the limits below.

## Limits, stated plainly in the README

- **A server may send different chains to different clients.** CDNs choose RSA or ECDSA certificates
  from what the client offers. This client offers what a current browser offers, but its result is one
  client's view, not every browser's.
- **The path a browser builds may differ** from the one built here: browsers can fetch missing
  intermediates, prefer other cross-signs, and use their own stores.
- **A site list is a sample.** The top 10,000 Tranco domains lean toward large, well-run sites; the
  share for the wider web may be higher or lower. No claim is made beyond the list scanned.
- **One date, one place.** Results are a snapshot from one network location on the run date.
- Bare domains that only serve HTTPS on another host name are counted as failures, not guessed.

## Commit and publishing rules

Commits are Stephen's alone (no Claude author or trailer). The README says the tool was "specified and
built with Claude Code". Numbers come only from a run's output files. Nothing is pushed to GitHub or made
public without Stephen's explicit yes.

## Decisions (Stephen approved the proposed defaults, Dec 10, 2026)

1. Name: `pqc-cert-survey`.
2. Site list: Tranco top 10,000 (list 382KL, created Dec 9, 2026, fetched Dec 10).
3. Totals only (Stephen, Dec 10, 2026): publish totals and per-CA tables, never per-site rows.
   `sites.csv` and the raw handshake file stay local (both are in `.gitignore`).
4. Trust store: the Chrome Root Store only (Chromium commit 4501c50431c3, 95 roots).
5. Concurrency 8, timeout 10 seconds.

## Where the build differs from this draft

- **Path building.** The draft said to record "the path OpenSSL builds". The tool uses its own path
  builder instead, so that every alternative path can be listed. It follows OpenSSL's default order:
  trust store first, then the sent certificates in the order they arrived. On a 100-site trial it agreed
  with `openssl verify` on 75 of 76 sites. On the remaining site, OpenSSL rejected an expired site
  certificate.
- **Expired site certificates** count as `no_trusted_path`, not `ok`, because a browser rejects them today.
- **One address per host.** The tool connects to the first address DNS returns, IPv4 first, so there
  is exactly one TCP connection per attempt.
- **Raw data is kept.** `handshakes.jsonl.gz` stores each handshake, so the analysis can be rerun
  offline (for example against another trust store) without contacting any site again.
- **Key shares.** The client sends key shares for both X25519MLKEM768 and X25519, as current browsers do.
- **Added after the first run:** affected sites split by whether the site certificate expires before
  March 15, 2027. Also added: an `unparsable_cert` outcome for certificates the parser rejects. The run
  had none, but one certificate with a malformed extension made the host-name check "unknown".
