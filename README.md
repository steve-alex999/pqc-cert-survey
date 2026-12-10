# pqc-cert-survey

How many popular HTTPS sites will hit Chrome's and Edge's planned ECDSA P-256 CA distrust, and how
many already support the hybrid post-quantum key exchange X25519MLKEM768?

Specified by Stephen Guzzarlapudi and built with Claude Code. The full method is in [SPEC.md](SPEC.md).

## Background

On December 3, 2026 Chrome said it intends to stop trusting certification authority (CA) keys that use
ECDSA P-256 (secp256r1) on **March 15, 2027**. Microsoft Edge announced the same change for the same
date on December 4. After that date, visitors to a site whose certificate chains to a P-256 CA key get a
full-page warning. Both posts also ask sites to move their own keys off P-256 and to turn on
X25519MLKEM768. Neither post says how many sites are affected. This tool measures that for one site list.

## What counts as affected

A site is **affected** when any CA certificate on its certification path has an ECDSA P-256 public key.
That covers every intermediate, plus the root the path ends at, even when the server doesn't send the
root. A P-256 key on the site's own certificate is reported separately and is not counted as affected.

## Results (scan of December 10, 2026)

Site list: Tranco list [382KL](https://tranco-list.eu/list/382KL/1000000) (created Dec 9, 2026),
top 10,000. Trust store: Chrome Root Store at Chromium commit 4501c50431c3 (95 roots). Client: Python
3.15.2 with OpenSSL 4.1.0, from one network connection, 17:22 to 17:39 UTC.

The `ok` sites are those where the handshake completed and the chain reached a Chrome root.
Every percentage below is a share of those 7,442 sites.

| Measure | Count | Share of `ok` sites |
|---|---|---|
| Sites scanned | 10,000 | |
| `ok` | 7,442 | |
| **Affected: an ECDSA P-256 CA key on the path** | **1,621** | **21.8%** |
| ... P-256 key on an intermediate only | 1,605 | 21.6% |
| ... P-256 key on both an intermediate and the root | 16 | 0.2% |
| Site's own key is P-256 (not affected; change recommended) | 2,693 | 36.2% |
| **Negotiated X25519MLKEM768** | **4,717** | **63.4%** |
| Top 1,000 only: affected | 142 of 743 | 19.1% |
| Top 1,000 only: negotiated X25519MLKEM768 | 476 of 743 | 64.1% |

Two Google Trust Services intermediates, WE1 (1,384 sites) and WE2 (169), account for 1,553 of the
1,621 affected sites. The 16 sites with a P-256 root all chain through Amazon ECDSA 256 intermediates
to Amazon Root CA 3. The full list of P-256 CA certificates is in the run's `summary.md`. Three of the
95 Chrome roots have a P-256 key: Amazon Root CA 3, GlobalSign ECC Root CA - R4, and
e-Szigno Root CA 2017.

**Most affected certificates expire before the deadline anyway.** Of the 1,621 affected sites:
- 1,595 (98.4%) serve a certificate that expires before March 15, 2027, so it has to be replaced
  before the distrust date regardless. Whether the replacement is still affected depends on which CA
  key issues it, and this scan does not measure that. All 1,553 WE1 and WE2 sites are in this group.
- 26 (1.6%) serve a certificate that is still valid on March 15, 2027. These would meet the change
  unless replaced early. Their P-256 CA certificates are Sectigo E36/E40 (12 sites), Amazon's P-256
  intermediates under Amazon Root CA 3 (11) and Cloudflare TLS Issuing ECC CA 3 (3).

So the exposure is concentrated: roughly one in five of these sites chains to a P-256 CA today, but
almost all of it runs through two intermediates from one CA, on certificates that renew before the
deadline.

The other 2,558 sites failed:

| Outcome | Sites |
|---|---|
| `dns_error`: no address for the domain or `www.` (many Tranco entries are CDN, DNS or API domains with no website) | 1,357 |
| `connect_error` | 730 |
| `timeout` | 215 |
| `tls_error` | 165 |
| `no_trusted_path`: no chain to a Chrome root, or the site certificate was expired | 91 |

Other counts:
- 159 `ok` sites serve a certificate that does not name the host contacted. Per the spec, this is
  recorded but not counted as a failure.
- Three sites sent a P-256 CA certificate that is not on their path.
- No site had a P-256 CA on an alternative valid path when its primary path had none.
- 342 sites were reached only on the `www.` retry.

**Check:** for every one of the 7,533 sites whose handshake completed, the chain this tool built
matched `openssl verify` against the same roots: same verdict, same length, same root.

## How it works

1. `fetch-list` saves the top 10,000 domains of one dated [Tranco](https://tranco-list.eu) list, with
   its list ID.
2. `fetch-roots` saves the Chrome Root Store (`root_store.certs` and `root_store.textproto`) from one
   Chromium commit, with the commit ID and file hashes.
3. `scan` makes **one TLS handshake per site**. If the bare domain fails at DNS or TCP, it makes one more
   attempt to `www.<domain>`. It runs at most 8 handshakes at once with a 10-second timeout. The client
   offers X25519MLKEM768 first, then X25519, P-256 and P-384. The tool records the negotiated group and
   every certificate the server sends, then closes the connection. It sends no HTTP request.
4. `analyze` works offline. It builds the path from the site certificate, through the certificates
   sent, to a Chrome root. Like OpenSSL's default, it tries the trust store first and then the sent
   certificates in the order they arrived. It writes one CSV row per site and a summary.

On a 100-site trial, OpenSSL rejected one expired site certificate that this tool had accepted. Such
sites now count as `no_trusted_path`. After that change, the full run agreed with `openssl verify` on
all 7,533 completed handshakes.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pqc_survey fetch-list --top 10000
.venv/bin/python -m pqc_survey fetch-roots
.venv/bin/python -m pqc_survey scan --list data/tranco-<ID>-top10000.csv
.venv/bin/python -m pqc_survey analyze results/<date> --roots data/chrome-root-store-<commit>
.venv/bin/python -m unittest discover -s tests -t .
```

This needs Python 3.15 or later, which can report the negotiated group (`SSLSocket.group()`), and an
OpenSSL that offers X25519MLKEM768 (3.5 or later). An interrupted scan continues where it stopped when
you run the same command again. Domains listed in `exclude.txt` are never contacted.

## Output files (`results/<date>/`)

- `handshakes.jsonl.gz`: the raw record of each handshake, including the certificates sent. It is kept
  locally, so a run can be analysed again without contacting any site.
- `sites.csv`: one row per site, with the outcome, TLS version, group, site key, the full path with each
  certificate's key type, the root, and the affected flags. **Not published:** only totals and per-CA
  tables are released (decision of Dec 10, 2026). Anyone can run the tool against their own site.
- `summary.md` and `summary.json`: the headline numbers, failure counts, key-type tables, the P-256 CA
  certificates behind affected sites, and the run metadata (list ID and date, trust-store commit,
  Python and OpenSSL versions, groups offered).
- `trust-store-p256.csv`: the Chrome roots whose own key is P-256.

Every percentage is a share of the `ok` sites, meaning the handshake completed and the chain reached a
Chrome root. That count is printed beside each percentage. Failures are counted separately:
`dns_error`, `connect_error`, `timeout`, `tls_error`, and `no_trusted_path`, which includes an expired
site certificate, and `unparsable_cert` when the certificate parser rejects a certificate. Tranco ranks many domains that serve no website (CDN, DNS and API domains), so many
`dns_error` results are expected.

## Limits

- **A server may send different chains to different clients.** For example, CDNs pick an RSA or ECDSA
  certificate based on what the client offers. These results are one client's view.
- **A browser may build a different path.** Browsers fetch missing intermediates, ship extra
  intermediates, and choose among cross-signed paths in their own way. This tool uses only the
  certificates the server sent. It also flags sites where a P-256 CA lies on an alternative valid path.
- **The site list is a sample.** The top 10,000 Tranco domains lean toward large, well-run sites.
  Nothing here describes the wider web.
- **One date, one place.** Each run is a snapshot from one network location on one day.
- **The browsers' wording:** Chrome says it "intends to" make the change and Edge says it "plans to".
  This survey therefore reports sites as at risk under the announced change, not as broken.

## License

MIT, see [LICENSE](LICENSE).
