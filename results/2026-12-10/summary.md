# Results

Scanned 2026-12-10T17:22:26+00:00 to 2026-12-10T17:38:59+00:00 (UTC) from one network location.
Site list: Tranco list 382KL (created 2026-12-09T22:00:02.357680), top 10000.
Trust store: Chrome Root Store at commit 4501c50431c3ccf5ccf733c86661e5ceb30b121a (Thu Dec 10 16:53:07 2026), 95 roots, 3 of them with an ECDSA P-256 key.
Client: Python 3.15.2, OpenSSL 4.1.0 23 Oct 2026, groups offered `*X25519MLKEM768:*X25519:secp256r1:secp384r1`.

Percentages are of the sites in the `ok` row: handshake completed and the chain reached a root in the trust store.

| Measure | Count | Share of `ok` sites |
|---|---|---|
| Sites scanned | 10000 | |
| `ok` (denominator) | 7442 | |
| **Affected: an ECDSA P-256 CA key on the path** | 1621 | 21.8% |
| ... P-256 key on intermediate | 1605 | 21.6% |
| ... P-256 key on root | 0 | 0.0% |
| ... P-256 key on intermediate and root | 16 | 0.2% |
| Site's own key is P-256 (not affected; change recommended) | 2693 | 36.2% |
| **Negotiated X25519MLKEM768** | 4717 | 63.4% |
| Not affected, but a P-256 CA is on another valid path | 0 | 0.0% |

Top 1,000 only: 743 `ok` sites, 142 affected (19.1%), 476 hybrid (64.1%).

## Outcomes

| Outcome | Sites |
|---|---|
| `ok` | 7442 |
| `no_trusted_path` | 91 |
| `dns_error` | 1357 |
| `connect_error` | 730 |
| `timeout` | 215 |
| `tls_error` | 165 |
| `unparsable_cert` | 0 |

## Affected sites by certificate expiry (distrust date 2027-03-15)

| Site certificate | Affected sites | Share of affected |
|---|---|---|
| Expires before 2027-03-15 (must be replaced before then anyway) | 1595 | 98.4% |
| Still valid on 2027-03-15 | 26 | 1.6% |

Whether a replacement certificate is still affected depends on which CA key issues it; this scan does not measure that.

| P-256 CA certificates behind certificates still valid on the distrust date | Sites |
|---|---|
| Sectigo Public Server Authentication CA OV E36 (Sectigo Limited) | 9 |
| Amazon ECDSA 256 M04; Amazon Root CA 3 | 6 |
| Cloudflare TLS Issuing ECC CA 3 (SSL Corporation) | 3 |
| Amazon ECDSA 256 M01; Amazon Root CA 3 | 3 |
| Sectigo Public Server Authentication CA DV E36 (Sectigo Limited) | 2 |
| Amazon ECDSA 256 S18; Amazon Root CA 3 | 1 |
| Sectigo Public Server Authentication CA OV E40 (Sectigo Limited) | 1 |
| Amazon ECDSA 256 S17; Amazon Root CA 3 | 1 |

## ECDSA P-256 CA certificates behind affected sites

| CA certificate | Affected sites |
|---|---|
| WE1 (Google Trust Services) | 1384 |
| WE2 (Google Trust Services) | 169 |
| Amazon Root CA 3 | 16 |
| Sectigo Public Server Authentication CA OV E36 (Sectigo Limited) | 15 |
| Sectigo Public Server Authentication CA DV E36 (Sectigo Limited) | 11 |
| Cloudflare TLS Issuing ECC CA 3 (SSL Corporation) | 10 |
| ZeroSSL ECC DV SSL CA 2 (ZeroSSL GmbH) | 7 |
| Amazon ECDSA 256 M04 | 7 |
| Amazon ECDSA 256 M01 | 7 |
| Apple Public Server ECC CA 1 - G1 (Apple Inc.) | 3 |
| Apple Public EV Server ECC CA 1 - G1 (Apple Inc.) | 2 |
| InCommon ECC OV SSL CA 3 (InCommon, LLC) | 2 |
| Sectigo Public Server Authentication CA EV E36 (Sectigo Limited) | 1 |
| Amazon ECDSA 256 S18 | 1 |
| Sectigo Public Server Authentication CA OV E40 (Sectigo Limited) | 1 |
| Amazon ECDSA 256 S17 | 1 |

## Site key types (`ok` sites)

| Value | Sites |
|---|---|
| RSA-2048 | 4293 |
| ECDSA P-256 | 2693 |
| RSA-4096 | 293 |
| ECDSA P-384 | 115 |
| RSA-3072 | 48 |

## Root key types (`ok` sites)

| Value | Sites |
|---|---|
| ECDSA P-384 | 2659 |
| RSA-2048 | 2517 |
| RSA-4096 | 2250 |
| ECDSA P-256 | 16 |

## Negotiated groups (all completed handshakes)

| Value | Sites |
|---|---|
| X25519MLKEM768 | 4732 |
| x25519 | 2006 |
| secp256r1 | 697 |
| secp384r1 | 93 |
| (none) | 5 |

Limits: one client's view from one place on one date; a server may send other clients a different chain, and a browser may build a different path. See README.
