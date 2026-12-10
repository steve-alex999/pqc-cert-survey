"""Offline analysis: turn raw handshake records into sites.csv and the summary.

No network access happens here, so a run can be re-analysed (for example against
another trust store) without contacting any site again.
"""

from __future__ import annotations

import base64
import csv
import datetime as dt
import json
import warnings
from collections import Counter
from pathlib import Path

from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning

from .chain import (
    TrustStore,
    build_paths,
    fingerprint,
    hostname_matches,
    identity,
    is_p256,
    key_label,
    short_name,
    valid_at,
)
from .scan import HYBRID_GROUP, read_records

# Chrome (Dec 3, 2026) and Edge (Dec 4, 2026): P-256 CA keys stop being trusted on this date.
DISTRUST_DATE = "2027-03-15"

OUTCOMES = ["ok", "no_trusted_path", "dns_error", "connect_error", "timeout", "tls_error",
            "unparsable_cert"]

COLUMNS = [
    "rank", "domain", "host", "ip", "outcome", "error", "first_attempt",
    "tls_version", "group", "hybrid",
    "leaf_subject", "leaf_key", "leaf_issuer", "leaf_not_after", "leaf_valid_at_scan",
    "hostname_match", "certs_sent",
    "path", "root_subject", "root_key", "root_sent",
    "affected", "p256_ca_positions", "p256_ca_names",
    "p256_on_alternative_path", "p256_sent_off_path", "paths_found",
]


def _load_chain(rec: dict) -> list[x509.Certificate]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)  # non-positive serials
        return [x509.load_der_x509_certificate(base64.b64decode(c)) for c in rec.get("chain", [])]


def analyze_record(rec: dict, store: TrustStore) -> dict:
    row = {k: "" for k in COLUMNS}
    first = rec.get("first_attempt")
    row.update(
        rank=rec["rank"], domain=rec["domain"], host=rec.get("host", ""), ip=rec.get("ip", ""),
        outcome=rec["outcome"], error=rec.get("error", ""),
        first_attempt=f"{first['host']}: {first['outcome']}" if first else "",
    )
    if rec["outcome"] != "ok":
        return row

    group = rec.get("group") or ""
    row.update(tls_version=rec.get("tls_version", ""), group=group,
               hybrid=_yn(group == HYBRID_GROUP))
    chain = _load_chain(rec)
    if not chain:
        row.update(outcome="tls_error", error="server sent no certificate")
        return row

    when = dt.datetime.fromisoformat(rec["time"])
    leaf, sent = chain[0], chain[1:]
    row.update(
        leaf_subject=short_name(leaf.subject), leaf_key=key_label(leaf),
        leaf_issuer=short_name(leaf.issuer),
        leaf_not_after=leaf.not_valid_after_utc.date().isoformat(),
        leaf_valid_at_scan=_yn(valid_at(leaf, when)),
        hostname_match=_match(hostname_matches(leaf, rec["host"])),
        certs_sent=len(chain),
    )

    if not valid_at(leaf, when):
        # A browser rejects this certificate today, whatever its chain.
        row.update(outcome="no_trusted_path", error="site certificate not valid at scan time")
        return row

    paths = build_paths(leaf, sent, store, when)
    row["paths_found"] = len(paths)
    if not paths:
        row.update(outcome="no_trusted_path",
                   error=f"no path from {short_name(leaf.issuer)} to a {store.source.get('name', 'store')} root")
        return row

    primary = paths[0]
    root = primary[-1].cert
    sent_ids = {identity(c) for c in sent}
    on_path_ids = {identity(pc.cert) for pc in primary}
    p256 = [(i, pc) for i, pc in enumerate(primary) if is_p256(pc.cert)]
    positions = sorted({"root" if i == len(primary) - 1 else "intermediate" for i, _ in p256})
    row.update(
        path=" > ".join(f"{short_name(pc.cert.subject)} [{key_label(pc.cert)}, {pc.source}]"
                        for pc in primary),
        root_subject=short_name(root.subject), root_key=key_label(root),
        root_sent=_yn(identity(root) in sent_ids),
        affected=_yn(bool(p256)),
        p256_ca_positions="+".join(positions),
        p256_ca_names="; ".join(short_name(pc.cert.subject) for _, pc in p256),
        p256_on_alternative_path=_yn(any(is_p256(pc.cert) for p in paths[1:] for pc in p)),
        p256_sent_off_path=_yn(any(is_p256(c) and identity(c) not in on_path_ids for c in sent)),
    )
    return row


def _yn(value: bool) -> str:
    return "yes" if value else "no"


def _match(value: bool | None) -> str:
    return "unknown" if value is None else _yn(value)


def analyze_record_safe(rec: dict, store: TrustStore) -> dict:
    """analyze_record, but a certificate the parser rejects becomes its own outcome."""
    try:
        return analyze_record(rec, store)
    except ValueError as e:
        row = {k: "" for k in COLUMNS}
        row.update(rank=rec["rank"], domain=rec["domain"], host=rec.get("host", ""),
                   ip=rec.get("ip", ""), outcome="unparsable_cert",
                   tls_version=rec.get("tls_version", ""), group=rec.get("group") or "",
                   error=f"certificate could not be parsed: {e}"[:300])
        return row


def _pct(n: int, d: int) -> str:
    return f"{100 * n / d:.1f}%" if d else "n/a"


def summarize(rows: list[dict], store: TrustStore, run_meta: dict, list_meta: dict) -> dict:
    ok = [r for r in rows if r["outcome"] == "ok"]
    handshake_ok = [r for r in rows if r["outcome"] in ("ok", "no_trusted_path")]
    affected = [r for r in ok if r["affected"] == "yes"]

    def count(rs, key, value="yes"):
        return sum(1 for r in rs if r[key] == value)

    def subset(max_rank):
        sub = [r for r in ok if int(r["rank"]) <= max_rank]
        return {"ok": len(sub), "affected": count(sub, "affected"), "hybrid": count(sub, "hybrid")}

    # The site certificate must be replaced before it expires anyway; only certificates still
    # valid on the distrust date would meet the change unless replaced early.
    expiring = [r for r in affected if r["leaf_not_after"] < DISTRUST_DATE]
    lasting = [r for r in affected if r["leaf_not_after"] >= DISTRUST_DATE]

    ca_counter = Counter()
    for r in affected:
        for name in set(r["p256_ca_names"].split("; ")):
            ca_counter[name] += 1

    return {
        "run": run_meta,
        "site_list": list_meta,
        "trust_store": store.source,
        "sites_scanned": len(rows),
        "outcomes": {o: count(rows, "outcome", o) for o in OUTCOMES},
        "denominator_ok_sites": len(ok),
        "affected": len(affected),
        "affected_positions": dict(Counter(r["p256_ca_positions"] for r in affected)),
        "leaf_key_p256": count(ok, "leaf_key", "ECDSA P-256"),
        "hybrid_x25519mlkem768": count(ok, "hybrid"),
        "hybrid_among_all_completed_handshakes": {
            "completed": len(handshake_ok), "hybrid": count(handshake_ok, "hybrid")},
        "p256_on_alternative_path_only": sum(
            1 for r in ok if r["affected"] == "no" and r["p256_on_alternative_path"] == "yes"),
        "p256_sent_off_path": count(ok, "p256_sent_off_path"),
        "hostname_mismatch": count(ok, "hostname_match", "no"),
        "leaf_expired_at_scan": count(ok, "leaf_valid_at_scan", "no"),
        "top_1000": subset(1000),
        "leaf_keys": dict(Counter(r["leaf_key"] for r in ok).most_common()),
        "root_keys": dict(Counter(r["root_key"] for r in ok).most_common()),
        "tls_versions": dict(Counter(r["tls_version"] for r in handshake_ok).most_common()),
        "groups": dict(Counter(r["group"] for r in handshake_ok).most_common()),
        "p256_cas_behind_affected_sites": dict(ca_counter.most_common(25)),
        "distrust_date": DISTRUST_DATE,
        "affected_cert_expires_before_distrust": len(expiring),
        "affected_cert_valid_past_distrust": len(lasting),
        "p256_cas_behind_certs_valid_past_distrust": dict(
            Counter(r["p256_ca_names"] for r in lasting).most_common()),
        "store_roots_with_p256_keys": sum(1 for c in store.anchors if is_p256(c)),
        "store_roots": len(store.anchors),
    }


def summary_markdown(s: dict) -> str:
    d = s["denominator_ok_sites"]
    lst, run, ts = s["site_list"], s["run"], s["trust_store"]
    t1k = s["top_1000"]
    pos = s["affected_positions"]
    lines = [
        "# Results",
        "",
        f"Scanned {run.get('started_at', '?')} to {run.get('finished_at', '?')} (UTC) from one network location.",
        f"Site list: Tranco list {lst.get('list_id', '?')} (created {lst.get('created_on', '?')}), "
        f"top {lst.get('top', '?')}.",
        f"Trust store: {ts.get('name', '?')} at commit {ts.get('commit', '?')} "
        f"({ts.get('commit_time', '?')}), {s['store_roots']} roots, "
        f"{s['store_roots_with_p256_keys']} of them with an ECDSA P-256 key.",
        f"Client: Python {run.get('python', '?')}, {run.get('openssl', '?')}, "
        f"groups offered `{run.get('groups_offered', '?')}`.",
        "",
        "Percentages are of the sites in the `ok` row: handshake completed and the chain "
        "reached a root in the trust store.",
        "",
        "| Measure | Count | Share of `ok` sites |",
        "|---|---|---|",
        f"| Sites scanned | {s['sites_scanned']} | |",
        f"| `ok` (denominator) | {d} | |",
        f"| **Affected: an ECDSA P-256 CA key on the path** | {s['affected']} | {_pct(s['affected'], d)} |",
    ]
    for key in ("intermediate", "root", "intermediate+root"):
        n = pos.get(key, 0)
        lines.append(f"| ... P-256 key on {key.replace('+', ' and ')} | {n} | {_pct(n, d)} |")
    lines += [
        f"| Site's own key is P-256 (not affected; change recommended) | {s['leaf_key_p256']} | "
        f"{_pct(s['leaf_key_p256'], d)} |",
        f"| **Negotiated X25519MLKEM768** | {s['hybrid_x25519mlkem768']} | "
        f"{_pct(s['hybrid_x25519mlkem768'], d)} |",
        f"| Not affected, but a P-256 CA is on another valid path | "
        f"{s['p256_on_alternative_path_only']} | {_pct(s['p256_on_alternative_path_only'], d)} |",
    ]
    if (lst.get("top") or 0) > 1000:
        lines += [
            "",
            f"Top 1,000 only: {t1k['ok']} `ok` sites, {t1k['affected']} affected "
            f"({_pct(t1k['affected'], t1k['ok'])}), {t1k['hybrid']} hybrid "
            f"({_pct(t1k['hybrid'], t1k['ok'])}).",
        ]
    lines += [
        "",
        "## Outcomes",
        "",
        "| Outcome | Sites |",
        "|---|---|",
    ]
    lines += [f"| `{o}` | {n} |" for o, n in s["outcomes"].items()]
    a = s["affected"]
    lines += [
        "",
        f"## Affected sites by certificate expiry (distrust date {s['distrust_date']})",
        "",
        "| Site certificate | Affected sites | Share of affected |",
        "|---|---|---|",
        f"| Expires before {s['distrust_date']} (must be replaced before then anyway) | "
        f"{s['affected_cert_expires_before_distrust']} | {_pct(s['affected_cert_expires_before_distrust'], a)} |",
        f"| Still valid on {s['distrust_date']} | {s['affected_cert_valid_past_distrust']} | "
        f"{_pct(s['affected_cert_valid_past_distrust'], a)} |",
        "",
        "Whether a replacement certificate is still affected depends on which CA key issues it; "
        "this scan does not measure that.",
        "",
        "| P-256 CA certificates behind certificates still valid on the distrust date | Sites |",
        "|---|---|",
    ]
    lines += [f"| {name} | {n} |" for name, n in s["p256_cas_behind_certs_valid_past_distrust"].items()]
    lines += ["", "## ECDSA P-256 CA certificates behind affected sites", "",
              "| CA certificate | Affected sites |", "|---|---|"]
    lines += [f"| {name} | {n} |" for name, n in s["p256_cas_behind_affected_sites"].items()]
    for title, key in (("Site key types (`ok` sites)", "leaf_keys"),
                       ("Root key types (`ok` sites)", "root_keys"),
                       ("Negotiated groups (all completed handshakes)", "groups")):
        lines += ["", f"## {title}", "", "| Value | Sites |", "|---|---|"]
        lines += [f"| {k or '(none)'} | {v} |" for k, v in s[key].items()]
    lines += ["", "Limits: one client's view from one place on one date; a server may send other "
              "clients a different chain, and a browser may build a different path. See README.", ""]
    return "\n".join(lines)


def write_store_p256(store: TrustStore, path: Path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["subject", "sha256", "not_after"])
        for c in store.anchors:
            if is_p256(c):
                w.writerow([c.subject.rfc4514_string(), fingerprint(c),
                            c.not_valid_after_utc.date().isoformat()])


def run_analysis(run_dir: Path, store: TrustStore) -> dict:
    records = read_records(run_dir / "handshakes.jsonl.gz")
    rows = sorted((analyze_record_safe(r, store) for r in records.values()), key=lambda r: int(r["rank"]))
    with open(run_dir / "sites.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    run_meta = json.loads((run_dir / "run.json").read_text())
    list_meta = run_meta.get("site_list", {})
    summary = summarize(rows, store, run_meta, list_meta)
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (run_dir / "summary.md").write_text(summary_markdown(summary))
    write_store_p256(store, run_dir / "trust-store-p256.csv")
    return summary
