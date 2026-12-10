"""Command line: fetch-list, fetch-roots, scan, analyze."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from . import sources

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m pqc_survey", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("fetch-list", help="download the top N of one Tranco list")
    f.add_argument("--top", type=int, default=10_000)
    f.add_argument("--list-id", help="a specific Tranco list ID (default: the latest list)")

    r = sub.add_parser("fetch-roots", help="download the Chrome Root Store at one Chromium commit")
    r.add_argument("--commit", help="Chromium commit (default: current main)")

    s = sub.add_parser("scan", help="one TLS handshake per site; writes handshakes.jsonl.gz")
    s.add_argument("--list", type=Path, required=True, help="a CSV saved by fetch-list")
    s.add_argument("--out", type=Path, help="run folder (default: results/<today>)")
    s.add_argument("--limit", type=int, help="scan only the first N sites of the list")
    s.add_argument("--concurrency", type=int, default=8)
    s.add_argument("--timeout", type=float, default=10.0)
    s.add_argument("--exclude", type=Path, default=ROOT / "exclude.txt")

    a = sub.add_parser("analyze", help="build paths offline; writes sites.csv and summary")
    a.add_argument("run_dir", type=Path)
    a.add_argument("--roots", type=Path, required=True, help="a folder saved by fetch-roots")

    args = p.parse_args(argv)

    if args.cmd == "fetch-list":
        out = sources.fetch_tranco(DATA, args.top, args.list_id)
        meta = json.loads(out.with_suffix(".json").read_text())
        print(f"{out}  (Tranco list {meta['list_id']}, created {meta['created_on']}, {meta['rows']} sites)")

    elif args.cmd == "fetch-roots":
        out = sources.fetch_chrome_root_store(DATA, args.commit)
        meta = json.loads((out / "meta.json").read_text())
        print(f"{out}  ({meta['trust_anchors']} roots, commit {meta['commit']}, {meta['commit_time']})")

    elif args.cmd == "scan":
        from .scan import run_scan

        if args.concurrency < 1 or args.concurrency > 16:
            p.error("--concurrency must be between 1 and 16")
        sites = sources.load_sites(args.list)
        excluded = sources.load_exclusions(args.exclude)
        seen: set[str] = set()
        chosen = []
        for rank, domain in sites:
            if domain not in seen and domain not in excluded:
                seen.add(domain)
                chosen.append((rank, domain))
        if args.limit:
            chosen = chosen[: args.limit]
        list_meta_path = args.list.with_suffix(".json")
        list_meta = json.loads(list_meta_path.read_text()) if list_meta_path.exists() else {}
        if args.limit:
            list_meta = {**list_meta, "top": min(args.limit, list_meta.get("top", args.limit))}
        out = args.out or ROOT / "results" / dt.date.today().isoformat()
        run_scan(chosen, out, args.concurrency, args.timeout, {
            "site_list": {**list_meta, "file": str(args.list)},
            "excluded_by_request": len(excluded & {d for _, d in sites}),
        })
        print(out)

    elif args.cmd == "analyze":
        from .analyze import run_analysis

        store = sources.load_chrome_root_store(args.roots)
        s = run_analysis(args.run_dir, store)
        d = s["denominator_ok_sites"]
        print(f"ok sites: {d}; affected: {s['affected']}; hybrid: {s['hybrid_x25519mlkem768']}; "
              f"outcomes: {s['outcomes']}")
        print(args.run_dir / "summary.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
