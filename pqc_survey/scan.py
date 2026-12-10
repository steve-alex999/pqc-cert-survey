"""The network part: one TLS handshake per site, nothing else.

Certificate checking is off inside the handshake so a broken chain still yields data;
the chain is checked offline by `analyze`. No HTTP request is sent: the connection is
closed as soon as the handshake completes.
"""

from __future__ import annotations

import base64
import concurrent.futures as cf
import datetime as dt
import gzip
import json
import platform
import socket
import ssl
import sys
import time
from pathlib import Path

from . import __version__

# Offer the hybrid first, with key shares for it and for X25519 (as current browsers do),
# then classical curves so a server without hybrid support still completes the handshake.
GROUPS = "*X25519MLKEM768:*X25519:secp256r1:secp384r1"
HYBRID_GROUP = "X25519MLKEM768"
ALPN = ["h2", "http/1.1"]
PORT = 443


def check_support() -> None:
    if not hasattr(ssl.SSLSocket, "group") or not hasattr(ssl.SSLContext, "set_groups"):
        raise SystemExit(
            "This Python cannot report the negotiated key-exchange group "
            "(needs SSLSocket.group, Python 3.15+). Use `openssl s_client -groups ...` instead."
        )
    if HYBRID_GROUP not in ssl.create_default_context().get_groups():
        raise SystemExit(f"{ssl.OPENSSL_VERSION} does not offer {HYBRID_GROUP}.")


def make_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_groups(GROUPS)
    ctx.set_alpn_protocols(ALPN)
    return ctx


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def handshake(host: str, timeout: float, ctx: ssl.SSLContext) -> dict:
    """One TCP connection and one TLS handshake to host:443. Never raises."""
    rec: dict = {"host": host, "time": _now()}
    start = time.monotonic()

    def done(outcome: str, stage: str, error: str = "") -> dict:
        rec.update(outcome=outcome, stage=stage, error=error[:300],
                   seconds=round(time.monotonic() - start, 3))
        return rec

    try:
        infos = socket.getaddrinfo(host, PORT, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as e:
        return done("dns_error", "dns", str(e))
    infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)  # one address, IPv4 preferred
    family, _, _, _, addr = infos[0]
    rec["ip"] = addr[0]

    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        try:
            sock.connect(addr)
        except TimeoutError:
            return done("timeout", "connect", "connect timed out")
        except OSError as e:
            return done("connect_error", "connect", str(e))

        sock.settimeout(max(0.5, timeout - (time.monotonic() - start)))
        try:
            tls = ctx.wrap_socket(sock, server_hostname=host)
        except TimeoutError:
            return done("timeout", "handshake", "handshake timed out")
        except ssl.SSLError as e:
            return done("tls_error", "handshake", e.reason or str(e))
        except OSError as e:
            return done("tls_error", "handshake", f"{type(e).__name__}: {e}")
        try:
            rec["tls_version"] = tls.version()
            rec["group"] = tls.group()
            rec["alpn"] = tls.selected_alpn_protocol()
            rec["chain"] = [base64.b64encode(der).decode() for der in tls.get_unverified_chain()]
        finally:
            tls.close()
        return done("ok", "done")
    finally:
        sock.close()


def scan_site(rank: int, domain: str, timeout: float, ctx: ssl.SSLContext) -> dict:
    """The bare domain first; `www.` once, only if the first try failed at DNS or TCP."""
    first = handshake(domain, timeout, ctx)
    rec = {"rank": rank, "domain": domain}
    if first["outcome"] in ("dns_error", "connect_error") or first.get("stage") == "connect":
        second = handshake(f"www.{domain}", timeout, ctx)
        second["first_attempt"] = {k: first.get(k) for k in ("host", "outcome", "error")}
        rec.update(second)
    else:
        rec.update(first)
    return rec


def read_records(path: Path) -> dict[str, dict]:
    """Latest record per domain from a (possibly multi-member) gzip JSON-lines file."""
    out: dict[str, dict] = {}
    if path.exists():
        with gzip.open(path, "rt") as f:
            for line in f:
                line = line.strip()
                if line:
                    rec = json.loads(line)
                    out[rec["domain"]] = rec
    return out


def run_scan(
    sites: list[tuple[int, str]],
    out_dir: Path,
    concurrency: int,
    timeout: float,
    run_meta: dict,
) -> Path:
    check_support()
    out_dir.mkdir(parents=True, exist_ok=True)
    records_path = out_dir / "handshakes.jsonl.gz"
    meta_path = out_dir / "run.json"

    done = read_records(records_path)
    todo = [(r, d) for r, d in sites if d not in done]
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    meta.update(run_meta)
    meta.setdefault("started_at", _now())
    meta.update(
        tool_version=__version__,
        python=sys.version.split()[0],
        openssl=ssl.OPENSSL_VERSION,
        platform=platform.platform(),
        groups_offered=GROUPS,
        alpn_offered=ALPN,
        concurrency=concurrency,
        timeout_seconds=timeout,
        sites_scheduled=len(sites),
    )
    meta_path.write_text(json.dumps(meta, indent=2) + "\n")
    print(f"{len(done)} already done, {len(todo)} to scan", file=sys.stderr)

    ctx = make_context()
    n = 0
    with gzip.open(records_path, "at") as out, cf.ThreadPoolExecutor(concurrency) as pool:
        futures = [pool.submit(scan_site, r, d, timeout, ctx) for r, d in todo]
        try:
            for fut in cf.as_completed(futures):
                out.write(json.dumps(fut.result()) + "\n")
                n += 1
                if n % 250 == 0 or n == len(todo):
                    out.flush()
                    print(f"  {n}/{len(todo)}", file=sys.stderr)
        except KeyboardInterrupt:
            pool.shutdown(cancel_futures=True)
            print("interrupted; rerun the same command to continue", file=sys.stderr)
            raise

    meta["finished_at"] = _now()
    meta["records"] = len(read_records(records_path))
    meta_path.write_text(json.dumps(meta, indent=2) + "\n")
    return records_path
