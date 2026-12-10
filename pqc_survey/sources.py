"""Download and load the two pinned inputs: the Tranco site list and the Chrome Root Store."""

from __future__ import annotations

import base64
import csv
import datetime as dt
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
import warnings
from pathlib import Path

from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning

from .chain import TrustStore, fingerprint

USER_AGENT = "pqc-cert-survey/0.1 (research measurement)"
TRANCO_API = "https://tranco-list.eu/api/lists"
TRANCO_DOWNLOAD = "https://tranco-list.eu/download/{list_id}/{top}"
GITILES = "https://chromium.googlesource.com/chromium/src"
CRS_DIR = "net/data/ssl/chrome_root_store"
CRS_FILES = ("root_store.certs", "root_store.textproto")


def _get(url: str, timeout: float = 60, tries: int = 3) -> bytes:
    """Fetch one input file. Retries a server error (Gitiles returns occasional 503s)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code < 500 or attempt == tries - 1:
                raise
            time.sleep(5 * (attempt + 1))
    raise AssertionError("unreachable")


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


# ---------- Tranco ----------

def fetch_tranco(data_dir: Path, top: int, list_id: str | None = None) -> Path:
    """Save the top `top` domains of one Tranco list, and its ID and creation date."""
    url = f"{TRANCO_API}/id/{list_id}" if list_id else f"{TRANCO_API}/date/latest"
    info = json.loads(_get(url))
    list_id = info["list_id"]
    body = _get(TRANCO_DOWNLOAD.format(list_id=list_id, top=top))
    data_dir.mkdir(parents=True, exist_ok=True)
    out = data_dir / f"tranco-{list_id}-top{top}.csv"
    out.write_bytes(body)
    meta = {
        "list_id": list_id,
        "created_on": info.get("created_on"),
        "permalink": f"https://tranco-list.eu/list/{list_id}/1000000",
        "download": TRANCO_DOWNLOAD.format(list_id=list_id, top=top),
        "top": top,
        "rows": len(load_sites(out)),
        "sha256": hashlib.sha256(body).hexdigest(),
        "fetched_at": _now(),
        "configuration": info.get("configuration"),
    }
    out.with_suffix(".json").write_text(json.dumps(meta, indent=2) + "\n")
    return out


def load_sites(path: Path) -> list[tuple[int, str]]:
    sites = []
    with open(path, newline="") as f:
        for row in csv.reader(f):
            if len(row) >= 2 and row[0].strip().isdigit():
                sites.append((int(row[0]), row[1].strip().lower()))
    return sites


def load_exclusions(path: Path) -> set[str]:
    if not path.exists():
        return set()
    out = set()
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.add(line)
    return out


# ---------- Chrome Root Store ----------

def _gitiles_json(url: str) -> dict:
    text = _get(url).decode()
    return json.loads(text.split("\n", 1)[1] if text.startswith(")]}'") else text)


def fetch_chrome_root_store(data_dir: Path, commit: str | None = None) -> Path:
    """Save root_store.certs and root_store.textproto from one Chromium commit."""
    if commit is None:
        commit = _gitiles_json(f"{GITILES}/+/refs/heads/main?format=JSON")["commit"]
    info = _gitiles_json(f"{GITILES}/+/{commit}?format=JSON")
    out = data_dir / f"chrome-root-store-{commit[:12]}"
    out.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for name in CRS_FILES:
        raw = base64.b64decode(_get(f"{GITILES}/+/{commit}/{CRS_DIR}/{name}?format=TEXT"))
        (out / name).write_bytes(raw)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    store = load_chrome_root_store(out)  # fails loudly if the files don't match
    meta = {
        "name": "Chrome Root Store",
        "source": f"{GITILES}/+/{commit}/{CRS_DIR}",
        "commit": commit,
        "commit_time": info.get("committer", {}).get("time"),
        "sha256": hashes,
        "trust_anchors": len(store.anchors),
        "fetched_at": _now(),
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    return out


def _anchor_hashes(textproto: str) -> list[str]:
    """sha256_hex values inside top-level `trust_anchors { ... }` blocks only."""
    hashes, block = [], None
    for line in textproto.splitlines():
        top = re.match(r"^(\w+)\s*\{", line)
        if top:
            block = top.group(1)
        elif line.startswith("}"):
            block = None
        elif block == "trust_anchors":
            m = re.match(r'^\s+sha256_hex:\s*"([0-9a-f]{64})"', line)
            if m:
                hashes.append(m.group(1))
    return hashes


def load_pem_bundle(path: Path) -> list[x509.Certificate]:
    with warnings.catch_warnings():
        # One Chrome root has a non-positive serial number; cryptography warns but parses it.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return x509.load_pem_x509_certificates(path.read_bytes())


def load_chrome_root_store(store_dir: Path) -> TrustStore:
    wanted = _anchor_hashes((store_dir / "root_store.textproto").read_text())
    certs = {fingerprint(c): c for c in load_pem_bundle(store_dir / "root_store.certs")}
    missing = [h for h in wanted if h not in certs]
    if missing:
        raise ValueError(f"{len(missing)} trust anchors have no certificate in root_store.certs")
    meta_path = store_dir / "meta.json"
    source = json.loads(meta_path.read_text()) if meta_path.exists() else {"name": str(store_dir)}
    return TrustStore([certs[h] for h in wanted], source)
