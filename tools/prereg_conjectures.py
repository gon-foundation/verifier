"""Pilot: preregistration of open biological hypotheses before any lab result.

Each hypothesis is a page of the Claude Conjectures catalogue
(https://conjectures.claude.com). The page is fixed by its earliest archived
copy in the Internet Archive (a 200 snapshot), taken byte for byte as the
archive serves it in raw ("id_") form, and by the sha256 of those bytes.

The list of registrations is written as canonical JSON (manifest.json). An
RFC 3161 time-stamp token from an outside Time-Stamp Authority (FreeTSA) over
the manifest shows that the list existed at that time. A lab's later result
can then name the registration's sha256, and anyone can check that the
hypothesis it tested was fixed before the result.

    python tools/prereg_conjectures.py register ID [ID ...]   # writes the report
    python tools/prereg_conjectures.py verify [DIR]           # re-checks everything

Needs network access (web.archive.org; freetsa.org only for register) and
openssl for the time-stamp. Nothing here is signed by the catalogue or by a lab.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "reports" / "prereg-conjectures-2026-12-22"
CATALOGUE = "https://conjectures.claude.com/genome-gazing/{}"
CDX = "https://web.archive.org/cdx/search/cdx?url={}&output=json&filter=statuscode:200"
RAW = "https://web.archive.org/web/{}id_/{}"
TSA = "https://freetsa.org/tsr"
UA = {"User-Agent": "gravit-verifier-prereg-pilot/0.1"}


def get(url: str, data: bytes | None = None, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def earliest_snapshot(url: str) -> str:
    rows = json.loads(get(CDX.format(url.split("://", 1)[1])) or b"[]")
    stamps = sorted(r[1] for r in rows[1:])
    if not stamps:
        raise SystemExit(f"{url}: no archived copy; archive it first (web.archive.org/save)")
    return stamps[0]


def title_of(raw: bytes) -> str:
    import gzip
    try:
        text = gzip.decompress(raw).decode("utf-8", "replace")
    except OSError:
        text = raw.decode("utf-8", "replace")
    m = re.search(r"<title>(.*?)</title>", text, re.S)
    import html
    return html.unescape(m.group(1)).split(" · ")[0].strip() if m else ""


def canonical(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def register(ids: list[str]) -> int:
    regs = []
    for cid in ids:
        url = CATALOGUE.format(cid)
        ts = earliest_snapshot(url)
        archive = RAW.format(ts, url)
        raw = get(archive)
        regs.append({"conjecture": cid, "url": url, "title": title_of(raw), "archive_url": archive,
                     "archived_at": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}T{ts[8:10]}:{ts[10:12]}:{ts[12:14]}Z",
                     "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    REPORT.mkdir(parents=True, exist_ok=True)
    manifest = {"pilot": "prereg-conjectures", "version": 1, "registrations": regs}
    (REPORT / "manifest.json").write_bytes(canonical(manifest))
    tsq = subprocess.run(["openssl", "ts", "-query", "-data", str(REPORT / "manifest.json"), "-sha256", "-cert"],
                         check=True, capture_output=True).stdout
    (REPORT / "manifest.tsq").write_bytes(tsq)
    (REPORT / "manifest.tsr").write_bytes(get(TSA, tsq, {"Content-Type": "application/timestamp-query"}))
    return verify(REPORT)


def verify(d: Path) -> int:
    manifest = json.loads((d / "manifest.json").read_bytes())
    ok = True
    for r in manifest["registrations"]:
        h = hashlib.sha256(get(r["archive_url"])).hexdigest()
        good = h == r["sha256"]
        ok &= good
        print(f"conjecture {r['conjecture']}: archived copy {'matches' if good else 'DIFFERS'} sha256 {r['sha256'][:16]}")
    v = subprocess.run(["openssl", "ts", "-verify", "-data", str(d / "manifest.json"), "-in", str(d / "manifest.tsr"),
                        "-CAfile", str(d / "tsa" / "cacert.pem"), "-untrusted", str(d / "tsa" / "tsa.crt")],
                       capture_output=True, text=True)
    t = subprocess.run(["openssl", "ts", "-reply", "-in", str(d / "manifest.tsr"), "-text"],
                       capture_output=True, text=True).stdout
    when = next((ln.split(":", 1)[1].strip() for ln in t.splitlines() if ln.startswith("Time stamp:")), "?")
    good = v.returncode == 0 and "Verification: OK" in (v.stdout + v.stderr)
    ok &= good
    print(f"time-stamp over manifest.json: {'OK' if good else 'FAILED'}, {when}")
    return 0 if ok else 1


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "register" and len(a) > 1:
        sys.exit(register(a[1:]))
    if a and a[0] == "verify":
        sys.exit(verify(Path(a[1]) if len(a) > 1 else REPORT))
    print(__doc__)
    sys.exit(2)
