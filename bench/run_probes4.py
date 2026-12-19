"""Probe set 4 (0.5.0, FUZZ-AUDIT fixes): realise every bench/probes4/<group>/*.yml with the
pinned engines and record what each did, next to ComposeScope's verdict per pack.

    python3 bench/run_probes4.py            # all groups -> bench/probes4/<group>/observed.jsonl
    python3 bench/run_probes4.py keys name  # some groups

Each line: file, docker (ok | the error), the service fields Docker realised for the first
service, podman-compose 1.6.0 / 1.5.0 / 1.3.0 (ok | reject:<error> | svcerr:<error>), the
ComposeScope verdict and rules per pack, and the ComposeScope node depth. Paths in errors are
replaced by F. Containers are never started (docker `config`, podman recorder).

The schema matrix (bench/probes4/schema/*.jsonl) has its own generators in that folder.
"""
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bench"))
import engines as E  # noqa: E402
from composescope.core import analyze  # noqa: E402
from composescope import yamlio  # noqa: E402

P4 = ROOT / "bench" / "probes4"
RELEASES = ("1.6.0", "1.5.0", "1.3.0")


def _clean(s, d):
    s = str(s)
    for x in (os.path.realpath(d), str(d)):
        s = s.replace(x, "F")
    return s[:300]


def podman_state(r, d):
    if not r.get("ok"):
        return "reject:" + _clean(r.get("error"), d)
    for _, sv in sorted((r.get("services") or {}).items()):
        for c in sv.get("containers", []):
            if "error" in c:
                return "svcerr:" + _clean(c["error"], d)
    return "ok"


def one(path):
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    tmp = tempfile.mkdtemp()
    try:
        d = E.stage(path.read_bytes(), tmp, "compose.yml")
        dk = E.run_docker(d, "compose.yml")
        row = {"file": path.name, "docker": "ok" if dk["ok"] else _clean(dk["error"], d)}
        if dk["ok"]:
            svcs = (dk.get("model") or {}).get("services") or {}
            if svcs:
                first = sorted(svcs)[0]
                row["docker_service"] = {first: svcs[first]}
            row["docker_project"] = (dk.get("model") or {}).get("name")
        for v in RELEASES:
            row["p" + v] = podman_state(E.run_podman(d, "compose.yml", v), d)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    row["composescope_depth"] = yamlio.load(text).depth
    for v in RELEASES:
        rep = analyze(text, podman=v, project_dir="proj")
        row["cs" + v] = {"verdict": rep["verdict"], "rules": sorted({f["rule"] for f in rep["findings"]}),
                         "reasons": rep["reasons"][:2]}
    return row


def main(groups):
    for g in groups:
        files = sorted((P4 / g).glob("*.yml"))
        if not files:
            continue
        with ProcessPoolExecutor(8) as ex:
            rows = list(ex.map(one, files))
        with open(P4 / g / "observed.jsonl", "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
        print(f"{g}: {len(rows)} files")


if __name__ == "__main__":
    main(sys.argv[1:] or sorted(p.name for p in P4.iterdir() if p.is_dir() and p.name != "schema"))
