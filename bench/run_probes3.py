"""Phase 3 probes: realise each probe directory (compose.yml and, where present,
.env) with Docker Compose 5.8.1 and the three pinned podman-compose releases,
and record ComposeScope's findings for each release pack. No container started.

  python3 -I bench/run_probes3.py <scratch-workdir>

Writes bench/probes3/observed.jsonl: one line per probe
{probe, docker, podman: {version: record}, composescope: {version: {verdict, findings}},
 score: {version: {findings: [[rule, oracle status]], unattributed: [measured divergence]}}}
scored with bench/oracle.py as in bench/evaluate.py.
Local paths are replaced by /run and HOME by /HOME, as in the earlier records.
"""
import json, os, pathlib, shutil, sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
import engines  # noqa: E402
import oracle as O  # noqa: E402
import yaml  # noqa: E402
from composescope.core import PODMAN_VERSIONS, analyze  # noqa: E402

PDIR = HERE / "probes3"


def dotenv_pairs(text):
    out = {}
    for line in (text or "").splitlines():
        k, eq, v = line.partition("=")
        if eq and not k.startswith("#"):
            out[k.strip()] = v.strip()
    return out


def stage(src, workdir):
    d = pathlib.Path(workdir) / "proj"
    if d.parent.exists():
        shutil.rmtree(d.parent)
    d.mkdir(parents=True)
    for f in ("compose.yml", ".env"):
        if (src / f).is_file():
            shutil.copyfile(src / f, d / f)
    return d


def main(work):
    work = pathlib.Path(work)
    home = os.environ.get("HOME", "/nonexistent-home")
    with open(PDIR / "observed.jsonl", "w") as fh:
        for p in sorted(x for x in PDIR.iterdir() if x.is_dir()):
            d = stage(p, work / p.name)
            rec = {"probe": p.name, "docker": engines.run_docker(d, "compose.yml"), "podman": {},
                   "composescope": {}}
            text = (p / "compose.yml").read_text()
            dotenv = (p / ".env").read_text() if (p / ".env").is_file() else None
            for v in PODMAN_VERSIONS:
                rec["podman"][v] = engines.run_podman(d, "compose.yml", v)
                rep = analyze(text, dotenv=dotenv, project_dir="proj", podman=v)
                rec["composescope"][v] = {"verdict": rep["verdict"],
                                          "findings": sorted({f["rule"] for f in rep["findings"]})}
                O.set_podman(v)
                orec = {"docker": rec["docker"], "podman": rec["podman"][v],
                        "podman_process_env": {k: x for k, x in dotenv_pairs(dotenv).items() if k.startswith("PODMAN_")}}
                st = sorted({(f["rule"], O.check_finding(f, orec)[0]) for f in rep["findings"] + rep["systematic"]})
                raw = yaml.safe_load(text)
                un = [list(dv) for dv in O.measured_divergences(orec, raw)
                      if dv[0] not in ("artefact", "both_reject") and not any(O.covers(f, dv) for f in rep["findings"])]
                rec.setdefault("score", {})[v] = {"findings": [list(x) for x in st], "unattributed": un}
            s = json.dumps(rec, sort_keys=True, default=str).replace(str(work), "/run").replace(home, "/HOME")
            fh.write(s + "\n")
            print(p.name, rec["docker"]["ok"], {v: r.get("ok") for v, r in rec["podman"].items()},
                  rec["score"], file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1])
