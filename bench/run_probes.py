"""Realise probe files with both pinned engines (no container started).

  python3 -I bench/run_probes.py <probe-dir> <scratch-workdir>

Writes <probe-dir>/observed.jsonl: one line per probe {probe, docker, podman}.
Local paths in the records are replaced by /run (as in the Phase 1 records).
"""
import json, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import engines  # noqa: E402


def main(pdir, work):
    pdir, work = pathlib.Path(pdir), pathlib.Path(work)
    with open(pdir / "observed.jsonl", "w") as fh:
        for p in sorted(pdir.glob("*.yml")):
            r = engines.realise(p.read_bytes(), work / p.stem, "compose.yml")
            r["probe"] = p.name
            s = json.dumps(r, sort_keys=True, default=str).replace(str(work), "/run")
            fh.write(s + "\n")
            print(p.name, r["docker"]["ok"], r["podman"].get("ok"), file=sys.stderr)


if __name__ == "__main__":
    main(*sys.argv[1:3])
