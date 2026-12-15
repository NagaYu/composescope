"""Realise probe files with one pinned podman-compose release (Phase 3).

  python3 -I bench/run_probes_version.py <version> <probe-dir> <scratch-workdir>

Writes <probe-dir>/observed-pc<version>.jsonl: {probe, podman}. The Docker side
is in <probe-dir>/observed.jsonl (Docker Compose 5.8.1, unchanged).
"""
import json, os, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import engines  # noqa: E402


def main(version, pdir, work):
    pdir, work = pathlib.Path(pdir), pathlib.Path(work)
    home = os.environ.get("HOME", "/nonexistent-home")
    with open(pdir / f"observed-pc{version}.jsonl", "w") as fh:
        for p in sorted(pdir.glob("*.yml")):
            d = engines.stage(p.read_bytes(), work / p.stem, "compose.yml")
            r = {"probe": p.name, "podman": engines.run_podman(d, "compose.yml", version)}
            s = json.dumps(r, sort_keys=True, default=str).replace(str(work), "/run").replace(home, "/HOME")
            fh.write(s + "\n")
            print(p.name, r["podman"].get("ok"), file=sys.stderr)


if __name__ == "__main__":
    main(*sys.argv[1:4])
