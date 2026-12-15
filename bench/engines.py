"""Measurement harness: realise a compose file with the two pinned engines.

Nothing is started and nothing is created:
  * Docker Compose 5.8.1: `config --format json` only (prints the model).
  * podman-compose 1.6.0: scripts/pc_effective.py (Phase 0, unchanged), which
    replaces every podman call with a recorder.
Both run with an empty environment (PATH, HOME only), the same as Phase 0.

This module is the oracle side of the bench. The ComposeScope core never
imports it.
"""
import json, os, pathlib, shutil, subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCKER = ROOT / ".engines/dc-5.8.1/docker-compose-darwin-aarch64"
PCPY = ROOT / ".engines/pc-1.6.0/bin/python"
PC_EFFECTIVE = ROOT / "scripts/pc_effective.py"
DOCKER_SHA256 = "775ddf9cfad37b21a29dd83707481d3806c2a83ed2139bc5f19543857d341d81"
PODMAN_SHA256 = "10df1662477a673dc803c03e89c1bc1fba6c8c091e716fb6c7dd09c0081e1255"
# Phase 3: older podman-compose releases, each in its own venv (PyYAML 6.0.5,
# python-dotenv 1.2.4, the same as 1.6.0). sha256 of podman_compose.py.
PODMAN_VERSIONS = {
    "1.6.0": PODMAN_SHA256,
    "1.5.0": "7a39883eda17dbf8473e8ebdfd7d27a893bd518ea9583eeaaafee3cca7e50338",
    "1.3.0": "678dc84f5d2bf04d8f1c07aabae93893288ceaf001d3b9020101331e9c9c29c9",
}


def podman_python(version="1.6.0"):
    if version not in PODMAN_VERSIONS:
        raise ValueError(f"no pinned podman-compose {version}")
    return ROOT / f".engines/pc-{version}/bin/python"


def _env(cwd):
    cfg = pathlib.Path(cwd) / ".dockercfg-empty"
    cfg.mkdir(exist_ok=True)
    return {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"),
            "DOCKER_CONFIG": str(cfg), "DOCKER_CLI_HINTS": "false", "LANG": "C.UTF-8"}


def run_docker(cwd, fname):
    r = subprocess.run([str(DOCKER), "-f", fname, "config", "--format", "json"], cwd=cwd,
                       capture_output=True, text=True, env=_env(cwd), timeout=120)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr.strip().splitlines() or ["?"])[-1][:400]}
    return {"ok": True, "model": json.loads(r.stdout),
            "warnings": [l for l in r.stderr.splitlines() if l.strip()][:20]}


def run_podman(cwd, fname, version="1.6.0"):
    r = subprocess.run([str(podman_python(version)), "-I", str(PC_EFFECTIVE), fname], cwd=cwd, capture_output=True,
                       text=True, env=_env(cwd), timeout=120)
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"harness: {type(e).__name__}: {r.stderr[-300:]}"}
    out.pop("podman_calls", None)
    return out


def stage(src_bytes, workdir, fname):
    """Copy one compose file into workdir/proj/<fname> (fresh directory)."""
    d = pathlib.Path(workdir) / "proj"
    if d.parent.exists():
        shutil.rmtree(d.parent)
    d.mkdir(parents=True)
    (d / fname).write_bytes(src_bytes)
    return d


def realise(src_bytes, workdir, fname):
    d = stage(src_bytes, workdir, fname)
    return {"docker": run_docker(d, fname), "podman": run_podman(d, fname)}
