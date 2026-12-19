"""Command line: python -m composescope check FILE [options]

Reads the compose file and, unless --no-dotenv, the .env beside it; passes the
text to the pure core; prints the report. Never reads the process environment,
never starts an engine, never uses the network.

Exit status: 0 no difference, 1 differs, 2 cannot decide, 64 usage error.
"""
import argparse, json, pathlib, sys

from . import __version__
from .core import DEFAULT_PODMAN, PODMAN_VERSIONS, analyze, packs, render_json, render_text

EXIT = {"no_diff": 0, "diff": 1, "undecidable": 2}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="composescope", description=__doc__.splitlines()[0])
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ck = sub.add_parser("check", help="compare how the pinned engines realise one compose file")
    ck.add_argument("file")
    ck.add_argument("--env", action="append", default=[], metavar="KEY=VALUE",
                    help="declare an environment variable (repeatable); others count as unset")
    ck.add_argument("--project-dir", help="project directory name (default: the file's directory name)")
    ck.add_argument("--profile", action="append", default=[])
    ck.add_argument("--no-dotenv", action="store_true", help="ignore .env beside the file")
    ck.add_argument("--format", choices=("text", "json"), default="text")
    ck.add_argument("--podman", choices=PODMAN_VERSIONS, default=DEFAULT_PODMAN,
                    help="pinned podman-compose release to compare with (default %(default)s)")
    pk = sub.add_parser("packs", help="list the engine packs and their sha256")
    pk.add_argument("--podman", choices=PODMAN_VERSIONS, default=DEFAULT_PODMAN)
    a = ap.parse_args(argv)
    if a.cmd == "packs":
        for p in packs(a.podman):
            print(f"{p['id']}  sha256:{p['_sha256']}  artefact {p['artefact']['file']} {p['artefact']['sha256']}")
        return 0
    path = pathlib.Path(a.file)
    try:
        text = path.read_bytes().decode("utf-8", errors="replace")
    except OSError as e:
        print(f"composescope: {e}", file=sys.stderr)
        return 64
    env = {}
    for kv in a.env:
        k, eq, v = kv.partition("=")
        if not eq:
            print(f"composescope: --env expects KEY=VALUE, got {kv!r}", file=sys.stderr)
            return 64
        env[k] = v
    dotenv = None
    dp = path.parent / ".env"
    if not a.no_dotenv and dp.is_file():
        dotenv = dp.read_bytes().decode("utf-8", errors="replace")
    project_dir = a.project_dir or path.resolve().parent.name
    rep = analyze(text, name=path.name, env=env, dotenv=dotenv, project_dir=project_dir,
                  profiles=tuple(a.profile), podman=a.podman)
    sys.stdout.write(render_json(rep) if a.format == "json" else render_text(rep))
    for r in rep["reasons"]:
        if r.startswith("internal error"):
            print(f"composescope: {r}; reported as cannot decide", file=sys.stderr)
    return EXIT[rep["verdict"]]
