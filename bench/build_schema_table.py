"""Build composescope/schema_table.json from the schema matrix (bench/probes4/schema/matrix.jsonl).

docker  : "<location>|<shape>" -> Docker Compose's message, for the rows where Docker Compose
          rejects the value for its shape alone (not for the minimal file around it: a missing
          mount target, an undefined reference, a missing file). Strings and lists or mappings
          with content are left out (strings: the parsers in composescope/schema.py; content:
          the message is about the content), and so are schema-step rejections
          outside the paths compose-go rewrites first (composescope/schema.py checks those).
podman  : "<location>|<shape>" -> {release: "rej" | "?"} for the rows where podman-compose fails
          to load the file; "?" when the failure comes from the minimal file around the value.
measured: the locations the matrix covers (every shape of SHAPES at each).

Usage: python3 bench/build_schema_table.py   (deterministic; rewrites the JSON file)
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from composescope.schema import _skipped  # noqa: E402

SRC = ROOT / "bench" / "probes4" / "schema" / "matrix.jsonl"
OUT = ROOT / "composescope" / "schema_table.json"
RELEASES = ("1.6.0", "1.5.0", "1.3.0")

DOCKER_CONTEXT = re.compile(
    r"missing a mount target|missing a target port|path attribute|is required|must be set|must declare|"
    r"undefined|neither an image|no such file|not found|is a directory|is not a file|missing propert|"
    r"already defined|failed to cast")
PODMAN_CONTEXT = re.compile(r"KeyError: 'type'|target container port must be specified|missing networks|"
                            r"No such file|_deps|SystemExit|is not a directory")


def canon(loc):
    return tuple(loc.split("."))


def build():
    docker, podman, measured = {}, {}, set()
    rows = [json.loads(line) for line in SRC.read_text(encoding="utf-8").splitlines()]
    have = {(r["loc"], r["shape"]) for r in rows}
    by = {(r["loc"], r["shape"]): r for r in rows}
    for (loc, sh) in sorted(have):
        # list items measured without the plain string shape: the list's own ["zz"] row is it
        if loc.endswith(".0") and sh == "int0" and (loc, "str") not in have and (loc[:-2], "list_str") in by:
            r = dict(by[(loc[:-2], "list_str")], loc=loc, shape="str")
            rows.append(r)
    for r in rows:
        loc, sh = r["loc"], r["shape"]
        key = f"{loc}|{sh}"
        measured.add(loc)
        d = r["docker"]
        if d != "ok" and sh not in ("str", "str_empty") and not DOCKER_CONTEXT.search(d):
            msg = re.sub(r"^reject:", "", d)
            msg = re.sub(r"^validating F/compose\.yml: ", "", msg)
            schema_step = d.startswith("reject:validating")
            # a list or mapping with content: what Docker Compose says depends on the content
            content = sh in ("list_str", "map")
            if (not schema_step or _skipped(canon(loc))) and not content:
                docker[key] = msg[:160]
        fate = {}
        for v in RELEASES:
            p = r["p" + v]
            if p.startswith("reject:"):
                fate[v] = "?" if PODMAN_CONTEXT.search(p) else "rej"
        if fate:
            podman[key] = fate
    return {"source": "bench/probes4/schema/matrix.jsonl",
            "shapes": ["int0", "int1", "float", "bool_f", "bool_t", "null", "str", "str_empty", "list_empty",
                       "list_str", "map_empty", "map", "date1"],
            "measured": sorted(measured), "docker": dict(sorted(docker.items())),
            "podman": dict(sorted(podman.items()))}


if __name__ == "__main__":
    t = build()
    OUT.write_text(json.dumps(t, indent=0, sort_keys=False, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{OUT.relative_to(ROOT)}: {len(t['measured'])} locations, {len(t['docker'])} docker rows, "
          f"{len(t['podman'])} podman rows")
