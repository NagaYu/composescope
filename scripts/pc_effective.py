"""Effective configuration as podman-compose would realise it — without podman.

Run with the pinned podman-compose venv's python, cwd = the project directory:
    pc-1.6.0/bin/python -I pc_effective.py <compose-file> [more -f files]

Every subprocess call podman-compose would make goes through Podman.output /
Podman.run; both are replaced by recorders, so nothing is executed. Output is a
JSON document on stdout: {ok, error, project, services{...}, podman_calls}.
"""
import asyncio, json, sys, os

import podman_compose as pc

CALLS = []


async def fake_output(self, podman_args, cmd="", cmd_args=None):
    CALLS.append([*podman_args, cmd, *map(str, cmd_args or [])])
    # Pretend every queried object already exists and every listing is empty.
    if cmd == "volume" and (cmd_args or [None])[0] == "inspect":
        return b'[{"Name": "x"}]'
    return b"[]"


async def fake_run(self, podman_args, cmd="", cmd_args=None, log_formatter=None, **kw):
    CALLS.append([*podman_args, cmd, *map(str, cmd_args or [])])
    return 0


pc.Podman.output = fake_output
pc.Podman.run = fake_run


def split_args(args, cnt):
    """Group podman run args (options only, not the command) into compared fields."""
    args = [str(a) for a in args]
    cmd = cnt.get("command") or []
    if isinstance(cmd, str):
        cmd = pc.shlex.split(cmd)
    cut = len(args) - len(cmd) - 1
    if 0 <= cut < len(args) and args[cut] == str(cnt.get("image")):
        out_cmd = args[cut + 1:]
        args = args[:cut]
    else:
        out_cmd = None
    out = {"network": [], "env": [], "ports": [], "volumes": [], "requires": [], "other": []}
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "-p", "-v", "--mount") and i + 1 >= len(args):
            out["other"].append(a); break
        if a.startswith("--network="):
            out["network"].append(a[len("--network="):])
        elif a == "-e":
            out["env"].append(args[i + 1]); i += 1
        elif a == "-p":
            out["ports"].append(args[i + 1]); i += 1
        elif a == "-v":
            out["volumes"].append(args[i + 1]); i += 1
        elif a == "--mount":
            out["volumes"].append("mount:" + args[i + 1]); i += 1
        elif a.startswith("--requires="):
            out["requires"] = a[len("--requires="):].split(",")
        else:
            out["other"].append(a)
        i += 1
    out["command"] = out_cmd
    return out


async def main(files):
    comp = pc.podman_compose
    argv = ["--podman-path", "/nonexistent/podman", "--dry-run"]
    for f in files:
        argv += ["-f", f]
    argv += ["config"]
    comp.global_args = comp._parse_args(argv)
    comp.podman = pc.Podman(comp, "/nonexistent/podman", True, asyncio.Semaphore(1))
    comp._parse_compose_file()
    services = {}
    for cnt in comp.containers:
        svc = cnt["_service"]
        entry = services.setdefault(svc, {"containers": []})
        try:
            args = await pc.container_to_args(comp, cnt)
        except Exception as e:  # noqa: BLE001
            entry["containers"].append({"name": cnt["name"], "error": f"{type(e).__name__}: {e}"})
            continue
        entry["containers"].append({"name": cnt["name"], **split_args(args, cnt)})
        deps = sorted((d.name, d.condition.value) for d in cnt.get("_deps", []))
        entry["depends_on"] = deps
        entry["image"] = cnt.get("image")
    return {
        "ok": True,
        "project": comp.project_name,
        "default_net": comp.default_net,
        "networks": {k: pc.default_network_name_for_project(comp, k, (v or {}).get("external"))
                     for k, v in (comp.networks or {}).items()},
        "volumes": sorted((comp.vols or {}).keys()),
        "services": services,
        "service_names": sorted(comp.services.keys()),
        "container_count": len(comp.containers),
    }


if __name__ == "__main__":
    os.environ.pop("COMPOSE_PROJECT_NAME", None)
    try:
        res = asyncio.run(main(sys.argv[1:]))
    except SystemExit as e:
        res = {"ok": False, "error": f"SystemExit({e.code})"}
    except BaseException as e:  # noqa: BLE001
        res = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:300]}"}
    res["podman_calls"] = CALLS
    print(json.dumps(res, default=str, sort_keys=True))
