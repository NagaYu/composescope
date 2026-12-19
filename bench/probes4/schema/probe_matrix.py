import sys, json, pathlib, tempfile, os
ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "bench"))
import yaml
import engines as E
import schema_locs as L
from concurrent.futures import ProcessPoolExecutor
SHAPES = {"int0": "0", "int1": "1", "float": "1.5", "bool_f": "false", "bool_t": "true", "null": "~",
          "str": "zz", "str_empty": '""', "list_empty": "[]", "list_str": "[zz]", "map_empty": "{}",
          "map": "{zz: zz}", "date1": "2001-1-2"}
PH = "VVPLACEHOLDERVV"
def doc_for(loc):
    if loc[0] == "jobs" and len(loc) > 2:
        return None
    root = {}
    if loc[0] != "services":
        root["services"] = {"app": {"image": "busybox"}}
    cur = root
    for i, k in enumerate(loc):
        last = i == len(loc) - 1
        nxt = None if last else loc[i + 1]
        val = PH if last else ([] if isinstance(nxt, int) else {})
        if isinstance(k, int):
            cur.append(val)
            cur = cur[-1]
        else:
            if k == "app" and loc[0] == "services" and i == 1:
                val = {"image": "busybox"} if not last else PH
            cur[k] = val if not isinstance(cur.get(k), dict) else cur[k]
            cur = cur[k]
    return yaml.safe_dump(root, default_flow_style=False, sort_keys=False)
def podman_state(r):
    if not r.get("ok"):
        return "reject:" + str(r.get("error"))[:120]
    errs = []
    for s, sv in (r.get("services") or {}).items():
        for c in sv.get("containers", []):
            if "error" in c:
                errs.append(c["error"][:100])
    return ("svcerr:" + errs[0]) if errs else "ok"
def one(args):
    loc, shape = args
    t = doc_for(loc)
    if t is None: return None
    t = t.replace(PH, SHAPES[shape])
    wd = tempfile.mkdtemp()
    d = E.stage(t.encode(), wd, "compose.yml")
    dk = E.run_docker(d, "compose.yml")
    out = {"loc": ".".join(map(str, loc)), "shape": shape, "text": t,
           "docker": "ok" if dk["ok"] else "reject:" + dk["error"].replace(str(d), "F")[:200]}
    for v in ("1.6.0", "1.5.0", "1.3.0"):
        out["p" + v] = podman_state(E.run_podman(d, "compose.yml", v))
    import shutil; shutil.rmtree(wd, ignore_errors=True)
    return out
if __name__ == "__main__":
    jobs = [(l, s) for l in L.locs for s in SHAPES if not (l[0] == "jobs" and len(l) > 2)]
    n = 0
    with ProcessPoolExecutor(8) as ex, open(sys.argv[1], "w") as fh:
        for r in ex.map(one, jobs, chunksize=4):
            if r:
                fh.write(json.dumps(r) + "\n"); n += 1
                if n % 500 == 0: print(n, flush=True)
