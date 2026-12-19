"""dprobe.py spec.json out.jsonl : spec = list of [label, yaml_text]; runs docker (and podman 1.6/1.5/1.3 if --podman)."""
import sys, json, pathlib, tempfile, shutil
ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "bench"))
import engines as E
from concurrent.futures import ProcessPoolExecutor
POD = "--podman" in sys.argv
def podman_state(r):
    if not r.get("ok"):
        return "reject:" + str(r.get("error"))[:160]
    for s, sv in (r.get("services") or {}).items():
        for c in sv.get("containers", []):
            if "error" in c:
                return "svcerr:" + c["error"][:120]
    return "ok"
def one(item):
    label, text = item
    wd = tempfile.mkdtemp()
    d = E.stage(text.encode(), wd, "compose.yml")
    dk = E.run_docker(d, "compose.yml")
    out = {"label": label, "text": text, "docker": "ok" if dk["ok"] else "reject:" + dk["error"].replace(str(d), "F")[:240]}
    if dk["ok"]:
        out["model"] = dk.get("model")
    if POD:
        for v in ("1.6.0", "1.5.0", "1.3.0"):
            out["p" + v] = podman_state(E.run_podman(d, "compose.yml", v))
    shutil.rmtree(wd, ignore_errors=True)
    return out
if __name__ == "__main__":
    items = json.load(open(sys.argv[1]))
    with ProcessPoolExecutor(8) as ex, open(sys.argv[2], "w") as fh:
        for r in ex.map(one, items, chunksize=2):
            fh.write(json.dumps(r) + "\n")
