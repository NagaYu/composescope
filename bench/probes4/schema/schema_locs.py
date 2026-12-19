"""Enumerate schema locations of compose-spec v2.17.0 as concrete paths."""
import json, pathlib
S = json.load(open(pathlib.Path(__file__).resolve().parents[3] / "spec" / "compose-spec.v2.17.0.json"))
def res(n):
    while isinstance(n, dict) and "$ref" in n:
        n = S["$defs"][n["$ref"].split("/")[-1]] if n["$ref"].startswith("#/$defs/") else S
    return n
def props(n, seen=()):
    """merged object properties of a schema node (allOf / oneOf / anyOf alternatives)."""
    n = res(n); out = {}
    if not isinstance(n, dict): return out
    for k, v in (n.get("properties") or {}).items(): out.setdefault(k, v)
    for comb in ("allOf", "oneOf", "anyOf"):
        for alt in n.get(comb, []):
            for k, v in props(alt).items(): out.setdefault(k, v)
    return out
def item_schemas(n):
    n = res(n); out = []
    if not isinstance(n, dict): return out
    if isinstance(n.get("items"), dict): out.append(n["items"])
    for comb in ("allOf", "oneOf", "anyOf"):
        for alt in n.get(comb, []): out += item_schemas(alt)
    return out
def pattern_value(n):
    n = res(n); out = []
    if not isinstance(n, dict): return out
    for v in (n.get("patternProperties") or {}).values():
        if v: out.append(v)
    if isinstance(n.get("additionalProperties"), dict): out.append(n["additionalProperties"])
    for comb in ("allOf", "oneOf", "anyOf"):
        for alt in n.get(comb, []): out += pattern_value(alt)
    return out
locs = []
def walk(n, path, depth):
    locs.append(tuple(path))
    if depth > 6: return
    for k, v in sorted(props(n).items()):
        if k.startswith("x-"): continue
        walk(v, path + [k], depth + 1)
    for it in item_schemas(n)[:1]:
        if props(it) or pattern_value(it):
            walk(it, path + [0], depth + 1)
    for pv in pattern_value(n)[:1]:
        if path and path[-1] in ("services", "networks", "volumes", "secrets", "configs", "models"):
            continue
        walk(pv, path + ["kk"], depth + 1)
top = res(S)
for k, v in sorted(props(top).items()):
    if k == "services":
        walk(S["$defs"]["service"], ["services", "app"], 1)
    elif k in ("networks", "volumes", "secrets", "configs", "models"):
        name = {"networks": "n", "volumes": "v", "secrets": "s", "configs": "c", "models": "m"}[k]
        pv = pattern_value(v)
        if pv: walk(pv[0], [k, name], 1)
    else:
        walk(v, [k], 1)
if __name__ == "__main__":
    print(len(locs))
    for l in locs[:400]: print(".".join(map(str, l)))
