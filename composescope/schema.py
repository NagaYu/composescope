"""Docker Compose's own checks of values (FUZZ-AUDIT C-5).

compose-go v2.17.0 reads a file in this order: YAML -> interpolation, with a cast of the
strings at some paths to bool / int / float -> the compose-spec JSON schema -> conversion
to its Go types (durations, sizes, ...). Each step can reject a file podman-compose reads.
This module emulates the steps that depend on the values alone:

  * cast        : the paths and parsers measured in bench/probes4/schema (cast_*)
  * schema      : spec/compose-spec.v2.17.0.json (the file the frozen Docker pack names,
                  sha256 checked), draft 2020-12 keywords used by that file
  * conversion  : durations, sizes, mem_swappiness, negative counts, healthcheck.test, and
                  the per-location table of value shapes compose-go cannot convert
                  (schema_table.json, built from the bench/probes4/schema matrix)

Paths whose short syntax compose-go rewrites before the schema step (volumes, ports, ...)
are not checked against the schema here; only the measured table speaks for them.
Nothing here guesses: what is not modelled is not reported.
"""
import hashlib
import json
import math
import pathlib
import re

from . import interp as I
from .yamlio import Timestamp, go_time_string

HERE = pathlib.Path(__file__).resolve().parent
SPEC = HERE / "spec" / "compose-spec.v2.17.0.json"
TABLE = HERE / "schema_table.json"

_CACHE = {}


def load(sha256):
    """The schema the Docker pack names, or None if the bundled copy differs from it."""
    if sha256 not in _CACHE:
        try:
            data = SPEC.read_bytes()
        except OSError:
            data = b""
        _CACHE[sha256] = json.loads(data) if hashlib.sha256(data).hexdigest() == sha256 else None
    return _CACHE[sha256]


def table():
    if "table" not in _CACHE:
        _CACHE["table"] = json.loads(TABLE.read_text(encoding="utf-8"))
    return _CACHE["table"]


# ---- Go parsers (measured: bench/probes4/schema/cast.jsonl, edge.jsonl) ---------------

class GoError(Exception):
    pass


_DEC = r"(?:\d(?:_?\d)*)"
_FLOAT_DEC = re.compile(rf"[+-]?(?:{_DEC}(?:\.(?:{_DEC})?)?|\.{_DEC})(?:[eE][+-]?{_DEC})?\Z")
_HEX = r"(?:[0-9a-fA-F](?:_?[0-9a-fA-F])*)"
_FLOAT_HEX = re.compile(rf"[+-]?0[xX](?:_?{_HEX}(?:\.(?:{_HEX})?)?|_?\.{_HEX})[pP][+-]?{_DEC}\Z")
_SPECIAL = re.compile(r"[+-]?(?:inf|infinity|nan)\Z", re.I)


def go_parse_float(s):
    """strconv.ParseFloat(s, 64)."""
    if _SPECIAL.match(s):
        return float(s.lstrip("+").lower().replace("infinity", "inf"))
    if _FLOAT_DEC.match(s):
        v = float(s.replace("_", ""))
    elif _FLOAT_HEX.match(s):
        t = s.replace("_", "")
        sign = -1.0 if t.startswith("-") else 1.0
        t = t.lstrip("+-")
        v = sign * float.fromhex(t)
    else:
        raise GoError(f"strconv.ParseFloat: parsing {s!r}: invalid syntax")
    if math.isinf(v):
        raise GoError(f"strconv.ParseFloat: parsing {s!r}: value out of range")
    return v


def go_atoi(s):
    """strconv.Atoi / ParseInt(s, 10, 64)."""
    if not re.fullmatch(r"[+-]?[0-9]+", s):
        raise GoError(f"strconv.Atoi: parsing {s!r}: invalid syntax")
    v = int(s)
    if not -(1 << 63) <= v < (1 << 63):
        raise GoError(f"strconv.Atoi: parsing {s!r}: value out of range")
    return v


def go_parse_uint0(s):
    """strconv.ParseUint(s, 0, 64) (base prefixes, underscores after a prefix)."""
    m = re.fullmatch(r"0[xX](_?[0-9a-fA-F])+|0[oO](_?[0-7])+|0[bB](_?[01])+|0(_?[0-7])*|[1-9](_?[0-9])*", s)
    if not m or ("_" in s and not re.match(r"0[xXoObB]|0", s)):
        raise GoError(f"strconv.ParseUint: parsing {s!r}: invalid syntax")
    t = s.replace("_", "")
    if t[:2].lower() in ("0x", "0o", "0b"):
        v = int(t, 0)
    elif t.startswith("0") and len(t) > 1:
        v = int(t, 8)
    else:
        v = int(t)
    if v >= 1 << 64:
        raise GoError(f"strconv.ParseUint: parsing {s!r}: value out of range")
    return v


_BOOL = {"y": True, "yes": True, "true": True, "on": True, "n": False, "no": False, "false": False, "off": False}


def go_bool(s):
    """compose-go toBoolean."""
    v = _BOOL.get(s.lower())
    if v is None:
        raise GoError(f"invalid boolean: {s}")
    return v


_UNITS = {"ns": 1, "us": 1000, "µs": 1000, "μs": 1000, "ms": 10 ** 6, "s": 10 ** 9, "m": 60 * 10 ** 9,
          "h": 3600 * 10 ** 9}


def go_duration(s):
    """time.ParseDuration."""
    orig = s
    if s in ("0", "+0", "-0"):
        return 0
    if s[:1] in "+-":
        s = s[1:]
    if not s:
        raise GoError(f"time: invalid duration {orig!r}")
    total = 0
    while s:
        m = re.match(r"([0-9]*)(\.([0-9]*))?", s)
        whole, frac = m.group(1), m.group(3)
        if not whole and not frac:
            raise GoError(f"time: invalid duration {orig!r}")
        s = s[m.end():]
        u = re.match(r"[^0-9.]*", s).group(0)
        if not u:
            raise GoError(f"time: missing unit in duration {orig!r}")
        if u not in _UNITS:
            raise GoError(f"time: unknown unit {u!r} in duration {orig!r}")
        s = s[len(u):]
        total += int(whole or "0") * _UNITS[u]
        if frac:
            total += int(int(frac) * _UNITS[u] / 10 ** len(frac))
        if total > (1 << 63) - 1:
            raise GoError(f"time: invalid duration {orig!r}")
    return total


def go_ram_in_bytes(s):
    """docker/go-units RAMInBytes (parseSize)."""
    sep = max(s.rfind(ch) for ch in "0123456789. ")
    if sep == -1:
        raise GoError(f"invalid size: {s!r}")
    if s[sep] != " ":
        num, sfx = s[:sep + 1], s[sep + 1:]
    else:
        num, sfx = s[:sep], s[sep + 1:]
    size = go_parse_float(num)
    if size < 0:
        raise GoError(f"invalid size: {s!r}")
    if not sfx:
        return int(size)
    low = sfx.lower()
    if len(sfx) > 3 or (low[0] == "b" and len(low) > 1) or (low[0] != "b" and low[0] not in "kmgtp") \
            or (len(low) == 2 and low[1] != "b") or (len(low) == 3 and low[1:] != "ib"):
        raise GoError(f"invalid suffix: {sfx!r}")
    return int(size)


# ---- step 1: interpolation and cast ----------------------------------------------------

S, N = "*", "#"   # any mapping key / any list index
_CAST_SERVICE = {
    "bool": ("init", "oom_kill_disable", "privileged", "read_only"),
    "int": ("cpu_count", "cpu_period", "cpu_quota", "cpu_rt_period", "cpu_rt_runtime", "cpu_shares",
            "oom_score_adj", "pids_limit"),
    "float": ("cpu_percent", "cpus"),
    "uint": ("umask",),
}
CASTS = []
for _base in (("services", S), ("services", S, "pre_start", N)):
    for _kind, _keys in _CAST_SERVICE.items():
        CASTS += [(_base + (k,), _kind) for k in _keys]
    CASTS += [(_base + ("ulimits", S), "int"), (_base + ("ulimits", S, "hard"), "int"),
              (_base + ("ulimits", S, "soft"), "int"),
              (_base + ("volumes", N, "read_only"), "bool"), (_base + ("volumes", N, "volume", "nocopy"), "bool")]
CASTS += [(("services", S, k), "bool") for k in ("stdin_open", "tty")]
CASTS += [(("services", S, "healthcheck", "disable"), "bool"), (("services", S, "healthcheck", "retries"), "int"),
          (("services", S, "depends_on", S, "required"), "bool"), (("services", S, "depends_on", S, "restart"), "bool"),
          (("services", S, "scale"), "int"), (("services", S, "ports", N, "target"), "int"),
          (("services", S, "deploy", "replicas"), "int"),
          (("services", S, "deploy", "placement", "max_replicas_per_node"), "int"),
          (("services", S, "deploy", "restart_policy", "max_attempts"), "int"),
          (("services", S, "deploy", "update_config", "parallelism"), "int"),
          (("services", S, "deploy", "rollback_config", "parallelism"), "int"),
          (("services", S, "deploy", "update_config", "max_failure_ratio"), "float"),
          (("services", S, "deploy", "rollback_config", "max_failure_ratio"), "float")]
CASTS += [((top, S, "external"), "bool") for top in ("networks", "volumes", "secrets", "configs")]
CASTS += [(("networks", S, k), "bool") for k in ("attachable", "enable_ipv4", "enable_ipv6", "internal")]
_CASTERS = {"bool": go_bool, "int": go_atoi, "float": go_parse_float, "uint": go_parse_uint0}


def _match(pat, path):
    if len(pat) != len(path):
        return False
    for a, b in zip(pat, path):
        if a == S:
            if not isinstance(b, str):
                return False
        elif a == N:
            if not isinstance(b, int):
                return False
        elif a != b:
            return False
    return True


def cast_kind(path):
    for pat, kind in CASTS:
        if _match(pat, path):
            return kind
    return None


class Unsure(Exception):
    pass


def interpolate_and_cast(D, env):
    """-> (tree, errors, unsure_paths). Raises Unsure when Docker's interpolation fails
    (other rules report that)."""
    errors, unsure = [], set()

    def walk(v, path):
        if isinstance(v, dict):
            return {k: (v2 if isinstance(k, str) and k.startswith("x-") else walk(v2, path + (k,)))
                    for k, v2 in v.items()}
        if isinstance(v, list):
            return [walk(x, path + (i,)) for i, x in enumerate(v)]
        if isinstance(v, str) and not isinstance(v, Timestamp):
            s = v
            if "$" in v:
                try:
                    s, unset = I.docker_interpolate(v, env)
                except I.InterpError:
                    raise Unsure()
                if unset:
                    unsure.add(path)
            kind = cast_kind(path)
            if kind:
                try:
                    return _CASTERS[kind](s)
                except GoError as e:
                    errors.append({"path": path, "stage": "cast",
                                   "msg": f"cannot convert {s!r} to {'a boolean' if kind == 'bool' else 'a number'} ({e})"})
                    return s
            return s
        return v

    return walk(D, ()), errors, unsure


# ---- step 2: the JSON schema -----------------------------------------------------------

PLACEHOLDER = {"services": "app", "networks": "n", "volumes": "v", "secrets": "s", "configs": "c", "models": "m",
               "jobs": "kk"}
# compose-go rewrites these before the schema step (transform.Canonical); the schema is not
# checked on their raw form here
SKIP = {"volumes", "ports", "devices", "secrets", "configs", "extends", "env_file", "label_file", "gpus"}


def _skipped(canon):
    """Below these paths the raw form is not what the schema step sees (the node's own type is)."""
    if canon[:1] == ("include",):
        return True
    if canon[:1] != ("services",) or len(canon) < 3:
        return False
    rest = canon[2:]
    if rest[:1] == ("pre_start",) and len(rest) >= 3:
        rest = rest[2:]
    return rest[0] in SKIP and len(rest) >= 2


def _long_with_target(canon, v):
    """A long-syntax volume or port item with its target (bench/probes4/schema/matrix.jsonl:
    without it compose-go fails on the missing target before the schema step)."""
    rest = _rest(canon)
    return rest in (("volumes", "0"), ("ports", "0")) and isinstance(v, dict) and "target" in v


# uniqueItems: compose-go rewrites most of these lists before the schema step, and only
# these locations reject repeated items (measured: bench/probes4/schema/unique.jsonl)
UNIQUE = {("services", "app", k) for k in ("group_add", "security_opt", "volumes_from", "external_links",
                                           "device_cgroup_rules", "networks", "depends_on", "extra_hosts")}
UNIQUE |= {("services", "app", "build", "extra_hosts"), ("volumes", "v", "labels")}


def json_type(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "integer" if v.is_integer() else "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return "unknown"


def _type_ok(t, v):
    jt = json_type(v)
    if t == "number":
        return jt in ("integer", "number")
    return t == jt


def rfc3339(ts):
    """encoding/json of a go-yaml time.Time (RFC 3339): None when it depends on the host."""
    g = go_time_string(ts)
    if g is None:
        return None
    day, clock = g.split(" ")[:2]
    return f"{day}T{clock}Z"


def _as_json_string(v):
    if isinstance(v, Timestamp):
        return rfc3339(v)
    return v


def _canon_eq(v):
    if isinstance(v, bool):
        return ("b", v)
    if isinstance(v, (int, float)):
        return ("n", v)
    if isinstance(v, str):
        return ("s", _as_json_string(v))
    if isinstance(v, list):
        return ("a", tuple(_canon_eq(x) for x in v))
    if isinstance(v, dict):
        return ("o", tuple(sorted((str(k), _canon_eq(x)) for k, x in v.items())))
    return ("z", None)


_RX = {}


def _rx(p):
    if p not in _RX:
        _RX[p] = re.compile(re.sub(r"(?<!\\)\$", r"\\Z", p))
    return _RX[p]


class Validator:
    def __init__(self, schema):
        self.S = schema

    def res(self, n):
        while isinstance(n, dict) and "$ref" in n:
            ref = n["$ref"]
            n = self.S["$defs"][ref.split("/")[-1]] if ref.startswith("#/$defs/") else self.S
        return n

    def validate(self, v):
        return self.node(self.S, v, (), ())

    def evaluated(self, n, k):
        """Is key k evaluated by n (properties, patternProperties, additionalProperties) or by its allOf parts?"""
        n = self.res(n)
        if k in (n.get("properties") or {}):
            return True
        if any(_rx(p).search(k) for p in (n.get("patternProperties") or {})):
            return True
        if "additionalProperties" in n:
            return True
        return any(self.evaluated(a, k) for a in n.get("allOf", []))

    def node(self, n, v, path, canon, full=False):
        """-> list of errors (dicts with path, canon, msg). `full`: below a long-syntax volume
        or port that names its target, compose-go passes the mapping to the schema as it is."""
        n = self.res(n)
        if not full and _long_with_target(canon, v):
            full = True
        if not isinstance(n, dict) or (_skipped(canon) and not full):
            return []
        errs = []
        t = n.get("type")
        if t is not None:
            ts = t if isinstance(t, list) else [t]
            if not any(_type_ok(x, v) for x in ts):
                return [{"path": path, "canon": canon, "stage": "schema", "kind": "type",
                         "msg": f"must be {' or '.join(('an ' if x in ('integer', 'array', 'object') else 'a ') + x for x in ts)}"}]
        if "enum" in n:
            sv = _as_json_string(v)
            if isinstance(v, Timestamp) and sv is None:
                raise Unsure()
            if not any(_canon_eq(sv) == _canon_eq(e) for e in n["enum"]):
                errs.append({"path": path, "canon": canon, "stage": "schema",
                             "msg": "must be one of " + ", ".join(repr(e) for e in n["enum"])})
        if isinstance(v, str) and "pattern" in n:
            sv = _as_json_string(v)
            if sv is None:
                raise Unsure()
            if not _rx(n["pattern"]).search(sv):
                errs.append({"path": path, "canon": canon, "stage": "schema",
                             "msg": f"{sv!r} does not match the pattern {n['pattern']}"})
        if json_type(v) in ("integer", "number"):
            if "minimum" in n and v < n["minimum"]:
                errs.append({"path": path, "canon": canon, "stage": "schema",
                             "msg": f"must be greater than or equal to {n['minimum']}"})
            if "maximum" in n and v > n["maximum"]:
                errs.append({"path": path, "canon": canon, "stage": "schema",
                             "msg": f"must be less than or equal to {n['maximum']}"})
        if isinstance(v, dict):
            for k in n.get("required", []):
                if k not in v:
                    errs.append({"path": path, "canon": canon, "stage": "schema", "msg": f"missing property {k!r}"})
            props = n.get("properties") or {}
            pats = n.get("patternProperties") or {}
            addl = n.get("additionalProperties", None)
            for k, x in v.items():
                ks = str(k)
                matched = False
                if ks in props:
                    matched = True
                    errs += self.node(props[ks], x, path + (k,), canon + (ks,), full)
                for p, sub in pats.items():
                    if _rx(p).search(ks):
                        matched = True
                        errs += self.node(sub, x, path + (k,), canon + (self.ph(canon),), full)
                if not matched:
                    if addl is False:
                        errs.append({"path": path + (k,), "canon": canon + (ks,), "stage": "schema",
                                     "kind": "unknown_key", "msg": f"additional property {ks} is not allowed"})
                    elif isinstance(addl, dict):
                        errs += self.node(addl, x, path + (k,), canon + (self.ph(canon),), full)
                    elif n.get("unevaluatedProperties") is False and \
                            not any(self.evaluated(a, ks) for a in n.get("allOf", [])):
                        errs.append({"path": path + (k,), "canon": canon + (ks,), "stage": "schema",
                                     "kind": "unknown_key", "msg": f"additional property {ks} is not allowed"})
        if isinstance(v, list):
            it = n.get("items")
            if isinstance(it, dict):
                for i, x in enumerate(v):
                    errs += self.node(it, x, path + (i,), canon + ("0",), full)
            if n.get("uniqueItems") and canon in UNIQUE:
                seen = set()
                for x in v:
                    key = _canon_eq(x)
                    if key in seen:
                        errs.append({"path": path, "canon": canon, "stage": "schema", "msg": "has duplicate items"})
                        break
                    seen.add(key)
        for a in n.get("allOf", []):
            errs += self.node(a, v, path, canon, full)
        if "anyOf" in n:
            if not any(not self.node(a, v, path, canon, full) for a in n["anyOf"]):
                errs.append({"path": path, "canon": canon, "stage": "schema", "msg": "matches none of the allowed forms"})
        if "oneOf" in n:
            results = [self.node(a, v, path, canon, full) for a in n["oneOf"]]
            ok = [r for r in results if not r]
            if len(ok) > 1:
                errs.append({"path": path, "canon": canon, "stage": "schema", "msg": "matches more than one allowed form"})
            elif not ok:
                typed = [r for a, r in zip(n["oneOf"], results) if self.type_fits(a, v)]
                if len(typed) == 1:
                    errs += typed[0]
                else:
                    kinds = []
                    for a in n["oneOf"]:
                        a = self.res(a)
                        t = a.get("type")
                        kinds += t if isinstance(t, list) else ([t] if t else [])
                    errs.append({"path": path, "canon": canon, "stage": "schema",
                                 "msg": "must be " + (" or ".join(dict.fromkeys(kinds)) if kinds else "another form")})
        return errs

    def type_fits(self, n, v):
        n = self.res(n)
        t = n.get("type")
        if t is None:
            return any(self.type_fits(a, v) for a in n.get("oneOf", []) + n.get("allOf", []))
        ts = t if isinstance(t, list) else [t]
        return any(_type_ok(x, v) for x in ts)

    @staticmethod
    def ph(canon):
        if len(canon) == 1 and canon[0] in PLACEHOLDER:
            return PLACEHOLDER[canon[0]]
        return "kk"

    def canon_paths(self, v):
        """Concrete path -> canonical location, for every node (merged alternatives, like
        the schema matrix generator), including the paths the schema step skips."""
        out = {}

        def props(n):
            n = self.res(n)
            p = {}
            if not isinstance(n, dict):
                return p, []
            for k, x in (n.get("properties") or {}).items():
                p.setdefault(k, x)
            pv = list((n.get("patternProperties") or {}).items())
            if isinstance(n.get("additionalProperties"), dict):
                pv.append((".*", n["additionalProperties"]))
            for comb in ("allOf", "oneOf", "anyOf"):
                for a in n.get(comb, []):
                    p2, pv2 = props(a)
                    for k, x in p2.items():
                        p.setdefault(k, x)
                    pv += pv2
            return p, pv

        def items(n):
            n = self.res(n)
            if not isinstance(n, dict):
                return []
            out_ = [n["items"]] if isinstance(n.get("items"), dict) else []
            for comb in ("allOf", "oneOf", "anyOf"):
                for a in n.get(comb, []):
                    out_ += items(a)
            return out_

        def walk(n, x, path, canon):
            out[path] = canon
            if isinstance(x, dict):
                p, pv = props(n)
                for k, y in x.items():
                    ks = str(k)
                    if ks.startswith("x-"):
                        continue
                    if ks in p:
                        walk(p[ks], y, path + (k,), canon + (ks,))
                        continue
                    sub = next((s for pat, s in pv if pat == ".*" or _rx(pat).search(ks)), None)
                    walk(sub or {}, y, path + (k,), canon + (self.ph(canon),))
            elif isinstance(x, list):
                its = items(n)
                for i, y in enumerate(x):
                    walk(its[0] if its else {}, y, path + (i,), canon + ("0",))

        walk(self.S, v, (), ())
        return out


# ---- step 3: conversion to compose-go's types ------------------------------------------

def shape(v):
    """The value shapes of the schema matrix (bench/probes4/schema/README.md)."""
    if isinstance(v, Timestamp):
        return "date1"
    if isinstance(v, bool):
        return "bool_t" if v else "bool_f"
    if isinstance(v, int):
        return "int0" if v == 0 else "int1"
    if isinstance(v, float):
        return "float"
    if v is None:
        return "null"
    if isinstance(v, str):
        return "str" if v else "str_empty"
    if isinstance(v, list):
        return "list_str" if v else "list_empty"
    if isinstance(v, dict):
        return "map" if v else "map_empty"
    return None


def _rest(canon):
    if canon[:1] != ("services",) or len(canon) < 3:
        return None
    rest = canon[2:]
    if rest[:1] == ("pre_start",) and len(rest) >= 3:
        rest = rest[2:]
    return rest


DURATIONS = {("stop_grace_period",), ("healthcheck", "interval"), ("healthcheck", "timeout"),
             ("healthcheck", "start_period"), ("healthcheck", "start_interval"),
             ("deploy", "restart_policy", "delay"), ("deploy", "restart_policy", "window"),
             ("deploy", "update_config", "delay"), ("deploy", "update_config", "monitor"),
             ("deploy", "rollback_config", "delay"), ("deploy", "rollback_config", "monitor")}
SIZES = {("shm_size",), ("mem_limit",), ("mem_reservation",), ("memswap_limit",), ("build", "shm_size"),
         ("deploy", "resources", "limits", "memory"), ("deploy", "resources", "reservations", "memory")}
UNSIGNED = {("deploy", "update_config", "parallelism"), ("deploy", "rollback_config", "parallelism"),
            ("healthcheck", "retries"), ("deploy", "restart_policy", "max_attempts"),
            ("deploy", "placement", "max_replicas_per_node")}
NON_NEGATIVE = {("scale",), ("deploy", "replicas")}


def _port_number(s, allow_plus=False):
    if allow_plus and s.startswith("+"):
        s = s[1:]
    if not re.fullmatch(r"[0-9]+", s or "") or int(s) > 65535:
        return None
    return int(s)


def _port_range(s, allow_plus=False):
    """-> (start, end) or None (invalid)."""
    if "-" not in s:
        n = _port_number(s, allow_plus)
        return None if n is None else (n, n)
    if s.count("-") != 1:
        return None            # 1-2-3, 0001-01-01: invalid (ports.jsonl)
    a, b = s.split("-")
    a, b = _port_number(a, allow_plus), _port_number(b, allow_plus)
    if a is None or b is None or b < a:
        return None
    return a, b


def _ip_ok(s):
    import ipaddress
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if "%" in s:
        return None   # zones: not measured
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def port_error(s):
    """The short port syntax as compose-go reads it: the cases measured in
    bench/probes4/schema/ports.jsonl. None when it accepts it or the case is not measured."""
    parts = s.split(":")
    container = parts[-1]
    host = parts[-2] if len(parts) >= 2 else ""
    ip = ":".join(parts[:-2]) if len(parts) >= 3 else ""
    port, _, proto = container.partition("/")
    if proto and proto.lower() not in ("tcp", "udp", "sctp"):
        return f"invalid proto: {proto}"
    if port == "":
        return f"no port specified: {s}<empty>" if not proto else None
    crange = _port_range(port, allow_plus=True)   # +80, +80-+81 read as 80, 80-81; +0 has no target
    if crange is None:
        return f"invalid containerPort: {port}"
    if host:
        hrange = _port_range(host, allow_plus=True)
        if hrange is None:
            return f"invalid hostPort: {host}"
        if crange[0] != crange[1] and hrange[0] == hrange[1]:
            return f"invalid ranges specified for container and host Ports: {port} and {host}"
    if ip:
        ok = _ip_ok(ip)
        if ok is False:
            return f"invalid IP address: {ip}"
    if crange == (0, 0):
        return "missing a target port (0)"
    return None


def convert_errors(T, D, canon_of, table_rows):
    """Value checks after the schema step. T: the interpolated, cast tree; D: the raw view
    (for Timestamps). -> list of errors."""
    errs = []

    def walk(t, d, path):
        canon = canon_of.get(path)
        if canon is not None:
            e = one(t, d, path, canon)
            if e:
                errs.append(e)
                return
        if isinstance(t, dict) and isinstance(d, dict):
            for k in t:
                if isinstance(k, str) and k.startswith("x-"):
                    continue
                if k in d:
                    walk(t[k], d[k], path + (k,))
        elif isinstance(t, list) and isinstance(d, list) and len(t) == len(d):
            for i, (a, b) in enumerate(zip(t, d)):
                walk(a, b, path + (i,))

    def one(t, d, path, canon):
        rest = _rest(canon)
        e = lambda msg: {"path": path, "canon": canon, "stage": "convert", "msg": msg}  # noqa: E731
        if rest is not None:
            if isinstance(t, str) and not isinstance(t, Timestamp):
                try:
                    if rest in DURATIONS:
                        go_duration(t)
                    elif rest in SIZES:
                        go_ram_in_bytes(t)
                    elif rest == ("mem_swappiness",):
                        n = go_atoi(t)
                        if n > 100:
                            return e(f"mem_swappiness {t!r} is not a percentage")
                    elif rest in (("deploy", "resources", "limits", "cpus"), ("deploy", "resources", "reservations", "cpus")):
                        go_parse_float(t)
                    elif rest == ("deploy", "resources", "limits", "pids"):
                        go_atoi(t)
                    elif rest in (("attach",), ("build", "no_cache"), ("build", "privileged"), ("build", "pull")):
                        go_bool(t)
                    elif rest in (("blkio_config", "weight"), ("blkio_config", "weight_device", "0", "weight")):
                        return e(f"{t!r} is not a number")
                except GoError as x:
                    return e(str(x))
            if isinstance(t, int) and not isinstance(t, bool):
                if rest == ("mem_swappiness",) and t > 100:
                    return e(f"mem_swappiness {t} is not a percentage")
                if rest in NON_NEGATIVE and t < 0:
                    return e(f"must be greater than or equal to 0 (got {t})")
                if rest in UNSIGNED and t < 0:
                    return e(f"{t} is not an unsigned number")
            if rest == ("ports", "0") and isinstance(t, str) and not isinstance(t, Timestamp):
                msg = port_error(t)
                if msg:
                    return e(msg)
            if rest == ("ports", "0") and isinstance(t, int) and not isinstance(t, bool):
                if t > 65535 or t < 0:
                    return e(f"invalid containerPort: {t}")
                if t == 0:
                    return e("missing a target port (0)")
            if rest in (("extra_hosts", "0"), ("build", "extra_hosts", "0")) and isinstance(t, str) \
                    and not isinstance(t, Timestamp) and "=" not in t and ":" not in t:
                return e(f"invalid additional host, missing IP: {t}")
            if rest == ("healthcheck", "test") and isinstance(t, list) and t and isinstance(t[0], str) \
                    and t[0] not in ("CMD", "CMD-SHELL", "NONE"):
                return e('healthcheck.test must start with "CMD", "CMD-SHELL" or "NONE"')
        sh = shape(d if isinstance(d, Timestamp) else t)
        if sh and sh not in ("str", "str_empty"):
            msg = table_rows.get(".".join(canon) + "|" + sh)
            if msg:
                return e(_named(msg, path))
        return None

    walk(T, D, ())
    return errs


PROBE_NAMES = {"services": "app", "networks": "n", "volumes": "v", "secrets": "s", "configs": "c", "models": "m"}


def _named(msg, path):
    """A message measured on the probe file names the probe's service / definition (app, n, ...):
    put the name from this file in its place."""
    if len(path) >= 2 and path[0] in PROBE_NAMES:
        top, name, pn = path[0], str(path[1]), PROBE_NAMES[path[0]]
        msg = re.sub(rf"\b{top}\.{pn}\b", lambda m: f"{top}.{name}", msg)
        msg = msg.replace(f"{top}[{pn}]", f"{top}[{name}]")
    return msg


def canon_map(D, env, sha256):
    """Concrete path -> canonical location for the Docker view (None when unavailable)."""
    schema = load(sha256)
    if schema is None or not isinstance(D, dict):
        return None
    try:
        T, _, _ = interpolate_and_cast(D, env)
        return Validator(schema).canon_paths(T)
    except (Unsure, RecursionError):
        return None


def docker_errors(D, env, sha256):
    """-> (errors, unsure_paths, canon_of) or None when the checks cannot run."""
    schema = load(sha256)
    if schema is None or not isinstance(D, dict):
        return None
    try:
        T, errs, unsure = interpolate_and_cast(D, env)
        V = Validator(schema)
        canon_of = V.canon_paths(T)
        for e in errs:
            e["canon"] = canon_of.get(e["path"], ())
        errs += V.validate(T)
        errs += convert_errors(T, D, canon_of, table()["docker"])
    except (Unsure, RecursionError):
        return None
    return errs, unsure, canon_of
