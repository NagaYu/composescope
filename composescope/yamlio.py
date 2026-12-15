"""Two typed views of one YAML text.

* podman view: exactly what PyYAML's SafeLoader builds (YAML 1.1). podman-compose
  1.6.0 loads compose files with yaml.safe_load, so this view is the engine's own.
* docker view: an emulation of go-yaml v3 plain-scalar resolution as used by
  compose-go v2.17.0 (YAML 1.2 core, plus 1.1-style octals and underscores that
  v3 keeps for compatibility). Probe evidence: bench/probes/*.yml.

Both views are built from the same PyYAML node graph, so anchors, aliases and
merge keys are resolved once. Line numbers are kept per path for attribution.
"""
import math, re
from dataclasses import dataclass, field

import yaml

STR = "tag:yaml.org,2002:str"
MERGE = "tag:yaml.org,2002:merge"


class Timestamp(str):
    """A plain scalar go-yaml v3 resolves to a time.Time (kept as its text)."""


@dataclass
class Doc:
    error: str = None            # PyYAML cannot read the text at all
    podman: object = None        # PyYAML SafeLoader value
    docker: object = None        # go-yaml v3 emulation
    lines: dict = field(default_factory=dict)      # path tuple -> 1-based line
    dup_keys: list = field(default_factory=list)   # [(path, line)] explicit duplicate keys
    podman_error: str = None     # PyYAML composes but cannot construct (custom tags ...)
    timestamps: list = field(default_factory=list)  # [(path, text)] PyYAML datetime values
    nonfinite: list = field(default_factory=list)   # [(path, text)] docker-view inf/nan floats
    custom_tags: list = field(default_factory=list)


# ---- go-yaml v3 plain scalar resolution --------------------------------------
_V3_FLOAT = re.compile(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")
_V3_TS = [
    re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})$"),
    re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})[Tt ](\d{1,2}):(\d{1,2}):(\d{1,2})(\.\d+)?(Z|[-+]\d{2}:\d{2})?$"),
]
_NULLS = {"", "~", "null", "Null", "NULL"}
_TRUE = {"true", "True", "TRUE"}
_FALSE = {"false", "False", "FALSE"}
_INF = {".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF"}
_NINF = {"-.inf", "-.Inf", "-.INF"}
_NAN = {".nan", ".NaN", ".NAN"}
_I64 = (-(1 << 63), (1 << 63) - 1)
_U64 = (1 << 64) - 1


def _go_parse_int(s):
    """strconv.ParseInt(s, 0, 64) then ParseUint(s, 0, 64); None when both fail."""
    neg = False
    body = s
    if body[:1] in "+-":
        neg = body[0] == "-"
        body = body[1:]
    if not body:
        return None
    try:
        if body[:2] in ("0x", "0X"):
            v = int(body[2:], 16)
        elif body[:2] in ("0o", "0O"):
            v = int(body[2:], 8)
        elif body[:2] in ("0b", "0B"):
            v = int(body[2:], 2)
        elif body[0] == "0" and len(body) > 1:
            v = int(body[1:], 8)
        else:
            if not body.isdigit():
                return None
            v = int(body, 10)
    except ValueError:
        return None
    if neg:
        v = -v
    if _I64[0] <= v <= _I64[1]:
        return v
    if not neg and v <= _U64:
        return v
    return None


def docker_resolve(text):
    """Value go-yaml v3 gives a plain scalar when decoding into interface{}."""
    if text in _NULLS:
        return None
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    if text in _INF:
        return math.inf
    if text in _NINF:
        return -math.inf
    if text in _NAN:
        return math.nan
    c = text[0]
    if c in "+-0123456789":
        for rx in _V3_TS:
            if rx.match(text):
                return Timestamp(text)
        plain = text.replace("_", "")
        v = _go_parse_int(plain)
        if v is not None:
            return v
        if _V3_FLOAT.match(plain):
            try:
                return float(plain)
            except ValueError:
                pass
    elif c == ".":
        try:
            if _V3_FLOAT.match(text):
                return float(text)
        except ValueError:
            pass
    return text


def go_string(v):
    """How compose-go turns a decoded scalar into the string it realises
    (environment, labels, build args): Go's %v. Probe: bench/probes/typing*.yml."""
    if v is None:
        return None
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, Timestamp):
        return go_time_string(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return go_float(v)
    return v


def go_float(f):
    """strconv.FormatFloat(f, 'g', -1, 64): shortest digits, %e when exp < -4 or >= 6.
    Probe bench/probes/typing_float.yml: 100000.0 -> "100000", 1234567.0 -> "1.234567e+06"."""
    if math.isinf(f):
        return "+Inf" if f > 0 else "-Inf"
    if math.isnan(f):
        return "NaN"
    if f == 0:
        return "0" if math.copysign(1, f) > 0 else "-0"
    r = repr(f)  # shortest round-trip digits, same digit string as Go's shortest
    m = re.match(r"^(-?)(\d+)(?:\.(\d+))?(?:e([-+]\d+))?$", r)
    sign, ip, fp, ex = m.group(1), m.group(2), m.group(3) or "", int(m.group(4) or 0)
    digits = (ip + fp).lstrip("0")
    # decimal exponent of the first significant digit
    if ip.strip("0"):
        exp = len(ip.lstrip("0")) - 1 + ex
    else:
        exp = -(len(fp) - len(fp.lstrip("0")) + 1) + ex
    digits = digits.rstrip("0") or "0"
    if exp < -4 or exp >= 6:
        mant = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
        return f"{sign}{mant}e{'-' if exp < 0 else '+'}{abs(exp):02d}"
    if exp >= len(digits) - 1:
        return sign + digits + "0" * (exp - len(digits) + 1)
    if exp >= 0:
        return sign + digits[:exp + 1] + "." + digits[exp + 1:]
    return sign + "0." + "0" * (-exp - 1) + digits


def go_time_string(text):
    m = _V3_TS[0].match(text)
    if m:
        y, mo, d = (int(x) for x in m.groups())
        return f"{y:04d}-{mo:02d}-{d:02d} 00:00:00 +0000 UTC"
    return None  # other timestamp forms: not modelled (caller treats as unknown)


def py_string(v):
    """How podman-compose turns a PyYAML value into a string (f-string / str())."""
    if v is None:
        return None
    return f"{v}"


# ---- view construction --------------------------------------------------------
class _Builder:
    def __init__(self):
        self.lines = {}
        self.dups = []
        self.nonfinite = []
        self.custom = []
        self.memo = {}

    def build(self, node, path):
        self.lines.setdefault(path, node.start_mark.line + 1)
        if isinstance(node, yaml.ScalarNode):
            return self.scalar(node, path)
        if isinstance(node, yaml.SequenceNode):
            return [self.build(v, path + (i,)) for i, v in enumerate(node.value)]
        if isinstance(node, yaml.MappingNode):
            out = {}
            merged = {}
            seen = set()
            for k, v in node.value:
                if isinstance(k, yaml.ScalarNode) and k.tag == MERGE:
                    srcs = v.value if isinstance(v, yaml.SequenceNode) else [v]
                    for s in srcs:
                        m = self.build(s, path)
                        if isinstance(m, dict):
                            for mk, mv in m.items():
                                merged.setdefault(mk, mv)
                    continue
                key = k.value if isinstance(k, yaml.ScalarNode) else repr(self.build(k, path))
                if key in seen:
                    self.dups.append((path + (key,), k.start_mark.line + 1))
                seen.add(key)
                out[key] = self.build(v, path + (key,))
            for mk, mv in merged.items():
                out.setdefault(mk, mv)
            return out
        return None

    def scalar(self, node, path):
        if node.tag and not node.tag.startswith("tag:yaml.org,2002:"):
            self.custom.append((path, node.tag))
            return node.value
        if node.style is not None:  # quoted or block scalar: a string for both
            return node.value
        # Plain scalar. (An explicit "!!str" tag on a plain scalar is not told apart
        # from an implicit one; such files are rare and the gap is documented.)
        v = docker_resolve(node.value)
        if isinstance(v, float) and (math.isinf(v) or math.isnan(v)):
            self.nonfinite.append((path, node.value))
        return v


def _find_timestamps(value, path, out):
    import datetime
    if isinstance(value, (datetime.date, datetime.datetime)):
        out.append((path, str(value)))
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, (datetime.date, datetime.datetime)):
                out.append((path + (str(k),), str(k)))
            _find_timestamps(v, path + (str(k),), out)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _find_timestamps(v, path + (i,), out)


def load(text):
    doc = Doc()
    try:
        nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as e:
        doc.error = "YAML: " + str(e).splitlines()[0]
        return doc
    nodes = [n for n in nodes if n is not None]
    if len(nodes) != 1:
        doc.error = "YAML: expected exactly one document, found %d" % len(nodes)
        return doc
    node = nodes[0]
    b = _Builder()
    doc.docker = b.build(node, ())
    doc.lines, doc.dup_keys, doc.nonfinite, doc.custom_tags = b.lines, b.dups, b.nonfinite, b.custom
    try:
        doc.podman = yaml.load(text, Loader=yaml.SafeLoader)  # noqa: S506 (SafeLoader)
    except yaml.YAMLError as e:
        doc.podman_error = str(e).splitlines()[0]
    except Exception as e:  # noqa: BLE001  e.g. unhashable key
        doc.podman_error = f"{type(e).__name__}: {e}"
    if doc.podman is not None:
        _find_timestamps(doc.podman, (), doc.timestamps)
    return doc
