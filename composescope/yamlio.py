"""Two typed views of one YAML text.

* podman view: exactly what PyYAML's SafeLoader builds (YAML 1.1). podman-compose
  1.6.0 loads compose files with yaml.safe_load, so this view is the engine's own.
* docker view: an emulation of go-yaml v3 plain-scalar resolution as used by
  compose-go v2.17.0 (YAML 1.2 core, plus 1.1-style octals and underscores that
  v3 keeps for compatibility). Probe evidence: bench/probes/*.yml.

Both views are built from the same PyYAML node graph, so anchors, aliases and
merge keys are resolved once. Line numbers are kept per path for attribution.
"""
import datetime, math, re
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
    # 0.5.0 (fuzz fixes)
    depth: int = 0               # deepest node (root = 1), counted from the event stream
    nonstr_keys: list = field(default_factory=list)  # [(path, line, text, docker value, podman value)] keys go-yaml does not read as strings
    typed_keys: list = field(default_factory=list)   # [(path, line, text, podman value)] string for go-yaml, another type for PyYAML
    bad_escapes: list = field(default_factory=list)  # [(path, line)] \u escapes in the surrogate range (go-yaml rejects)
    alias_dups: list = field(default_factory=list)   # [(path, line)] a key set a second time through an alias


# ---- go-yaml v3 plain scalar resolution --------------------------------------
_V3_FLOAT = re.compile(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")
# go-yaml v3 allowedTimestampFormats: "2006-1-2T15:4:5.999999999Z07:00" (also lower-case t),
# "2006-1-2 15:4:5.999999999" (no zone) and "2006-1-2"; time.Parse checks the ranges.
_V3_TS = [
    re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})$"),
    re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})[Tt](\d{1,2}):(\d{1,2}):(\d{1,2})(\.\d+)?(Z|[-+]\d{2}:\d{2})$"),
    re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2}) (\d{1,2}):(\d{1,2}):(\d{1,2})(\.\d+)?()$"),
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


def _go_timestamp(text):
    """go-yaml v3 parseTimestamp: one of the allowed layouts and a valid date and time."""
    for rx in _V3_TS:
        m = rx.match(text)
        if not m:
            continue
        g = m.groups()
        try:
            datetime.date(int(g[0]), int(g[1]), int(g[2]))
        except ValueError:
            return False
        if len(g) > 3 and not (int(g[3]) < 24 and int(g[4]) < 60 and int(g[5]) < 60):
            return False
        return True
    return False


def docker_resolve(text):
    """Value go-yaml v3 gives a plain scalar when decoding into interface{}."""
    if text in ("-0", "-0.0"):
        return -0.0   # go-yaml v3 resolveMap: negativeZero (bench/probes4)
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
        if _go_timestamp(text):
            return Timestamp(text)
        plain = text.replace("_", "")
        v = _go_parse_int(plain)
        if v is not None:
            return v
        if _V3_FLOAT.match(plain):
            f = float(plain)
            # strconv.ParseFloat returns a range error on overflow; go-yaml then keeps
            # the scalar as a string (FUZZ-AUDIT B-1)
            return text if math.isinf(f) else f
    elif c == ".":
        if _V3_FLOAT.match(text):
            f = float(text)
            return text if math.isinf(f) else f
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
    """time.Time.String() of a go-yaml timestamp (probe typing.yml; probe4: timestamps).
    None when it depends on the host: an explicit offset such as +09:00 is printed with
    the local zone's name when the host's zone has that offset (time.Parse)."""
    m = _V3_TS[0].match(text)
    if m:
        y, mo, d = (int(x) for x in m.groups())
        return f"{y:04d}-{mo:02d}-{d:02d} 00:00:00 +0000 UTC"
    for rx in _V3_TS[1:]:
        m = rx.match(text)
        if not m:
            continue
        y, mo, d, hh, mi, ss = (int(x) for x in m.groups()[:6])
        frac, zone = m.group(7) or "", m.group(8)
        if zone not in ("", "Z") or len(frac) > 10:
            return None
        frac = frac.rstrip("0")
        frac = "" if frac == "." else frac
        return f"{y:04d}-{mo:02d}-{d:02d} {hh:02d}:{mi:02d}:{ss:02d}{frac} +0000 UTC"
    return None


def py_string(v):
    """How podman-compose turns a PyYAML value into a string (f-string / str())."""
    if v is None:
        return None
    return f"{v}"


# ---- view construction --------------------------------------------------------
# Nesting (FUZZ-AUDIT A-2, bench/probes4/depth): PyYAML composes recursively, and
# podman-compose 1.3.0 / 1.5.0 / 1.6.0 fail with RecursionError from node depth 330
# (329 loads); Docker Compose reads up to depth 10000. ComposeScope's own analysis is
# recursive too, so it reads files up to SAFE_DEPTH only.
PODMAN_DEPTH_FAIL = 330
DEPTH_UNSURE = 320      # 320..339: near podman's limit (it depends on podman-compose's call stack)
DEPTH_REJECT = 340
SAFE_DEPTH = 400


class _Unreadable(Exception):
    pass


def _scan_events(text):
    """One pass over the event stream, without recursion: the deepest node (root = 1)
    and the mapping keys written as aliases. go-yaml v3 compares keys by (node kind,
    value), and an alias node's value is the anchor name, so `*k` never duplicates the
    key `&k a` (FUZZ-AUDIT B-2, probe4: dupkey_alias). Keys are identified by the start
    index of their mapping and their position in it."""
    deepest = 0
    stack = []          # [is_mapping, start index, children so far]
    alias_keys = {}
    for ev in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(ev, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            stack.append([isinstance(ev, yaml.MappingStartEvent), ev.start_mark.index, 0])
            deepest = max(deepest, len(stack))
        elif isinstance(ev, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            stack.pop()
            if stack:
                stack[-1][2] += 1
        elif isinstance(ev, (yaml.ScalarEvent, yaml.AliasEvent)):
            deepest = max(deepest, len(stack) + 1)
            if stack:
                top = stack[-1]
                if isinstance(ev, yaml.AliasEvent) and top[0] and top[2] % 2 == 0:
                    alias_keys[(top[1], top[2] // 2)] = ev.anchor
                top[2] += 1
    return deepest, alias_keys


class _Builder:
    def __init__(self, alias_keys=None):
        self.lines = {}
        self.dups = []
        self.nonfinite = []
        self.custom = []
        self.memo = {}
        self.alias_keys = alias_keys or {}
        self.nonstr_keys = []
        self.typed_keys = []   # [(path, line, text, podman value)] go-yaml: string; PyYAML: another type
        self.bad_escapes = []
        self.alias_dups = []
        self._resolver = yaml.SafeLoader("")
        self.open = set()      # collection nodes being built (a revisit is a cycle)

    def build(self, node, path):
        """One Python frame per level (the depth limits above count on it)."""
        if len(path) >= SAFE_DEPTH:
            raise _Unreadable(f"nesting through aliases deeper than {SAFE_DEPTH} levels "
                              "(ComposeScope does not analyse such files)")
        self.lines.setdefault(path, node.start_mark.line + 1)
        if isinstance(node, yaml.ScalarNode):
            return self.scalar(node, path)
        if id(node) in self.open:
            # go-yaml: "cycle detected"; podman-compose: RecursionError (probe4: alias_cycle)
            raise _Unreadable("a node contains itself through an alias (both engines reject the file)")
        self.open.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            out = [self.build(v, path + (i,)) for i, v in enumerate(node.value)]
            self.open.discard(id(node))
            return out
        if isinstance(node, yaml.MappingNode):
            out = {}
            merged = {}
            seen = set()
            for idx, (k, v) in enumerate(node.value):
                if isinstance(k, yaml.ScalarNode) and k.tag == MERGE:
                    srcs = v.value if isinstance(v, yaml.SequenceNode) else [v]
                    for s in srcs:
                        m = self.build(s, path)
                        if isinstance(m, dict):
                            for mk, mv in m.items():
                                merged.setdefault(mk, mv)
                    continue
                key = k.value if isinstance(k, yaml.ScalarNode) else repr(self.build(k, path))
                alias = self.alias_keys.get((node.start_mark.index, idx))
                ident = ("alias", alias) if alias is not None else (type(k).__name__, k.value if isinstance(k, yaml.ScalarNode) else "")
                if ident in seen:
                    self.dups.append((path + (key,), k.start_mark.line + 1))
                elif key in out and isinstance(k, yaml.ScalarNode):
                    # the same key again through an alias: go-yaml keeps the last value
                    self.alias_dups.append((path + (key,), k.start_mark.line + 1))
                    self._drop_under(path + (key,))
                seen.add(ident)
                if isinstance(k, yaml.ScalarNode):
                    if k.style == '"' and _has_surrogate(k.value):
                        self.bad_escapes.append((path + (key,), k.start_mark.line + 1))
                    if k.style is None and k.tag != MERGE and not (k.tag and not k.tag.startswith("tag:yaml.org,2002:")):
                        dv = docker_resolve(k.value)
                        pv = _py_plain(self._resolver, k.value)
                        if not isinstance(dv, str) or isinstance(dv, Timestamp):
                            self.nonstr_keys.append((path + (key,), k.start_mark.line + 1, k.value, dv, pv))
                        elif not isinstance(pv, str):
                            self.typed_keys.append((path + (key,), k.start_mark.line + 1, k.value, pv))
                out[key] = self.build(v, path + (key,))
            for mk, mv in merged.items():
                out.setdefault(mk, mv)
            self.open.discard(id(node))
            return out
        return None

    def _drop_under(self, p):
        """The value at p is replaced (a key set again through an alias): what was recorded inside
        the old value is gone for both engines, except what go-yaml finds while it parses or
        decodes (bad escapes, duplicate keys: kept)."""
        n = len(p)
        self.nonfinite = [r for r in self.nonfinite if r[0][:n] != p]
        self.nonstr_keys = [r for r in self.nonstr_keys if r[0][:n] != p]
        self.typed_keys = [r for r in self.typed_keys if r[0][:n] != p]

    def scalar(self, node, path):
        if node.tag and not node.tag.startswith("tag:yaml.org,2002:"):
            self.custom.append((path, node.tag))
            return node.value
        if node.style is not None:  # quoted or block scalar: a string for both
            if node.style == '"' and _has_surrogate(node.value):
                self.bad_escapes.append((path, node.start_mark.line + 1))
            return node.value
        # Plain scalar. (An explicit "!!str" tag on a plain scalar is not told apart
        # from an implicit one; such files are rare and the gap is documented.)
        v = docker_resolve(node.value)
        if isinstance(v, float) and (math.isinf(v) or math.isnan(v)):
            self.nonfinite.append((path, node.value))
        return v


_UNSET = object()


def _py_plain(resolver, text):
    """The value PyYAML's SafeLoader gives a plain scalar (YAML 1.1 implicit types);
    _UNSET when it cannot construct one (e.g. the date 2023-13-45)."""
    tag = resolver.resolve(yaml.ScalarNode, text, (True, False))
    if tag == STR:
        return text
    try:
        return yaml.safe_load(text)
    except Exception:  # noqa: BLE001
        return _UNSET


def _has_surrogate(s):
    r"""go-yaml rejects a \u / \U escape in D800..DFFF ("found invalid Unicode character
    escape code"); PyYAML keeps the lone surrogate. Text read from the file cannot hold
    a surrogate otherwise (FUZZ-AUDIT C-10, probe4: escapes)."""
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def _find_timestamps(value, path, out):
    if isinstance(value, (datetime.date, datetime.datetime)):
        out.append((path, str(value)))
    elif isinstance(value, dict):
        for k, v in value.items():
            # a date as a mapping key: the non-string-key rule (FUZZ-AUDIT B-3)
            _find_timestamps(v, path + (str(k),), out)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _find_timestamps(v, path + (i,), out)


def load(text):
    doc = Doc()
    try:
        doc.depth, alias_keys = _scan_events(text)
    except yaml.YAMLError as e:
        doc.error = "YAML: " + str(e).splitlines()[0]
        return doc
    except Exception as e:  # noqa: BLE001  e.g. ValueError from chr() for \U00110000
        doc.error = f"YAML: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}"
        return doc
    if doc.depth >= SAFE_DEPTH:
        doc.error = (f"nesting depth {doc.depth}: podman-compose fails at load (RecursionError from depth "
                     f"{PODMAN_DEPTH_FAIL}); ComposeScope does not analyse files nested {SAFE_DEPTH} levels or "
                     "more, so what Docker Compose does with it is not decided")
        return doc
    try:
        nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as e:
        doc.error = "YAML: " + str(e).splitlines()[0]
        return doc
    except Exception as e:  # noqa: BLE001
        doc.error = f"YAML: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}"
        return doc
    nodes = [n for n in nodes if n is not None]
    if len(nodes) != 1:
        doc.error = "YAML: expected exactly one document, found %d" % len(nodes)
        return doc
    node = nodes[0]
    b = _Builder(alias_keys)
    try:
        doc.docker = b.build(node, ())
    except _Unreadable as e:
        doc.error = "YAML: " + str(e)
        return doc
    doc.lines, doc.dup_keys, doc.nonfinite, doc.custom_tags = b.lines, b.dups, b.nonfinite, b.custom
    doc.nonstr_keys, doc.typed_keys, doc.bad_escapes = b.nonstr_keys, b.typed_keys, b.bad_escapes
    doc.alias_dups = b.alias_dups
    try:
        doc.podman = yaml.load(text, Loader=yaml.SafeLoader)  # noqa: S506 (SafeLoader)
    except yaml.YAMLError as e:
        doc.podman_error = str(e).splitlines()[0]
    except Exception as e:  # noqa: BLE001  e.g. unhashable key
        doc.podman_error = f"{type(e).__name__}: {e}"
    if doc.podman is not None:
        try:
            _find_timestamps(doc.podman, (), doc.timestamps)
        except RecursionError:
            doc.error = "YAML: nesting through aliases too deep to analyse"
    return doc
