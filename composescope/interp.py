"""Variable interpolation as each pinned engine does it.

docker_interpolate: emulation of compose-go v2 template.Substitute (pattern
  `$name`, `${name}`, `${name<op>arg}`; only `${` opens a nested level when the
  closing brace is searched; operators tried in compose-go's order).
podman_interpolate: line-for-line port of podman-compose 1.6.0 var_interpolate
  (podman_compose.py lines ~260-455): any `{` inside braces nests.

Both return (value, unset_vars) or raise InterpError(message).
"""
import re
import string


class InterpError(Exception):
    pass


# ---- podman-compose 1.6.0 -------------------------------------------------------
_P_NAME_START = string.ascii_letters + "_"
_P_NAME = string.ascii_letters + string.digits + "_"
_P_OPS = (":-", "-", "?", ":?", ":+", "+")


def podman_interpolate(value, env, _unset=None):
    unset = _unset if _unset is not None else set()
    chars = value
    out = []
    i = 0
    n = len(chars)
    while i < n:
        c = chars[i]
        if c != "$":
            out.append(c)
            i += 1
            continue
        if i + 1 >= n:
            out.append("$")
            i += 1
            continue
        la = chars[i + 1]
        if la == "{" and i + 2 >= n:
            # tokenize() leaves in_brace set when `${` are the last two characters and
            # drops them without an error (FUZZ-AUDIT C-1; podman_compose.py 1.6.0 l. 410-446)
            break
        if la == "{":
            j = i + 2
            level = 1
            close = -1
            while j < n:
                if chars[j] == "}":
                    level -= 1
                    if level == 0:
                        close = j
                        break
                elif chars[j] == "{":
                    level += 1
                j += 1
            if close < 0:
                raise InterpError("podman: No closing brace found for variable interpolation")
            out.append(_p_resolve_brace(chars[i + 2:close], env, unset))
            i = close + 1
            continue
        if la == "$":
            out.append("$")
            i += 2
            continue
        if la in _P_NAME_START:
            j = i + 1
            while j < n and chars[j] in _P_NAME:
                j += 1
            name = chars[i + 1:j]
            v = env.get(name)
            if v is None:
                unset.add(name)
                v = ""
            if not isinstance(v, str):
                raise InterpError(
                    f"podman: TypeError: sequence item: expected str instance, {type(v).__name__} found")
            out.append(v)
            i = j
            continue
        out.append("$")
        i += 1
    return "".join(out), unset


def _p_resolve_brace(content, env, unset):
    if not content or content[0] not in _P_NAME_START:
        raise InterpError(f"podman: Invalid interpolation format: ${{{content}}}")
    j = 0
    while j < len(content) and content[j] in _P_NAME:
        j += 1
    name, rest = content[:j], content[j:]
    op = operand = None
    if rest:
        for o in _P_OPS:  # unambiguous: no two operators are prefixes of the same rest
            if rest.startswith(o) and not (o in ("-", "?", "+") and rest.startswith(":")):
                op, operand = o, rest[len(o):]
                break
        if op is None:
            raise InterpError(f"podman: Invalid variable interpolation syntax: ${{{content}}}")
    val = env.get(name)
    if val is None and op is None:
        unset.add(name)

    def sub(s):
        return podman_interpolate(s, env, unset)[0]

    def ret(v):
        if not isinstance(v, str):
            raise InterpError(
                f"podman: TypeError: sequence item: expected str instance, {type(v).__name__} found")
        return v
    if op is None or operand is None:
        return ret(val) if val is not None else ""
    if op == ":?":
        if val is None or val == "":
            raise InterpError(f"podman: required variable {name} is missing a value")
        return ret(val)
    if op == "?":
        if val is None:
            raise InterpError(f"podman: required variable {name} is missing a value")
        return ret(val)
    if op == ":-":
        cond, alt = (val is None or val == ""), (val if val is not None else "")
    elif op == "-":
        cond, alt = val is None, (val if val is not None else "")
    elif op == ":+":
        cond, alt = (val is not None and val != ""), ""
    else:  # "+"
        cond, alt = val is not None, ""
    return sub(operand) if cond else ret(alt)


# ---- compose-go v2 template ------------------------------------------------------
_D_PATTERN = re.compile(
    r"\$(?i:(?P<escaped>\$)|(?P<named>[_a-z][_a-z0-9]*)|\{(?:(?P<braced>[_a-z][_a-z0-9]*(?::?[-+?](.*))?)\}|(?P<invalid>)))",
    re.DOTALL)


def _first_brace_closing(s):
    depth = 0
    i = 0
    while i < len(s):
        if s[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        if s.startswith("${", i):
            depth += 1
            i += 1
        i += 1
    return -1


def docker_interpolate(value, env, _unset=None):
    unset = _unset if _unset is not None else set()
    out = []
    pos = 0
    while True:
        m = _D_PATTERN.search(value, pos)
        if not m:
            out.append(value[pos:])
            break
        out.append(value[pos:m.start()])
        sub = m.group(0)
        close = _first_brace_closing(sub)
        rest = ""
        if close > -1:
            rest = sub[close + 1:]
            sub = sub[:close + 1]
        mm = _D_PATTERN.fullmatch(sub) or _D_PATTERN.match(sub)
        if mm is None:
            raise InterpError(f"docker: invalid interpolation format for {value!r}")
        if mm.group("escaped"):
            out.append("$")
            out.append(docker_interpolate(rest, env, unset)[0] if rest else "")
            pos = m.end()
            continue
        name = mm.group("named")
        braced = False
        if not name:
            name = mm.group("braced")
            braced = True
        if not name:
            raise InterpError(f"docker: invalid interpolation format for {value!r}")
        if braced:
            res = _d_funcs(name, env, unset)
            if res is not None:
                out.append(res)
                out.append(docker_interpolate(rest, env, unset)[0] if rest else "")
                pos = m.end()
                continue
        v = env.get(name)
        if v is None:
            unset.add(name)
            v = ""
        out.append(v)
        out.append(docker_interpolate(rest, env, unset)[0] if rest else "")
        pos = m.end()
    return "".join(out), unset


def _d_funcs(sub, env, unset):
    """compose-go picks the operator that occurs first in the braced text
    (getSubstitutionFunctionForTemplate sorts by index); a name cannot contain
    operator characters, so that is the operator right after the name.
    Observed: Docker Compose 5.8.1 reports `${V:?... --env-file ...}` as a
    required-variable error, not as a `-` default (Phase 1 dev file 0228)."""
    j = 0
    while j < len(sub) and (sub[j].isalnum() or sub[j] == "_"):
        j += 1
    name, rest = sub[:j], sub[j:]
    op = None
    for o in (":?", ":-", ":+", "?", "-", "+"):
        if rest.startswith(o):
            op = o
            break
    if op is None:
        return None
    arg = rest[len(op):]
    v = env.get(name)
    if op == ":-":
        return docker_interpolate(arg, env, unset)[0] if not v else v
    if op == "-":
        return docker_interpolate(arg, env, unset)[0] if v is None else v
    if op == ":?":
        if not v:
            raise InterpError(f"docker: required variable {name} is missing a value")
        return v
    if op == "?":
        if v is None:
            raise InterpError(f"docker: required variable {name} is missing a value")
        return v
    if op == ":+":
        return docker_interpolate(arg, env, unset)[0] if v else ""
    return docker_interpolate(arg, env, unset)[0] if v is not None else ""


def has_reference(s):
    return isinstance(s, str) and "$" in s


# ---- podman-compose 1.3.0 / 1.5.0 (Phase 3) -----------------------------------------
# Both releases substitute with one regular expression (podman_compose.py `var_re`
# and `rec_subs.convert`; byte-identical in the two releases). What it does not
# match stays as literal text: `${V:+x}`, `${V+x}`, an unclosed `${`, `${1}`.
# A default ends at the first `}` and is not substituted again, so
# `${A:-${B:-x}}` becomes the text `${B:-x` followed by `}`. Non-string values
# are passed through str() (no TypeError, `True` for a boolean).
_VAR_RE = re.compile(
    r"""
    \$(?:
        (?P<escaped>\$) |
        (?P<named>[_a-zA-Z][_a-zA-Z0-9]*) |
        (?:{
            (?P<braced>[_a-zA-Z][_a-zA-Z0-9]*)
            (?:(?P<empty>:)?(?:
                (?:-(?P<default>[^}]*)) |
                (?:\?(?P<err>[^}]*))
            ))?
        })
    )
""",
    re.VERBOSE,
)


def podman_var_re(value, env, _unset=None):
    unset = _unset if _unset is not None else set()

    def convert(m):
        if m.group("escaped") is not None:
            return "$"
        name = m.group("named") or m.group("braced")
        v = env.get(name)
        if v == "" and m.group("empty"):
            v = None
        if v is not None:
            return str(v)
        if m.group("err") is not None:
            raise InterpError(f"podman: required variable {name} is missing a value: {m.group('err')}")
        if m.group("default") is None:
            unset.add(name)
        return m.group("default") or ""

    return _VAR_RE.sub(convert, value), unset
