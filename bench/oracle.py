"""Check ComposeScope findings against what the two engines actually realised.

The oracle is the measured output of the pinned engines (bench/engines.py):
Docker Compose 5.8.1 `config --format json` and podman-compose 1.6.0's podman
arguments (recorded, not executed). For each finding it answers:

  TP   the engines' measured realisations differ at the finding's facet
  FP   they agree there (or the predicted rejection did not happen)
  NM   not measurable here, with a reason (one engine failed for an
       unrelated reason, the facet is not in either output, ...)

It also lists measured divergences (Phase 0 comparator classes) so coverage
of measured divergences by findings can be counted.
"""
import collections, json, os, posixpath, re

D_ID = "docker-compose@5.8.1"
P_ID = "podman-compose@1.6.0"
PODMAN_VERSION = "1.6.0"


def set_podman(version):
    """Phase 3: score against another pinned podman-compose release."""
    global P_ID, PODMAN_VERSION
    PODMAN_VERSION, P_ID = version, "podman-compose@" + version

ARTEFACT = re.compile(r"env file .* not found|no such file or directory|bind source path does not exist",
                      re.I)

REJECT = {
    "K6.duplicate_key": ("docker", r"already defined"),
    "K1.nonfinite": ("docker", r"unsupported value: [-+]?Inf|unsupported value: NaN"),
    "K1.timestamp": ("podman", r"not JSON serializable"),
    "K3.required_from_service_env": ("docker", r"required variable"),
    "K3.non_string_env_value": ("podman", r"TypeError: sequence item"),
    "K16.explicit_default_network": ("podman", r"missing networks: .*default"),
    "K17.legacy_v1": ("docker", r"additional properties"),
    "V1.no_image_no_build": ("docker", r"neither an image nor a build"),
    "V2.undefined_dependency": ("docker", r"depends on undefined service"),
    "V3.podman_interpolation_syntax": ("podman", r"closing brace|Invalid interpolation|Invalid variable interpolation"),
    "V3.docker_interpolation_syntax": ("docker", r"invalid interpolation|Invalid template"),
    "V4.remote_include": ("podman", r"No such file or directory: '(https?|git)"),
    "V7.schema_unknown_key": ("docker", r"additional propert|not allowed|does not match|unevaluated"),
    # Phase 2
    "V7.schema_name_pattern": ("docker", r"additional propert|does not match"),
    "K13.podman_mount_parse": ("podman", r"unknown mount option|could not parse mount"),
    "K13.docker_mount_parse": ("docker", r"too many colons|empty section between colons"),
    "K18.long_anonymous_volume": ("podman", r"KeyError: 'source'"),
    "V9.docker_command_split_error": ("docker", r"invalid command line string"),
    "V9.podman_command_split_error": ("podman", r"No closing quotation|No escaped character"),
    "V10.undefined_config_secret": ("docker", r"refers to undefined (config|secret)"),
    # Phase 3
    "V11.podman_regex_interpolation_reject": ("podman", r"could not parse mount|unknown mount option|not defined in top level"),
    "K3.service_env_mount_reject": ("podman", r"could not parse mount|unknown mount option"),
    # 0.5.0 (FUZZ-AUDIT fixes; evidence bench/probes4)
    "V13.podman_nesting_depth": ("podman", r"RecursionError|maximum recursion depth"),
    "V12.mapping_key_interpolation_reject": ("podman", r"Invalid interpolation|required variable|closing brace|"
                                                       r"Invalid variable interpolation"),
    "V14.x_podman_type": ("podman", r"has no attribute '(items|get)'"),
    "V15.empty_file": ("docker", r"empty compose file"),
    "V16.yaml_unicode_escape": ("docker", r"invalid Unicode character escape"),
    "V17.non_string_key": ("docker", r"non-string key"),
    "V18.schema_value": ("docker", r"validating |failed to cast|time: |invalid size|invalid suffix|invalid hostPort|"
                                   r"invalid containerPort|invalid proto|invalid IP address|invalid ranges|"
                                   r"no port specified|missing a target port|missing IP|unconvertible|"
                                   r"unexpected value type|cannot parse value|mem_swappiness|greater than or equal|"
                                   r"must start either|strconv\.|invalid boolean|invalid type|unexpected type|"
                                   r"must be a|expected a map|unsupported"),
    "V19.name_key_twice": ("docker", r"already set"),
    "K1.podman_type_reject": ("podman", r"TypeError|AttributeError|not iterable"),
}
# Docker rejections caused by a variable unset in the declared environment
# (Phase 2: empty container_name and empty sizes added, sealed-1 S0112 ... S0303)
ENV_REJECT = re.compile(r"required variable|empty section between colons|no port specified|bad host name ''|"
                        r"strconv.Atoi|container_name '' does not match|invalid size: ''|project name must not be empty")
SERVICE_ERROR = {
    # Phase 3: 1.3.0 / 1.5.0 spell the first 'CMD_SHELL' and report an
    # environment-sourced secret as 'unparsable secret'
    "V5.cmd_shell_list": r"CMD[-_]SHELL' takes a single string",
    "V6.environment_secret": r"uses environment source|unparsable secret",
    "K1.scalar_command": r"not iterable",   # 0.5.0
}


def unesc(v):
    return v.replace("$$", "$") if isinstance(v, str) else v


def pc_containers(p, s):
    sv = (p.get("services") or {}).get(s) or {}
    return [c for c in sv.get("containers", []) if "error" not in c]


def pc_opt(c, flag):
    o = c.get("other", [])
    out = []
    for i, a in enumerate(o):
        if a == flag and i + 1 < len(o):
            out.append(o[i + 1])
        elif a.startswith(flag + "="):
            out.append(a[len(flag) + 1:])
    return out


def pc_entrypoint(c):
    v = pc_opt(c, "--entrypoint")
    if not v:
        return []
    try:
        return json.loads(v[0])
    except ValueError:
        return v


def npath(p):
    """Path spelling only (Phase 2: '/a//b' and '/a/b' are one place)."""
    if not p:
        return p
    q = posixpath.normpath(p)
    return "/" + q.lstrip("/") if q.startswith("//") else q


def host_real(a, b):
    """Phase 3: podman-compose 1.5.0 passes some bind sources through
    os.path.realpath (1.6.0: abspath), so a source that is a symlink on the
    measurement host (macOS: /etc/localtime, /tmp -> /private/tmp, /home ->
    /System/Volumes/Data/home) is spelled as its target. Docker Compose keeps
    the path and the kernel follows the link at mount time: the same host file.
    For the older releases, a Docker-side source that is not among the podman
    sources but whose realpath on this host is, is replaced by that realpath.
    a, b: lists of source paths (docker, podman). Returns the new a."""
    if PODMAN_VERSION == "1.6.0":
        return a
    bs = set(b)
    out = []
    for x in a:
        if x not in bs and x.startswith("/"):
            r = os.path.realpath(x)
            for cand in (r, r.rstrip("/")):
                if cand in bs:
                    x = cand
                    break
        out.append(x)
    return out


def dc_targets(dsv):
    return collections.Counter(npath(v.get("target") or "") for v in dsv.get("volumes") or []
                               if v.get("type") in ("bind", "volume"))


def pc_targets(c):
    out = collections.Counter()
    for v in c.get("volumes", []):
        if v.startswith("mount:"):
            m = re.search(r"(?:destination|target|dst)=([^,]*)", v)
            out[npath(m.group(1) if m else "")] += 1
        else:
            parts = v.split(":")
            out[npath(parts[1] if len(parts) > 1 else parts[0])] += 1
    return out


def pc_env(c):
    d = {}
    for e in c.get("env", []):
        k, eq, v = e.partition("=")
        d[k] = v if eq else None
    return d


def pc_labels(c):
    d = {}
    for v in pc_opt(c, "--label"):
        k, _, val = v.partition("=")
        d[k] = val
    return d


def expand(pub, tgt):
    def rng(s):
        if s and re.fullmatch(r"\d+-\d+", s):
            a, b = map(int, s.split("-"))
            return [str(i) for i in range(a, b + 1)]
        return [s]
    t = rng(tgt)
    p = rng(pub) if pub else [""] * len(t)
    if len(p) == 1 and len(t) > 1:
        p = p * len(t)
    if len(p) != len(t):
        return [(pub or "", tgt)]
    return list(zip(p, t))


def pc_ports(c):
    out = set()
    for s in c.get("ports", []):
        s = str(s)
        proto = "tcp"
        if "/" in s:
            s, proto = s.rsplit("/", 1)
        parts = s.rsplit(":", 2) if s.count(":") <= 2 else [s]
        if len(parts) == 3:
            ip, pub, tgt = parts
        elif len(parts) == 2:
            ip, (pub, tgt) = "", parts
        else:
            ip, pub, tgt = "", "", parts[0]
        for a, b in expand(pub, tgt):
            out.add((ip, a, b, proto))
    return out


def dc_ports(ps):
    return {(p.get("host_ip", "") or "", str(p.get("published", "") or ""), str(p.get("target")),
             p.get("protocol", "tcp") or "tcp") for p in ps or []}


def dc_service(d, s):
    return ((d.get("model") or {}).get("services") or {}).get(s)


def dc_project(d):
    return (d.get("model") or {}).get("name")


def dc_networks(d, s):
    m = d["model"]
    sv = m["services"][s]
    if "network_mode" in sv:
        return None
    names = {}
    for k, v in (m.get("networks") or {}).items():
        names[k] = (v or {}).get("name", f"{m['name']}_{k}")
    return sorted(names.get(k, k) for k in (sv.get("networks") or {}))


def pc_networks(c):
    return sorted(n.split(":", 1)[0] for n in c.get("network", []))


def dc_count(d, s):
    sv = dc_service(d, s)
    if sv is None:
        return 0
    if sv.get("container_name"):
        return 1
    return sv.get("scale") or (sv.get("deploy") or {}).get("replicas") or 1


def check_finding(f, rec):
    """-> (status, note)."""
    d, p = rec["docker"], rec["podman"]
    rule = f["rule"]
    real = f.get("realised") or {}
    kind = real.get("kind")
    s = f.get("service")
    if kind is None:
        return "NM", "no oracle for this rule"
    if rule in REJECT:
        side, pat = REJECT[rule]
        rej, other = (d, p) if side == "docker" else (p, d)
        if rej.get("ok"):
            if side == "podman" and rule == "K1.timestamp":
                return "FP", "podman loaded"
            return "FP", f"{side} loaded"
        err = rej.get("error", "")
        if not re.search(pat, err):
            if ARTEFACT.search(err):
                return "NM", f"{side} failed on a missing repository file"
            return "NM", f"{side} rejected for another reason: {err[:90]}"
        if not other.get("ok"):
            return "NM", "both engines reject"
        if rule == "K17.legacy_v1" and (p.get("service_names") or []):
            return "FP", "podman loaded services"
        return "TP", "predicted rejection observed"
    if rule in SERVICE_ERROR:
        if not (d.get("ok") and p.get("ok")):
            return "NM", "an engine did not load the file"
        sv = (p.get("services") or {}).get(s) or {}
        errs = [c.get("error", "") for c in sv.get("containers", []) if "error" in c]
        if any(re.search(SERVICE_ERROR[rule], e) for e in errs):
            return "TP", "podman service error observed"
        return "FP", "no podman service error"
    if not (d.get("ok") and p.get("ok")):
        why = (d.get("error") or p.get("error") or "")[:80]
        return "NM", "an engine did not load the file: " + why
    if kind == "service_set":   # Phase 3 (K20)
        a = s in ((d.get("model") or {}).get("services") or {})
        b = s in (p.get("service_names") or [])
        return ("TP" if a != b else "FP"), f"service {s}: docker={a} podman={b}"
    dsv = dc_service(d, s) if s else None
    pcs = pc_containers(p, s) if s else []
    if s and (dsv is None or not pcs):
        return "NM", "service not realised by one engine"
    c0 = pcs[0] if pcs else None
    if kind == "env_label":
        mp, key = real.get("map"), real.get("key")
        if mp == "environment":
            dv = unesc(dkeys(dsv.get("environment")).get(key, "<absent>"))
            pv = pc_env(c0).get(key, "<absent>")
        elif mp == "labels":
            dv = unesc(dkeys(dsv.get("labels")).get(key, "<absent>"))
            pv = pc_labels(c0).get(key, "<absent>")
        else:
            return "NM", f"{mp} is not in the podman run arguments"
        exact = dv == f["engines"][D_ID] and pv == f["engines"][P_ID]
        return ("TP" if dv != pv else "FP"), f"docker={dv!r} podman={pv!r} exact={exact}"
    if kind == "field":
        fld = real.get("field")
        if fld == "ports":
            a, b = dc_ports(dsv.get("ports")), pc_ports(c0)
            return ("TP" if a != b else "FP"), f"ports docker={sorted(a)[:3]} podman={sorted(b)[:3]}"
        if fld == "restart":
            a, b = dsv.get("restart"), (pc_opt(c0, "--restart") or [None])[0]
            return ("TP" if a != b else "FP"), f"restart docker={a!r} podman={b!r}"
        if fld == "user":
            a, b = dsv.get("user"), (pc_opt(c0, "-u") or pc_opt(c0, "--user") or [None])[0]
            return ("TP" if str(a) != str(b) else "FP"), f"user docker={a!r} podman={b!r}"
        if fld == "image":
            a, b = dsv.get("image"), (p["services"][s] or {}).get("image")
            return ("TP" if a != b else "FP"), f"image docker={a!r} podman={b!r}"
        if fld == "expose":
            a = sorted(str(x) for x in dsv.get("expose") or [])
            b = sorted(pc_opt(c0, "--expose"))
            return ("TP" if a != b else "FP"), f"expose docker={a} podman={b}"
        return "NM", f"field {fld} not compared"
    if kind == "location":
        k2 = real.get("kind2")
        if k2 == "env":
            key = real.get("key")
            dv = unesc(dkeys(dsv.get("environment")).get(key, "<absent>"))
            pv = pc_env(c0).get(key, "<absent>")
            return ("TP" if dv != pv else "FP"), f"env {key} docker={dv!r} podman={pv!r}"
        if k2 == "label":
            key = real.get("key")
            dv = unesc(dkeys(dsv.get("labels")).get(key, "<absent>"))
            pv = pc_labels(c0).get(key, "<absent>")
            return ("TP" if dv != pv else "FP"), f"label {key} docker={dv!r} podman={pv!r}"
        if k2 == "image":
            a, b = unesc(dsv.get("image")), (p["services"][s] or {}).get("image")
            return ("TP" if a != b else "FP"), f"image docker={a!r} podman={b!r}"
        if k2 == "ports":
            a, b = dc_ports(dsv.get("ports")), pc_ports(c0)
            return ("TP" if a != b else "FP"), "ports"
        if k2 == "volumes":
            a = sorted(unesc(v.get("source", "")).rstrip("/") for v in dsv.get("volumes") or [])
            b = []
            for v in c0.get("volumes", []):
                if v.startswith("mount:"):
                    m = re.search(r"source=([^,]+)", v)
                    b.append((m.group(1) if m else "").rstrip("/"))
                else:
                    b.append(v.split(":", 1)[0].rstrip("/"))
            a = [npath(x) for x in a if x.startswith("/")]
            b = [npath(x) for x in b if x.startswith("/")]
            a = host_real(a, b)
            return ("TP" if sorted(a) != sorted(b) else "FP"), f"bind docker={a[:3]} podman={b[:3]}"
        if k2 in ("command", "entrypoint"):
            a = [unesc(x) for x in (dsv.get(k2) or [])]
            b = c0.get("command") if k2 == "command" else pc_entrypoint(c0)
            return ("TP" if a != (b or []) else "FP"), f"{k2} docker={a[:6]} podman={(b or [])[:6]}"
        return "NM", f"location kind {k2} not compared"
    if kind == "command":
        k2 = real.get("kind2", "command")
        a = [unesc(x) for x in (dsv.get(k2) or [])]
        b = c0.get("command") if k2 == "command" else pc_entrypoint(c0)
        return ("TP" if a != (b or []) else "FP"), f"{k2} docker={a[:6]} podman={(b or [])[:6]}"
    if kind == "mount_target":
        a, b = dc_targets(dsv), pc_targets(c0)
        return ("TP" if a != b else "FP"), f"targets docker={sorted(a.items())[:4]} podman={sorted(b.items())[:4]}"
    if kind == "network":
        a = dc_networks(d, s)
        if a is None:
            return "NM", "network_mode"
        b = pc_networks(c0)
        return ("TP" if a != b else "FP"), f"networks docker={a} podman={b}"
    if kind == "count":
        if rule == "K7.duplicate_container_name":
            svcs = real.get("services") or []
            a = sum(dc_count(d, x) for x in svcs)
            b = len({c["name"] for x in svcs for c in ((p.get("services") or {}).get(x) or {}).get("containers", [])})
            return ("TP" if a != b else "FP"), f"containers docker={a} podman={b}"
        a = dc_count(d, s)
        b = len(((p.get("services") or {}).get(s) or {}).get("containers", []))
        return ("TP" if a != b else "FP"), f"containers docker={a} podman={b}"
    if kind == "project":
        a, b = dc_project(d), p.get("project")
        return ("TP" if a != b else "FP"), f"project docker={a!r} podman={b!r}"
    if kind == "keeps_key":
        key = real.get("key")
        node = dsv
        for part in key.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        return ("TP" if node not in (None, {}, []) else "FP"), f"docker model keeps {key}: {node is not None}"
    if kind == "container_names":
        proj = dc_project(d)
        a = sorted(f"{proj}-{s}-{i}" for i in range(1, dc_count(d, s) + 1))
        b = sorted(c["name"] for c in pcs)
        return ("TP" if a != b else "FP"), f"names docker={a[:2]} podman={b[:2]}"
    if kind == "build_image":
        a, b = dsv.get("image") or f"{dc_project(d)}-{s}", (p["services"][s] or {}).get("image")
        return ("TP" if a != b else "FP"), f"image docker={a!r} podman={b!r}"
    if kind == "anon_volume":
        t = real.get("target")
        t = t.rstrip("/") or "/"
        a = [v for v in dsv.get("volumes") or [] if (v.get("target") or "").rstrip("/") == t]
        b = [v for v in c0.get("volumes", []) if re.search(r"(destination|target)=" + re.escape(t) + r"/?(,|$)", v)
             or v.rstrip("/").endswith(":" + t)]
        anon_d = bool(a) and all(v.get("type") == "volume" and not v.get("source") for v in a)
        named_p = any("source=" in v and re.search(r"source=[^,]+", v) for v in b)
        if PODMAN_VERSION != "1.6.0":
            # Phase 3: 1.3.0 / 1.5.0 pass the generated named volume as `-v name:/t[:opts]`
            for v in c0.get("volumes", []):
                if v.startswith("mount:"):
                    continue
                parts = v.split(":")
                if len(parts) >= 2 and npath(parts[1]) == npath(t) and parts[0] and not parts[0].startswith(("/", ".", "~")):
                    named_p = True
        return ("TP" if anon_d and named_p else "FP"), f"docker anon={anon_d} podman named={named_p}"
    return "NM", f"kind {kind} not handled"


def measured_divergences(rec, raw):
    """Facet-level measured divergences on a both-load file (Phase 0 comparator
    classes, systematic naming excluded). -> list of (facet, service, key)."""
    d, p = rec["docker"], rec["podman"]
    out = []
    if d.get("ok") != p.get("ok"):
        side = "docker" if not d.get("ok") else "podman"
        err = (d if side == "docker" else p).get("error", "")
        if ARTEFACT.search(err):
            return [("artefact", None, side)]
        env_img = False
        m_img = re.search(r'service "([^"]+)" has neither an image', err)
        if m_img:
            sv_raw = ((raw or {}).get("services") or {}).get(m_img.group(1)) or {}
            env_img = isinstance(sv_raw, dict) and "$" in str(sv_raw.get("image", ""))
        if env_img or ENV_REJECT.search(err) and "services" in (raw or {}):
            # environment-dependent unless the tool attributes it (K3.required)
            out.append(("reject:" + side + ":env", None, err[:80]))
        else:
            out.append(("reject:" + side, None, err[:80]))
        return out
    if not d.get("ok"):
        return [("both_reject", None, None)]
    m = d["model"]
    if m.get("name") != p.get("project"):
        out.append(("project", None, None))
    for s, dsv in (m.get("services") or {}).items():
        sv = (p.get("services") or {}).get(s)
        if sv is None:
            out.append(("service_set", s, None))
            continue
        errs = [c for c in sv.get("containers", []) if "error" in c]
        if errs and not any(re.search(r"bind source path does not exist", c["error"]) for c in errs):
            out.append(("service_error", s, None))
            continue
        if errs:
            out.append(("artefact", s, "bind"))
            continue
        c0 = sv["containers"][0]
        if dc_count(d, s) != len(sv["containers"]):
            out.append(("count", s, None))
        dn = dc_networks(d, s)
        if dn is not None and dn != pc_networks(c0):
            out.append(("network", s, None))
        de = {k: unesc(v) for k, v in dkeys(dsv.get("environment")).items() if v is not None}
        pe = pc_env(c0)
        if PODMAN_VERSION != "1.6.0":
            # Phase 3: 1.3.0 passes `-e KEY` (no value); podman fills it from
            # podman-compose's own process environment. The bench harness's is empty
            # of compose variables; a probe may name what it holds (the PODMAN_* names
            # podman-compose 1.3.0 copies there from .env) in rec["podman_process_env"]
            penv = rec.get("podman_process_env") or {}
            pe = {k: (v if v is not None else penv.get(k)) for k, v in pe.items()}
            pe = {k: v for k, v in pe.items() if v is not None}
        for k in sorted(set(de) | set(pe)):
            a, b = de.get(k, "<absent>"), pe.get(k, "<absent>")
            if a != b:
                renv = (((raw or {}).get("services") or {}).get(s) or {}).get("environment")
                rv = renv.get(k) if isinstance(renv, dict) else next(
                    (x for x in (renv or []) if isinstance(x, str) and x.split("=", 1)[0] == k), None)
                if "PWD" in str(rv):
                    continue  # harness artefact: only compose-go supplies PWD in an empty environment
                out.append(("env", s, k))
        dl = {k: unesc(v) for k, v in dkeys(dsv.get("labels")).items()}
        pl = {k: v for k, v in pc_labels(c0).items() if not k.startswith(("io.podman", "com.docker", "PODMAN_"))}
        for k in sorted(set(dl) | set(pl)):
            if dl.get(k, "<absent>") != pl.get(k, "<absent>"):
                out.append(("label", s, k))
        if dc_ports(dsv.get("ports")) != pc_ports(c0):
            out.append(("ports", s, None))
        img_d, img_p = dsv.get("image"), sv.get("image")
        if img_d != img_p and not (img_d is None or img_d == f"{m['name']}-{s}") :
            out.append(("image", s, None))
        rd, rp = dsv.get("restart"), (pc_opt(c0, "--restart") or [None])[0]
        if (rd or None) != (rp or None):
            out.append(("restart", s, None))
        anon_d = [v.get("target") for v in dsv.get("volumes") or [] if v.get("type") == "volume" and not v.get("source")]
        env_anon = False
        if anon_d:
            # Phase 2: a target that is not a path comes from an unset variable ('.:', ':')
            env_anon = not str(anon_d[0]).startswith("/") and "$" in json.dumps(
                (((raw or {}).get("services") or {}).get(s) or {}).get("volumes"), default=str)
            out.append(("anon_volume:env" if env_anon else "anon_volume", s, anon_d[0]))
        a = [x for x in [npath(unesc(v.get("source", ""))).rstrip("/") for v in dsv.get("volumes") or [] if v.get("type") == "bind"]]
        srcs = [v.split(":", 1)[0] for v in c0.get("volumes", []) if not v.startswith("mount:")]
        if PODMAN_VERSION != "1.6.0":
            # Phase 3: 1.3.0 passes a long-form bind's relative source as written; podman
            # resolves it against its working directory, and podman-compose 1.3.0 has
            # os.chdir()'d to the compose file's directory (the working_dir label):
            # the same place as Docker Compose's project directory
            wd = (pc_labels(c0).get("com.docker.compose.project.working_dir") or "")
            srcs = [posixpath.join(wd, x) if x.startswith(".") and wd else x for x in srcs]
        b = [npath(x).rstrip("/") for x in srcs]
        a = sorted(x or "/" for x in a if x.startswith("/") or x == "")
        b = sorted(x or "/" for x in b if x.startswith("/") or x == "")
        a = sorted(host_real(a, b))
        uses_pwd = "PWD" in json.dumps(((raw or {}).get("services") or {}).get(s, {}), default=str)
        if a != b and not uses_pwd:
            out.append(("bind", s, None))
        cd = [unesc(x) for x in (dsv.get("command") or [])]
        if c0.get("command") is not None and cd != (c0.get("command") or []):
            out.append(("command", s, None))
        # Phase 2 facets: entrypoint, mount targets (count per container path)
        ed = [unesc(x) for x in (dsv.get("entrypoint") or [])]
        if ed != (pc_entrypoint(c0) or []):
            out.append(("entrypoint", s, None))
        if dc_targets(dsv) != pc_targets(c0) and not uses_pwd:
            out.append(("mount_target:env" if env_anon else "mount_target", s, None))
    return out


FACET_OF_KIND = {"env_label": None, "field": None, "location": None, "command": "command",
                 "network": "network", "count": "count", "project": "project", "anon_volume": "anon_volume",
                 "service_error": "service_error"}


def dkeys(m):
    """Docker's `config --format json` writes a literal `$` as `$$` in mapping keys too
    (Phase 3, probe3:key_interp): unescape the keys."""
    return {unesc(k): v for k, v in m.items()} if isinstance(m, dict) else {}


def covers(f, div):
    """Does finding f attribute measured divergence div=(facet, service, key)?"""
    facet, s, key = div
    real = f.get("realised") or {}
    kind = real.get("kind")
    if facet.startswith("reject:"):
        side = facet.split(":")[1]
        return f["effect"] == f"{side}_rejects"
    if facet == "service_error":
        return f["effect"] == "podman_service_error" and f.get("service") == s
    if facet == "network" and kind == "project":
        return True   # Phase 3: network names carry the project name (K8)
    if f.get("service") not in (None, s) and kind != "count":
        return False
    if facet in ("env", "label"):
        if kind == "env_label":
            return real.get("key") == key and real.get("map") == ("environment" if facet == "env" else "labels")
        if kind == "location":
            return real.get("kind2") == facet and (real.get("key") == key or key in (real.get("alt_keys") or []))
        return False
    if facet == "ports":
        return (kind == "field" and real.get("field") == "ports") or (kind == "location" and real.get("kind2") == "ports")
    if facet == "restart":
        return (kind == "field" and real.get("field") == "restart") or \
            (kind == "keeps_key" and real.get("key") == "deploy.restart_policy")
    if facet == "image":
        return (kind == "location" and real.get("kind2") == "image") or (kind == "field" and real.get("field") == "image")
    if facet == "bind":
        return (kind == "location" and real.get("kind2") == "volumes") or kind == "mount_target"
    if facet == "command":
        return (kind == "command" and real.get("kind2", "command") == "command") or \
            (kind == "location" and real.get("kind2") == "command")
    if facet == "entrypoint":
        return (kind == "command" and real.get("kind2") == "entrypoint") or \
            (kind == "location" and real.get("kind2") == "entrypoint")
    if facet == "mount_target":
        return kind == "mount_target"
    if facet == "anon_volume":
        return kind in ("anon_volume", "mount_target")
    if facet == "count":
        if f["rule"] == "K9.ignored_key" and real.get("key") == "scale":
            return f.get("service") == s   # Phase 3: 1.3.0 does not read `scale`
        return kind == "count" and (f.get("service") == s or s in (real.get("services") or []))
    return kind == facet
