"""Judgement rules: Docker Compose 5.8.1 vs one pinned podman-compose release, file only.

Every rule is a pure function of the analysis context and appends findings.
A finding says what each engine realises at one place in the file; it never
says which engine is right. RULES records, per rule, its class, the effect, the
evidence it rests on, and the realised facet the bench oracle can check.
"""
import datetime, hashlib, json, posixpath, re, shlex

from . import interp as I
from . import schema as SCHEMA
from .shellwords import SplitError, go_shellwords, py_shlex
from .yamlio import (DEPTH_REJECT, DEPTH_UNSURE, PODMAN_DEPTH_FAIL, Timestamp, go_string, go_time_string,
                     py_string)

D_ID = "docker-compose@5.8.1"
P_ID = "podman-compose@1.6.0"

# rule id -> (class, effect, evidence, oracle facet kind or None)
RULES = {
    "K1.scalar_string": ("K1", "value", ["probe:typing.yml", "probe:typing_float.yml", "private-sample:1 file"], "env_label"),
    "K1.field_scalar": ("K1", "value", ["probe:typing.yml", "probe:octal_port.yml", "private-sample:1 file"], "field"),
    "K1.timestamp": ("K1", "podman_rejects", ["probe:timestamp_x.yml", "src:config_hash"], "accept"),
    "K1.nonfinite": ("K1", "docker_rejects", ["probe:inf_label.yml"], "accept"),
    "K2.bool_case": ("K2", "value", ["probe:typing.yml", "private-sample:2 files"], "env_label"),
    "K3.service_env_scope": ("K3", "value", ["probe:k3default.yml", "private-sample:2 files", "src:interpolation_scope"], "location"),
    "K3.required_from_service_env": ("K3", "docker_rejects", ["private-sample:1 file", "src:interpolation_scope"], "accept"),
    "K3.non_string_env_value": ("K3", "podman_rejects", ["probe:envint.yml"], "accept"),
    "K4.default_network": ("K4", "value", ["private-sample:6 files", "src:default_network"], "network"),
    "K5.replicas_without_mode": ("K5", "value", ["private-sample:2 files", "src:replicas"], "count"),
    "K6.duplicate_key": ("K6", "docker_rejects", ["probe:dupkey.yml"], "accept"),
    "K7.duplicate_container_name": ("K7", "value", ["src:container_dedup"], "count"),
    "K8.project_name": ("K8", "value", ["probe:projname.yml"], "project"),
    "K9.ignored_key": ("K9", "podman_ignores", ["src:podman-unreferenced-keys.txt"], "keeps_key"),
    "K10.container_separator": ("K10", "value", ["private-sample:174 files", "pack:naming"], "container_names"),
    "K10b.build_image_name": ("K10", "value", ["private-sample:87 files", "pack:naming"], "build_image"),
    "K14.depends_on_required_restart": ("K14", "podman_ignores", ["src:normalize_service depends_on"], None),
    "K16.explicit_default_network": ("K16", "podman_rejects", ["private-sample:3 files"], "accept"),
    "K17.legacy_v1": ("K17", "docker_rejects", ["private-sample:2 files"], "accept"),
    "K18.anonymous_volume": ("K18", "value", ["private-sample:6 files", "src:fix_mount_dict"], "anon_volume"),
    "V1.no_image_no_build": ("V", "docker_rejects", ["private-sample:3 files"], "accept"),
    "V2.undefined_dependency": ("V", "docker_rejects", ["private-sample:2 files"], "accept"),
    "V3.podman_interpolation_syntax": ("V", "podman_rejects", ["probe:brace.yml", "probe:dash.yml", "private-sample:1 file"], "accept"),
    "V3.docker_interpolation_syntax": ("V", "docker_rejects", ["emulation"], "accept"),
    "V4.remote_include": ("V", "podman_rejects", ["private-sample:1 file"], "accept"),
    "V5.cmd_shell_list": ("V", "podman_service_error", ["private-sample:1 file", "src:healthcheck"], "service_error"),
    "V6.environment_secret": ("V", "podman_service_error", ["private-sample:1 file", "src:env_secret"], "service_error"),
    "V7.schema_unknown_key": ("V", "docker_rejects", ["private-sample:files Docker rejects for additional properties", "pack:schema_keys"], "accept"),
    "V8.command_split_order": ("V", "value", ["probe:dash.yml", "src:command_split"], "command"),
    # Phase 2: rules for the misses of the Phase 1 sealed sample
    "K11.external_network_name": ("K11", "value", ["probe2:ext_netname.yml", "probe2:ext_netname_default.yml", "private-sample:1 file", "src:get_net_args_from_networks"], "network"),
    "K12.duplicate_mount_target": ("K12", "value", ["probe2:dupmount.yml", "private-sample:1 file"], "mount_target"),
    "K13.short_volume_target": ("K13", "value", ["probe2:anon_opt_ok.yml", "src:parse_short_mount"], "mount_target"),
    "K13.podman_mount_parse": ("K13", "podman_rejects", ["probe2:mount3.yml", "probe2:mount_nocopy.yml", "probe2:mount_bad_opt.yml", "probe2:mount_drive.yml", "private-sample:1 file", "src:parse_short_mount"], "accept"),
    "K13.docker_mount_parse": ("K13", "docker_rejects", ["probe2:mount4.yml"], "accept"),
    "K18.long_anonymous_volume": ("K18", "podman_rejects", ["probe2:anon_long.yml", "issue:podman-compose#1568"],
                                  "accept"),
    "V7.schema_name_pattern": ("V", "docker_rejects", ["probe2:netpat.yml", "probe2:volpat.yml", "private-sample:1 file", "pack:schema"], "accept"),
    "V9.command_shell_split": ("V", "value", ["probe2:shellwords.yml", "probe2:shellwords2.yml", "private-sample:2 files", "src:go-shellwords"], "command"),
    "V9.docker_command_split_error": ("V", "docker_rejects", ["probe2:shellwords_paren.yml",
                                                              "probe2:shellwords_rparen.yml"], "accept"),
    "V9.podman_command_split_error": ("V", "podman_rejects", ["src:shlex.split"], "accept"),
    # Phase 3: older podman-compose releases (each needs a pack `behaviour` switch to fire)
    "V11.podman_regex_interpolation": ("V", "value", ["probe3:regex_interp", "probe3:regex_unclosed", "src:var_re", "private-sample:2 files"], "location"),
    "V11.podman_regex_interpolation_reject": ("V", "podman_rejects", ["probe3:regex_reject", "src:var_re", "private-sample:1 file"], "accept"),
    "V12.mapping_key_not_interpolated": ("V", "value", ["probe3:key_interp", "src:rec_subs keys", "private-sample:1 file"], "location"),
    "V12.mapping_key_interpolated": ("V", "value", ["probe3:key_interp", "src:compose-go values only"],
                                     "location"),
    "K3.service_env_mount_reject": ("K3", "podman_rejects", ["src:interpolation_scope", "private-sample:1 file"], "accept"),
    "K19.env_passthrough_dotenv": ("K19", "value", ["probe3:env_passthrough", "src:container_to_args -e",
                                                    "issue:podman-compose#1160"], "location"),
    "K20.dotenv_compose_profiles": ("K20", "value", ["probe3:dotenv_profiles", "src:_parse_compose_file profiles",
                                                     "issue:getsentry/self-hosted#4356"], "service_set"),
    "V10.undefined_config_secret": ("V", "docker_rejects", ["probe2:undef_config.yml", "probe2:undef_secret.yml", "probe2:undef_secret_long.yml", "probe2:undef_config_inactive.yml", "private-sample:1 file"],
                                    "accept"),
    # 0.5.0: rules for the defects of the adversarial fuzz audit (FUZZ-AUDIT.md); evidence in bench/probes4
    "V13.podman_nesting_depth": ("V", "podman_rejects", ["probe4:depth"], "accept"),
    "V12.mapping_key_interpolation_reject": ("V", "podman_rejects", ["probe4:key_interp_error", "src:rec_subs keys"], "accept"),
    "V14.x_podman_type": ("V", "podman_rejects", ["probe4:x_podman"], "accept"),
    "V15.empty_file": ("V", "docker_rejects", ["probe4:empty"], "accept"),
    "V16.yaml_unicode_escape": ("V", "docker_rejects", ["probe4:escapes"], "accept"),
    "V17.non_string_key": ("V", "docker_rejects", ["probe4:keys"], "accept"),
    "V19.name_key_twice": ("V", "docker_rejects", ["probe4:dupkey_alias/name_alias.yml"], "accept"),
    "V18.schema_value": ("V", "docker_rejects", ["probe4:schema/matrix.jsonl", "probe4:schema/cast.jsonl",
                                                 "probe4:schema/edge.jsonl", "pack:schema"], "accept"),
    "K1.mapping_key": ("K1", "value", ["probe4:keys"], "location"),
    "K1.podman_type_reject": ("K1", "podman_rejects", ["probe4:keys", "probe4:name", "probe4:volume_items"], "accept"),
    "K1.scalar_command": ("K1", "podman_service_error", ["probe4:command"], "service_error"),
    "K1.command_value": ("K1", "value", ["probe4:command", "probe4:entrypoint"], "command"),
}

CLASS_TITLES = {
    "K1": "YAML 1.1 / 1.2 typing",
    "K2": "Boolean capitalisation",
    "K3": "Interpolation from the service environment",
    "K4": "Default network assignment",
    "K5": "deploy.replicas without mode",
    "K6": "Duplicate keys",
    "K7": "Duplicate container_name",
    "K8": "Project name normalisation",
    "K9": "Keys podman-compose does not read",
    "K10": "Naming separator (systematic)",
    "K11": "Legacy external network name (external.name)",
    "K12": "Duplicate mounts on one target",
    "K13": "Short-syntax volume parsing",
    "K14": "depends_on required / restart",
    "K16": "Declaring the implicit default network",
    "K17": "Legacy v1 format",
    "K18": "Anonymous volumes",
    "K19": "Source of value-less environment entries (.env)",
    "K20": "COMPOSE_PROFILES from .env / the environment",
    "V": "Validation strictness and syntax",
}
SYSTEMATIC = {"K10"}
# Phase 3: classes that exist only for releases whose pack sets the switch
VERSION_ONLY_CLASSES = {"K19": "env_passthrough", "K20": "compose_profiles_env"}
# Phase 3: which pack switches a rule's finding rests on (added to its evidence)
BEHAVIOUR_EVIDENCE = {
    "K3.service_env_scope": ("service_env_scope", "interpolation"),
    "K3.required_from_service_env": ("service_env_scope", "interpolation"),
    "K3.service_env_mount_reject": ("service_env_scope", "interpolation"),
    "K8.project_name": ("project_name",),
    "K5.replicas_without_mode": ("replicas",),
    "V8.command_split_order": ("interpolation",),
    "V11.podman_regex_interpolation": ("interpolation",),
    "V11.podman_regex_interpolation_reject": ("interpolation",),
    "V12.mapping_key_not_interpolated": ("mapping_keys",),
    "K19.env_passthrough_dotenv": ("env_passthrough",),
    "K20.dotenv_compose_profiles": ("compose_profiles_env",),
}


def classes_for(pack):
    b = pack.get("behaviour") or {}
    return [c for c in CLASSES if c not in VERSION_ONLY_CLASSES or VERSION_ONLY_CLASSES[c] in b]
CLASSES = sorted(CLASS_TITLES, key=lambda c: (c[0], int(re.sub(r"\D", "", c) or 0), c))

PODMAN_BUILTIN_VARS = {"COMPOSE_PROJECT_DIR", "COMPOSE_FILE", "COMPOSE_PATH_SEPARATOR",
                       "COMPOSE_PROJECT_NAME"}
STRINGIFIED_MAPS = ("environment", "labels", "annotations")
STRING_FIELDS = ("restart", "user", "image", "hostname", "working_dir", "container_name",
                 "stop_signal", "platform", "pid", "ipc", "network_mode")
STRING_LISTS = ("ports", "expose", "dns", "dns_search", "extra_hosts", "command", "entrypoint",
                "cap_add", "cap_drop", "group_add")


def ptr(path):
    return "/".join(str(p) for p in path) or "/"


class Ctx:
    def __init__(self, doc, env, project_dir, profiles, packs):
        self.doc = doc
        self.D = doc.docker
        self.P = doc.podman
        self.env = env
        self.project_dir = project_dir
        self.profiles = set(profiles)
        self.dpack, self.ppack = packs
        self.p_id = self.ppack["id"]
        self.pb = self.ppack.get("behaviour", {})   # Phase 3: per-release behaviour switches
        self.dotenv_keys = set()                    # Phase 3: names that came from .env only
        self.findings = []
        self.undecidable = []     # (class or "*", reason)
        self.notes = []
        self.docker_rejects = False
        self.podman_rejects = False
        self.both_fail = False      # 0.5.0: a value neither engine reads (no finding, no note)
        self.both_reject = None     # 0.5.0: why neither engine reads the file (both_engines_reject)
        ds = self.D.get("services") if isinstance(self.D, dict) else None
        self.dsvc = ds if isinstance(ds, dict) else {}
        ps = self.P.get("services") if isinstance(self.P, dict) else None
        self.psvc = {str(k): v for k, v in ps.items()} if isinstance(ps, dict) else {}
        xp = self.D.get("x-podman") if isinstance(self.D, dict) else None
        self.x_podman = xp if isinstance(xp, dict) else {}

    # -- helpers ---------------------------------------------------------------------
    def line(self, path):
        while path:
            if path in self.doc.lines:
                return self.doc.lines[path]
            path = path[:-1]
        return self.doc.lines.get((), 1)

    def add(self, rule, path, docker, podman, service=None, facet=None, condition=None, detail=None):
        cls, effect, evidence, kind = RULES[rule]
        sw = [k for k in BEHAVIOUR_EVIDENCE.get(rule, ()) if k in self.pb]
        if sw:
            evidence = list(evidence) + [f"pack:{self.p_id}:behaviour.{k}={self.pb[k]}" for k in sw]
        f = {
            "rule": rule, "class": cls, "effect": effect, "path": ptr(path), "line": self.line(tuple(path)),
            "service": service, "engines": {D_ID: docker, self.p_id: podman}, "evidence": evidence,
            "realised": dict(facet or {}, kind=kind) if kind else None,
        }
        if condition:
            f["condition"] = condition
        if detail:
            f["detail"] = detail
        if effect == "docker_rejects":
            self.docker_rejects = True
        if effect == "podman_rejects":
            self.podman_rejects = True
        self.findings.append(f)

    def active(self, name, svc):
        if not isinstance(svc, dict):
            return False
        prof = svc.get("profiles")
        if not prof:
            return True
        if isinstance(prof, list):
            return bool(self.profiles & {str(p) for p in prof})
        return False

    def services(self, active_only=True):
        for name in sorted(self.dsvc, key=str):
            svc = self.dsvc[name]
            if not isinstance(svc, dict):
                continue
            if active_only and not self.active(name, svc):
                continue
            yield str(name), svc, self.psvc.get(str(name))

    # -- Phase 3: the podman side's interpolation, per pinned release ----------------
    def pi(self, s, env):
        if self.pb.get("interpolation") == "var_re":
            try:
                return I.podman_var_re(s, env)[0], None
            except I.InterpError as e:
                return None, str(e)
        return _pi(s, env)

    def pscope(self, shell, penv):
        """The substitution map podman-compose builds for one service (rec_subs)."""
        if self.pb.get("service_env_scope") == "raw":
            # 1.3.0: the service environment joins the map unsubstituted, its values are
            # substituted once against that map, and the map is updated with the result
            raw = dict(shell)
            raw.update({k: v for k, v in penv.items() if k not in shell})
            scope = dict(raw)
            for k, v in penv.items():
                if k in shell:
                    continue
                if isinstance(v, str):
                    vv, e = self.pi(v, raw)
                    if e is None:
                        scope[k] = vv
                    else:
                        scope.pop(k, None)
            return scope
        scope = dict(shell)
        for k, v in penv.items():
            if k in shell:
                continue
            if isinstance(v, str):
                vv, e = self.pi(v, shell)
                if e is None:
                    scope[k] = vv
            else:
                scope[k] = v
        return scope

    def compat(self, key):
        v = self.x_podman.get(key)
        return v is True or (isinstance(v, str) and v.lower() in ("true", "1", "yes"))


# ---- whole-document rules ---------------------------------------------------------
def r_duplicate_keys(c):
    for path, line in c.doc.dup_keys:
        c.add("K6.duplicate_key", path, "rejects (mapping key already defined)", "reads it; the later value wins",
              facet={"engine": "docker"})


def _inactive(c, path):
    """A service podman-compose leaves out (its profiles are not enabled)."""
    if len(path) < 2 or path[0] != "services" or not isinstance(c.P.get("services"), dict):
        return False
    svc = c.P["services"].get(path[1])
    return isinstance(svc, dict) and not c.active(path[1], svc)


def r_timestamps(c):
    for path, text in c.doc.timestamps:
        if _inactive(c, path):
            continue   # 0.5.0: podman-compose does not serialise it (bench/probes4/timestamps/inactive_label.yml)
        c.add("K1.timestamp", path, "reads it as a string", f"fails at load: the date {text!r} cannot be serialised to JSON",
              facet={"engine": "podman"})


def r_nonfinite(c):
    for path, text in c.doc.nonfinite:
        c.add("K1.nonfinite", path, f"rejects ({text} cannot be represented in JSON)", f"reads {text} as a number",
              facet={"engine": "docker"})


def r_top_level(c):
    D = c.D
    allowed = set(c.dpack["schema_keys"]["top"])
    unknown = sorted(k for k in D if not str(k).startswith("x-") and k not in allowed)
    if "services" not in D:
        if unknown:
            c.add("K17.legacy_v1", (), "rejects (legacy format without top-level services)", "reads it as zero services",
                  facet={"engine": "docker"}, detail={"keys": unknown[:10]})
        return
    for k in unknown:
        c.add("V7.schema_unknown_key", (k,), f"rejects (undefined top-level key {k})", "ignores it and reads the file",
              facet={"engine": "docker"})


def r_schema_keys(c):
    sk = c.dpack["schema_keys"]
    name_ok = re.compile(r"^[a-zA-Z0-9._-]+$")

    def check(obj, allowed, path):
        if not isinstance(obj, dict):
            return
        for k in obj:
            ks = str(k)
            if ks.startswith("x-") or ks in allowed:
                continue
            c.add("V7.schema_unknown_key", path + (ks,), f"rejects (undefined key {ks} in {ptr(path)})", "ignores it and reads the file",
                  facet={"engine": "docker"})

    for name, svc in c.dsvc.items():
        if not name_ok.match(str(name)):
            c.add("V7.schema_unknown_key", ("services", name), "rejects (characters in the service name)", "reads it unchanged",
                  facet={"engine": "docker"})
        if not isinstance(svc, dict):
            continue
        base = ("services", name)
        check(svc, set(sk["service"]), base)
        if isinstance(svc.get("deploy"), dict):
            check(svc["deploy"], set(sk["deploy"]), base + ("deploy",))
        if isinstance(svc.get("healthcheck"), dict):
            check(svc["healthcheck"], set(sk["healthcheck"]), base + ("healthcheck",))
        if isinstance(svc.get("build"), dict) and sk.get("build"):
            check(svc["build"], set(sk["build"]), base + ("build",))
    for top, key in (("networks", "network"), ("volumes", "volume"), ("secrets", "secret"),
                     ("configs", "config")):
        defs = c.D.get(top)
        if isinstance(defs, dict):
            for n, d in defs.items():
                check(d, set(sk[key]), (top, n))


def r_include(c):
    inc = c.D.get("include")
    if not inc:
        return
    items = inc if isinstance(inc, list) else [inc]
    for i, it in enumerate(items):
        paths = []
        if isinstance(it, str):
            paths = [it]
        elif isinstance(it, dict):
            p = it.get("path")
            paths = p if isinstance(p, list) else [p]
        for p in paths:
            if not isinstance(p, str):
                continue
            if re.match(r"^(https?://|git@|ssh://|git::)", p) or p.endswith(".git"):
                c.add("V4.remote_include", ("include", i), "fetches and reads the remote file (needs the network)",
                      "fails, opening it as a local path", facet={"engine": "podman"},
                      condition="if Docker Compose's remote fetch succeeds")
            else:
                c.undecidable.append(("*", f"include reads another file {p!r} (cannot be decided from this file alone)"))


# ---- interpolation (K3, V3, V8) -----------------------------------------------------
def _norm_env(v):
    """podman norm_as_dict / docker's equivalent: list or dict -> {key: raw}."""
    if isinstance(v, dict):
        return {str(k): val for k, val in v.items()}
    if isinstance(v, list):
        out = {}
        for item in v:
            if isinstance(item, str) and item:
                k, eq, val = item.partition("=")
                out[k] = val if eq else None
        return out
    return {}


def _iter_strings(d, p, path):
    """Parallel walk of docker and podman views: yields (path, docker_str, podman_str)."""
    if isinstance(d, dict) and isinstance(p, dict):
        pm = {str(k): v for k, v in p.items()}
        for k in d:
            if str(k) in pm:
                yield from _iter_strings(d[k], pm[str(k)], path + (str(k),))
    elif isinstance(d, list) and isinstance(p, list) and len(d) == len(p):
        for i, (a, b) in enumerate(zip(d, p)):
            yield from _iter_strings(a, b, path + (i,))
    elif isinstance(d, str) and isinstance(p, str) and not isinstance(d, Timestamp):
        yield path, d, p


def _di(s, env):
    try:
        return I.docker_interpolate(s, env)[0], None
    except I.InterpError as e:
        return None, str(e)


def _pi(s, env):
    try:
        return I.podman_interpolate(s, env)[0], None
    except I.InterpError as e:
        return None, str(e)


def _norm_volume(v):
    """Short volume syntax with path components cleaned (compose-go cleans paths)."""
    if not isinstance(v, str):
        return v
    parts = v.split(":")
    return ":".join((p.rstrip("/") or "/") if p.startswith(("/", ".", "~")) else p for p in parts)


def _refs(s):
    return set(re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", s))


def _podman_scope(shell, penv):
    """podman: rec_subs adds the service environment (minus keys already in the
    environment), itself interpolated once with the environment."""
    scope = dict(shell)
    for k, v in penv.items():
        if k in shell:
            continue
        if isinstance(v, str):
            vv, e = _pi(v, shell)
            if e is None:
                scope[k] = vv
            # on error podman-compose fails while building this map; leaving the
            # key out makes the later comparison see the same error
        else:
            scope[k] = v
    return scope


def r_commands(c):
    """String command / entrypoint. Docker interpolates the string, then splits it
    with go-shellwords; podman splits the raw string with shlex, then interpolates
    each word (V8). The two splitters differ (V9, shellwords.py)."""
    shell = c.env
    for name in sorted(c.dsvc, key=str):
        dsvc, psvc = c.dsvc[name], c.psvc.get(str(name))
        if not isinstance(dsvc, dict) or not isinstance(psvc, dict):
            continue
        active = c.active(name, dsvc)
        scope = c.pscope(shell, _norm_env(psvc.get("environment")))
        for key in ("command", "entrypoint"):
            d_raw, p_raw = dsvc.get(key), psvc.get(key)
            path = ("services", str(name), key)
            if isinstance(d_raw, Timestamp) and isinstance(p_raw, str) and active:
                # go-yaml reads a timestamp that PyYAML keeps as a string; compose-go drops
                # the command (probe4: command; FUZZ-AUDIT C-4)
                if go_time_string(d_raw) is None:
                    c.undecidable.append(("K1", f"{ptr(path)}: go-yaml reads {str(d_raw)!r} as a timestamp; "
                                                "what Docker Compose does with it here is not measured"))
                else:
                    c.add("K1.command_value", path, "no " + key + " (compose-go drops a timestamp value)",
                          f"{[p_raw]!r}", service=str(name), facet={"kind2": key, "service": str(name)})
                continue
            if key == "entrypoint" and isinstance(d_raw, str) and not isinstance(d_raw, Timestamp) and \
                    isinstance(p_raw, (bool, int, float)) and active:
                # podman-compose passes `--entrypoint json.dumps(value)`: NO -> false (probe4: entrypoint)
                c.add("K1.command_value", path, f"{go_shellwords_safe(d_raw)!r}",
                      f"--entrypoint {json.dumps(p_raw)} (YAML 1.1 reads it as {py_string(p_raw)})",
                      service=str(name), facet={"kind2": key, "service": str(name)})
                continue
            if isinstance(d_raw, str) and not isinstance(d_raw, Timestamp) and p_raw is not None and \
                    isinstance(p_raw, (bool, int, float)) and active:
                # YAML 1.1 reads NO / on / 190:20:30 as a boolean or a number; podman-compose
                # cannot build the command from it (probe4: command; FUZZ-AUDIT C-4)
                c.add("K1.scalar_command", path, f"{go_shellwords_safe(d_raw)!r}",
                      f"cannot create the service (YAML 1.1 reads the {key} as {py_string(p_raw)}, not a string)",
                      service=str(name), facet={"service": str(name)})
                continue
            if not isinstance(d_raw, str) or not isinstance(p_raw, str):
                continue
            refs = _refs(d_raw) | _refs(p_raw)
            if refs & PODMAN_BUILTIN_VARS:
                c.undecidable.append(("K3", f"{ptr(path)}: refers to variables only podman-compose defines: "
                                            f"{sorted(refs & PODMAN_BUILTIN_VARS)}"))
                continue
            facet = {"kind2": key, "service": str(name)}
            # podman
            p_split_err = p_interp_err = None
            pv = pshell = None
            try:
                ptoks = py_shlex(p_raw)
            except SplitError as e:
                p_split_err = str(e)
            if p_split_err is None:
                pv, pshell = [], []
                for tok in ptoks:
                    v, e = c.pi(tok, scope)
                    if e:
                        p_interp_err = e
                        break
                    pv.append(v)
                    pshell.append(c.pi(tok, shell)[0])
            # docker
            d_split_err = None
            dv = None
            d_str, d_interp_err = _di(d_raw, shell)
            if d_interp_err is None:
                try:
                    dv = go_shellwords(d_str)
                except SplitError as e:
                    d_split_err = str(e)
            p_err = p_split_err or p_interp_err
            d_err = d_interp_err or d_split_err
            if d_err and p_err:
                if d_interp_err and "required variable" in d_interp_err:
                    c.undecidable.append(("*", f"environment-dependent: {ptr(path)}: a required variable is unset"
                                               f" ({d_interp_err.split(': ', 1)[-1]})"))
                else:
                    c.notes.append(f"{ptr(path)}: neither engine can read command")
                continue
            if d_interp_err:
                if "required variable" in d_interp_err:
                    c.add("K3.required_from_service_env", path, f"rejects ({d_interp_err[8:]})",
                          "reads it, filling the variable from the service environment", service=str(name),
                          facet={"engine": "docker"}, condition="when the variable is unset in the environment")
                else:
                    c.add("V3.docker_interpolation_syntax", path, f"rejects ({d_interp_err[8:]})", f"reads it as {pv!r}",
                          service=str(name), facet={"engine": "docker"})
                continue
            if d_split_err:
                c.add("V9.docker_command_split_error", path,
                      f"rejects (go-shellwords: {d_split_err}; after interpolation {d_str!r})", f"reads it as {pv!r}",
                      service=str(name), facet={"engine": "docker"})
                continue
            if p_split_err:
                c.add("V9.podman_command_split_error", path, f"reads it as {dv!r}",
                      f"rejects (shlex: {p_split_err})", service=str(name), facet={"engine": "podman"})
                continue
            if p_interp_err:
                if "TypeError" in p_interp_err:
                    c.add("K3.non_string_env_value", path, f"{dv!r} (interpolated from the environment)",
                          "rejects (TypeError: a number or boolean from the service environment cannot be interpolated into a string)",
                          service=str(name), facet={"engine": "podman"}, condition="when the variable is unset in the environment")
                else:
                    c.add("V3.podman_interpolation_syntax", path, f"reads it as {dv!r}", f"rejects ({p_interp_err[8:]})",
                          service=str(name), facet={"engine": "podman"}, detail={"command_split_first": True})
                continue
            if dv == pv or not active:
                continue
            if c.pb.get("interpolation") == "var_re":
                alt, alt_err = [], None
                for tok in ptoks:
                    v, e = _pi(tok, scope)
                    if e:
                        alt_err = e
                        break
                    alt.append(v)
                if alt_err or alt != pv:
                    c.add("V11.podman_regex_interpolation", path, dv, pv, service=str(name), facet=facet,
                          detail={"podman_substitution": "regular-expression substitution (leaves `${V:+x}`, nested and unclosed `${` as literal text)"})
                    continue
            try:
                same_split = py_shlex(d_str) == dv
            except SplitError:
                same_split = False
            if not same_split:
                c.add("V9.command_shell_split", path, dv, pv, service=str(name), facet=facet)
            elif pshell != dv:
                c.add("V8.command_split_order", path, dv, pv, service=str(name), facet=facet)
            else:
                c.add("K3.service_env_scope", path, dv, pv, service=str(name), facet=dict(facet, kind2=key),
                      condition="when the variable is unset in the environment")


def go_shellwords_safe(s):
    try:
        return go_shellwords(s)
    except SplitError:
        return s


def r_interpolation(c):
    shell = c.env
    env_dep = []
    seen_err = set()

    def compare(path, d_raw, p_raw, p_scope, service, facet, active, split=False):
        if "$" not in d_raw and "$" not in p_raw:
            return
        refs = _refs(d_raw) | _refs(p_raw)
        if refs & PODMAN_BUILTIN_VARS:
            c.undecidable.append(("K3", f"{ptr(path)}: refers to variables only podman-compose defines: "
                                        f"{sorted(refs & PODMAN_BUILTIN_VARS)}"))
            return
        if split:  # command / entrypoint strings are handled by r_commands
            return
        dv, derr = _di(d_raw, shell)
        pv, perr = c.pi(p_raw, p_scope)
        pshell, _ = c.pi(p_raw, shell)
        if derr and perr:
            if "required variable" in derr or "required variable" in perr:
                env_dep.append(f"{ptr(path)}: a required variable is unset ({derr.split(': ', 1)[-1]})")
            else:
                c.notes.append(f"{ptr(path)}: both engines fail to interpolate")
            return
        if derr:
            key = ("d", ptr(path))
            if key in seen_err:
                return
            seen_err.add(key)
            if "required variable" in derr:
                c.add("K3.required_from_service_env", path, f"rejects ({derr[8:]})",
                      "reads it, filling the variable from the service environment", service=service,
                      facet={"engine": "docker"}, condition="when the variable is unset in the environment")
            else:
                c.add("V3.docker_interpolation_syntax", path, f"rejects ({derr[8:]})", f"reads it as {pv!r}",
                      service=service, facet={"engine": "docker"})
            return
        if perr:
            key = ("p", ptr(path))
            if key in seen_err:
                return
            seen_err.add(key)
            if "TypeError" in perr:
                c.add("K3.non_string_env_value", path, f"{dv!r} (interpolated from the environment)",
                      "rejects (TypeError: a number or boolean from the service environment cannot be interpolated into a string)",
                      service=service, facet={"engine": "podman"}, condition="when the variable is unset in the environment")
            else:
                c.add("V3.podman_interpolation_syntax", path, f"reads it as {dv!r}", f"rejects ({perr[8:]})",
                      service=service, facet={"engine": "podman"},
                      detail={"command_split_first": True} if split else None)
            return
        if dv == pv or not active:
            return
        if facet.get("kind2") == "volumes" and _norm_volume(dv) == _norm_volume(pv):
            return
        cond = "when the variable is unset in the environment"
        if pshell != dv:
            if c.pb.get("interpolation") == "var_re":
                alt, aerr = _pi(p_raw, p_scope)   # the same map through 1.6.0's parser
                if aerr or alt != pv:
                    regex_finding(path, dv, pv, service, facet)
            return  # other parser-level differences: not modelled as a value finding
        if facet.get("kind2") == "volumes" and c.pb:
            _, _, perr2 = podman_parse_volume(pv)
            if perr2:   # Phase 3 (1.3.0): the service environment's value breaks the mount
                c.add("K3.service_env_mount_reject", path, f"reads it as {dv!r}", f"rejects ({pv!r}: {perr2})",
                      service=service, facet={"engine": "podman"}, condition=cond)
                return
        c.add("K3.service_env_scope", path, dv, pv, service=service, facet=dict(facet, service=service),
              condition=cond)

    def regex_finding(path, dv, pv, service, facet):
        """Phase 3: podman-compose 1.3.0 / 1.5.0 substitute with a regular expression."""
        why = "regular-expression substitution (leaves `${V:+x}`, nested and unclosed `${` as literal text)"
        if facet.get("kind2") == "volumes":
            psrc, _, perr = podman_parse_volume(pv)
            tops = c.P.get("volumes") if isinstance(c.P, dict) else None
            if not perr and psrc and not psrc.startswith(("/", ".", "~")) and \
                    psrc not in {str(x) for x in (tops if isinstance(tops, dict) else {})}:
                perr = f"volume [{psrc}] not defined in top level"
            if perr:
                c.add("V11.podman_regex_interpolation_reject", path, f"reads it as {dv!r}",
                      f"rejects ({why} gives {pv!r}: {perr})", service=service, facet={"engine": "podman"})
                return
        c.add("V11.podman_regex_interpolation", path, dv, pv, service=service,
              facet=dict(facet, service=service), detail={"podman_substitution": why})

    # top-level and x- fields: only errors matter (values are not realised)
    for k in sorted(c.D, key=str) if isinstance(c.D, dict) else []:
        if k == "services" or not isinstance(c.P, dict):
            continue
        pk = {str(x): v for x, v in c.P.items()}.get(str(k))
        for path, d_raw, p_raw in _iter_strings(c.D[k], pk, (str(k),)):
            compare(path, d_raw, p_raw, shell, None, {}, active=False)

    for name in sorted(c.dsvc, key=str):
        dsvc, psvc = c.dsvc[name], c.psvc.get(str(name))
        if not isinstance(dsvc, dict) or not isinstance(psvc, dict):
            continue
        active = c.active(name, dsvc)
        base = ("services", str(name))
        penv = _norm_env(psvc.get("environment"))
        denv = _norm_env(dsvc.get("environment"))
        scope = c.pscope(shell, penv)
        for k in sorted(denv):
            dv, pv = denv[k], penv.get(k)
            if isinstance(dv, str) and isinstance(pv, str):
                compare(base + ("environment", k), dv, pv, scope, str(name),
                        {"kind2": "env", "key": k}, active)
        for key in sorted(dsvc, key=str):
            if key == "environment" or key not in psvc:
                continue
            dval, pval = dsvc[key], psvc[key]
            if key in ("command", "entrypoint") and isinstance(dval, str) and isinstance(pval, str):
                continue  # r_commands
            if key == "labels":
                dval, pval = _norm_env(dval), _norm_env(pval)
            for path, d_raw, p_raw in _iter_strings(dval, pval, base + (str(key),)):
                kind2 = {"image": "image", "volumes": "volumes", "ports": "ports", "labels": "label",
                         "command": "command", "entrypoint": "entrypoint"}.get(key, key)
                compare(path, d_raw, p_raw, scope, str(name),
                        {"kind2": kind2, "key": path[3] if key == "labels" and len(path) > 3 else None},
                        active)
    for e in env_dep:
        c.undecidable.append(("*", "environment-dependent: " + e))


def r_env_dependent_invalid(c):
    """Unset variables that make the spec invalid for compose-go (empty port,
    volume or host section). Phase 0 counted these as environment-dependent."""
    shell = c.env
    for name, svc, _ in c.services(active_only=False):
        for key in ("ports", "volumes", "extra_hosts"):
            items = svc.get(key)
            if isinstance(items, dict):
                items = [f"{k}:{v}" for k, v in items.items()]
            if not isinstance(items, list):
                continue
            for i, it in enumerate(items):
                if not isinstance(it, str) or "$" not in it:
                    continue
                v, err = _di(it, shell)
                if v is None:
                    continue
                if v == it:
                    continue
                body = v.rsplit("/", 1)[0] if key == "ports" else v
                parts = body.split(":")
                if key == "volumes" and len(parts) == 1:
                    continue
                if any(p == "" for p in parts) or v.strip() == "":
                    c.undecidable.append(("*", f"environment-dependent: services/{name}/{key}/{i} becomes "
                                               f"{v!r} through an unset variable; Docker Compose rejects it at load or "
                                               "reads it with another meaning"))
            if key == "ports":
                for i, it in enumerate(items):
                    if isinstance(it, dict):
                        for fk in ("target", "published"):
                            fv = it.get(fk)
                            if isinstance(fv, str) and "$" in fv:
                                v, _ = _di(fv, shell)
                                if v == "" and fk == "target":
                                    c.undecidable.append(("*", f"environment-dependent: services/{name}/ports/{i}/target is empty"))


# ---- typing (K1, K2) --------------------------------------------------------------
def r_typing(c):
    for name, dsvc, psvc in c.services():
        if not isinstance(psvc, dict):
            continue
        base = ("services", name)
        maps = [(k, dsvc.get(k), psvc.get(k)) for k in STRINGIFIED_MAPS]
        b = dsvc.get("build")
        pb = psvc.get("build")
        if isinstance(b, dict) and isinstance(pb, dict):
            maps.append(("build/args", b.get("args"), pb.get("args")))
        for key, dm, pm in maps:
            if not isinstance(dm, dict) or not isinstance(pm, dict):
                continue
            pmm = {str(k): v for k, v in pm.items()}
            for k in sorted(dm, key=str):
                dv, pv = dm[k], pmm.get(str(k), "<absent>")
                if isinstance(pv, str) and pv == "<absent>":
                    continue
                if isinstance(dv, (dict, list)) or isinstance(pv, (dict, list)):
                    continue  # Docker Compose rejects such a value (schema: r_schema_values)
                if isinstance(dv, str) and isinstance(pv, str) and not isinstance(dv, Timestamp):
                    continue
                if isinstance(dv, Timestamp):
                    if isinstance(pv, str):
                        # go-yaml reads a timestamp that PyYAML keeps as a string, e.g. 2001-1-2
                        # (FUZZ-AUDIT C-3); a PyYAML date is K1.timestamp (podman cannot load)
                        path = base + tuple(key.split("/")) + (str(k),)
                        ds = go_time_string(dv)
                        if ds is None:
                            c.undecidable.append(("K1", f"{ptr(path)}: go-yaml reads {str(dv)!r} as a timestamp with a "
                                                        "time of day; how Docker Compose prints it is not measured"))
                        elif ds != pv:
                            c.add("K1.scalar_string", path, ds, pv, service=name,
                                  facet={"service": name, "map": key, "key": str(k)})
                    continue
                if isinstance(dv, float) and (dv != dv or dv in (float("inf"), float("-inf"))):
                    continue  # K1.nonfinite covers it
                ds, ps = go_string(dv), py_string(pv)
                if ds is None or ds == ps:
                    continue
                path = base + tuple(key.split("/")) + (str(k),)
                facet = {"service": name, "map": key, "key": str(k)}
                if isinstance(dv, bool) and isinstance(pv, bool):
                    c.add("K2.bool_case", path, ds, ps, service=name, facet=facet)
                else:
                    c.add("K1.scalar_string", path, ds, ps, service=name, facet=facet)
        for key in STRING_FIELDS:
            if key in dsvc and key in psvc:
                _field(c, name, base + (key,), dsvc[key], psvc[key], key)
        for key in STRING_LISTS:
            dl, pl = dsvc.get(key), psvc.get(key)
            if isinstance(dl, list) and isinstance(pl, list) and len(dl) == len(pl):
                for i, (a, b2) in enumerate(zip(dl, pl)):
                    _field(c, name, base + (key, i), a, b2, key)
        hc, phc = dsvc.get("healthcheck"), psvc.get("healthcheck")
        if isinstance(hc, dict) and isinstance(phc, dict) and isinstance(hc.get("test"), list) \
                and isinstance(phc.get("test"), list) and len(hc["test"]) == len(phc["test"]):
            for i, (a, b2) in enumerate(zip(hc["test"], phc["test"])):
                _field(c, name, base + ("healthcheck", "test", i), a, b2, "healthcheck.test")


def _field(c, name, path, dv, pv, key):
    if isinstance(dv, (dict, list)) or isinstance(pv, (dict, list)):
        return
    if isinstance(dv, str) and isinstance(pv, str):
        return
    if isinstance(dv, Timestamp):
        return
    if isinstance(dv, float) and (dv != dv or dv in (float("inf"), float("-inf"))):
        return
    ds, ps = go_string(dv), py_string(pv)
    if ds is None or ds == ps:
        return
    c.add("K1.field_scalar", path, ds, ps, service=name, facet={"service": name, "field": key})


# ---- structure (K4 K5 K7 K8 K9 K10 K14 K16 K18 V1 V2 V5 V6) ------------------------------
def _nets_of(svc):
    """The networks a service names; None when it names none. An empty list or
    mapping is the same as none for both engines (FUZZ-AUDIT C-8, probe4: networks)."""
    n = svc.get("networks")
    if isinstance(n, dict) and n:
        return [str(k) for k in n]
    if isinstance(n, list) and n:
        return [str(k) for k in n]
    return None


def r_networks(c):
    top = c.D.get("networks")
    top = top if isinstance(top, dict) else {}
    names = [str(k) for k in top]
    compat = c.compat("default_net_behavior_compat")
    nets = list(names) or ["default"]
    if compat and "default" not in nets:
        nets.append("default")
    if len(nets) == 1:
        pdef = nets[0]
    elif "default" in nets:
        pdef = "default"
    else:
        pdef = None
    for name, svc0, _ in c.services():
        svc, why = _extends_base(c, name, svc0)
        if why:
            c.undecidable.append(("K4", f"services/{name}: {why}"))
            continue
        sn = _nets_of(svc)
        if sn is not None:
            if "default" in sn and "default" not in nets:
                c.add("K16.explicit_default_network", ("services", name, "networks"),
                      "reads it, attaching the service to the implicit default network", "rejects (missing networks: default)",
                      service=name, facet={"engine": "podman"})
            continue
        if "network_mode" in svc:
            continue
        if pdef != "default":
            c.add("K4.default_network", ("services", name), "default (<project>_default)",
                  pdef if pdef else "none (podman's default bridge)", service=name,
                  facet={"service": name, "docker": "default", "podman": pdef})


def _int(v, env):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)   # go-yaml float 1e3 / 3.0: compose-go reads 1000 / 3 (probe4: replicas)
    if isinstance(v, str):
        s, _ = _di(v, env)
        try:
            return int(s)
        except (TypeError, ValueError):
            return None
    return None


def _try_int(v):
    """podman_compose.try_int(v, fallback=1)."""
    try:
        return int(v)
    except (TypeError, ValueError):
        return 1


def r_replicas(c):
    if c.pb.get("replicas") == "deploy_replicas_any_mode":
        # 1.3.0 reads deploy.replicas whatever the mode (and never reads scale: K9), through
        # try_int of PyYAML's value: `0X1f`, `0o17`, `1e3` are strings for YAML 1.1 and give 1
        # (FUZZ-AUDIT C-11, probe4: replicas)
        for name, svc, psvc in c.services():
            dep = svc.get("deploy")
            pdep = psvc.get("deploy") if isinstance(psvc, dict) else None
            if "scale" in svc or not isinstance(dep, dict) or "replicas" not in dep or not isinstance(pdep, dict):
                continue
            if dep.get("mode") not in (None, "replicated"):
                continue
            n = _int(dep.get("replicas"), c.env)
            pv = pdep.get("replicas")
            if n is None or isinstance(pv, (dict, list)):
                continue
            if isinstance(pv, str):
                pv, err = c.pi(pv, c.env)
                if err:
                    continue
            pn = _try_int(pv)
            if pn != n:
                c.add("K5.replicas_without_mode", ("services", name, "deploy", "replicas"), f"{n} containers",
                      f"{pn} container{'s' if pn != 1 else ''} (try_int of the YAML 1.1 value {py_string(pdep.get('replicas'))!r})",
                      service=name, facet={"service": name, "docker": n, "podman": pn})
        return
    for name, svc, _ in c.services():
        dep = svc.get("deploy")
        if "scale" in svc or not isinstance(dep, dict) or "replicas" not in dep:
            continue
        n = _int(dep.get("replicas"), c.env)
        if n is None:
            c.undecidable.append(("K5", f"services/{name}/deploy/replicas is not a number"))
            continue
        if dep.get("mode") == "replicated" or n == 1:
            continue
        if "mode" in dep:
            continue  # global or other modes: not modelled
        c.add("K5.replicas_without_mode", ("services", name, "deploy", "replicas"), f"{n} containers",
              "1 container (replicas is not read unless mode: replicated is explicit)", service=name,
              facet={"service": name, "docker": n, "podman": 1})


def r_container_names(c):
    seen = {}
    for name, svc, _ in c.services():
        cn = svc.get("container_name")
        if cn is None or isinstance(cn, (dict, list)):
            continue   # a mapping or list: both engines reject it (probe4; FUZZ-AUDIT A-3)
        v, _ = _di(str(cn), c.env) if isinstance(cn, str) else (go_string(cn), None)
        seen.setdefault(v, []).append(name)
    for cn, svcs in sorted(seen.items(), key=lambda x: str(x[0])):
        if len(svcs) > 1:
            c.add("K7.duplicate_container_name", ("services", svcs[1], "container_name"),
                  f"{len(svcs)} containers (config accepts it; the name clash surfaces at start)",
                  f"merges them into 1 container ({', '.join(svcs[1:])} silently dropped)", service=svcs[1],
                  facet={"services": svcs, "name": cn})


def project_names(c):
    env = c.env
    raw = env.get("COMPOSE_PROJECT_NAME")
    src = "env"
    if not raw:
        n = c.D.get("name")
        if n not in (None, "") and not isinstance(n, (dict, list)):
            raw, src = (_di(n, env)[0] if isinstance(n, str) else go_string(n)), "name"
    if not raw:
        raw, src = c.project_dir, "dir"
    raw = raw or ""
    d = "".join(re.findall(r"[a-z0-9_-]", raw.lower())).lstrip("_-")
    praw = raw.lower() if src == "dir" else raw
    mode = c.pb.get("project_name")
    n = c.D.get("name")
    if mode == "uninterpolated_name" and src == "name" and isinstance(n, str):
        praw = n   # 1.5.0: name: is normalised before the file is substituted
    p = re.sub(r"[^-_a-z0-9]", "", praw)
    if mode == "name_verbatim":
        # 1.3.0: name: (substituted, without COMPOSE_PROJECT_NAME) is used as written and
        # wins over COMPOSE_PROJECT_NAME; only the fallbacks are normalised
        if n == "" and c.P.get("name") == "":
            return d, "", src   # an empty name: is used as it is (probe4: name)
        if n not in (None, "") and not isinstance(n, (dict, list)):
            pn = c.pi(n, env)[0] if isinstance(n, str) else py_string(n)
            if pn:
                return d, pn, src
        fb = env.get("COMPOSE_PROJECT_NAME") or c.project_dir.lower()
        p = re.sub(r"[^-_a-z0-9]", "", fb)
    return d, p, src


def _podman_name_fate(c):
    """What podman-compose does with a `name:` that PyYAML reads as another type than
    go-yaml (YAML 1.1: off, on, 190:20:30; probe4: name). -> None when the types agree,
    "fallback" (it uses the directory name instead) or "rejects"."""
    n, pn = c.D.get("name"), c.P.get("name") if isinstance(c.P, dict) else None
    if not isinstance(n, str) or isinstance(pn, str) or "name" not in c.P:
        return None
    if c.pb.get("project_name") == "name_verbatim":
        return "rejects" if pn is not None else "fallback"   # 1.3.0: "..." + name (TypeError)
    if c.env.get("COMPOSE_PROJECT_NAME"):
        return None                                           # 1.5.0 / 1.6.0 read the environment first
    return "fallback" if not pn else "rejects"                # a false value falls back; re.sub(...) fails


def r_project_name(c):
    n = c.D.get("name")
    if isinstance(n, (dict, list)):
        c.notes.append("name: is a mapping or a list; neither engine reads the file")
        return
    if "name" in c.D and not isinstance(n, str):
        return   # Docker Compose rejects a name that is not a string (schema; r_schema_values)
    fate = _podman_name_fate(c)
    if fate == "rejects":
        c.add("K1.podman_type_reject", ("name",), f"reads it as the string {n!r}",
              f"rejects (YAML 1.1 reads it as {py_string(c.P.get('name'))}, which cannot be a project name)",
              facet={"engine": "podman"})
        return
    if fate == "fallback":
        d = project_names(c)[0]
        p = re.sub(r"[^-_a-z0-9]", "", c.project_dir.lower())
        if d != p:
            c.add("K8.project_name", ("name",), d, f"{p} (YAML 1.1 reads name: as {py_string(c.P.get('name'))}; "
                  "the directory name is used instead)", facet={"docker": d, "podman": p})
        return
    if c.pb.get("project_name") == "uninterpolated_name" and isinstance(n, str) and "$" in n \
            and not c.env.get("COMPOSE_PROJECT_NAME") and _di(n, c.env)[0] == "":
        # Docker Compose rejects the empty name (an unset variable); 1.5.0 normalises
        # the unsubstituted text. Environment-dependent, as the other empty-value cases.
        c.undecidable.append(("*", f"environment-dependent: name interpolates to empty ({n})"))
        return
    d, p, src = project_names(c)
    if d != p:
        shown = p or ("'' (the empty name is used as it is)" if c.pb.get("project_name") == "name_verbatim"
                      else "(empty: rejected)")
        c.add("K8.project_name", ("name",) if src == "name" else (), d, shown,
              facet={"docker": d, "podman": p})


def r_ignored_keys(c):
    ign = set(c.ppack["ignored_service_keys"])
    ign_dep = set(c.ppack["ignored_deploy_keys"])
    for name, svc, _ in c.services():
        for k in sorted(ign & {str(x) for x in svc}):
            c.add("K9.ignored_key", ("services", name, k), "reads it (kept in the model)", "does not read it (no warning)",
                  service=name, facet={"service": name, "key": k})
        dep = svc.get("deploy")
        if isinstance(dep, dict):
            for k in sorted(ign_dep & set(dep)):
                c.add("K9.ignored_key", ("services", name, "deploy", k), "reads it (kept in the model)",
                      "does not read it (no warning)", service=name, facet={"service": name, "key": f"deploy.{k}"})
            res = dep.get("resources")
            resv = res.get("reservations") if isinstance(res, dict) else None
            if isinstance(resv, dict) and resv.get("devices"):
                c.add("K9.ignored_key", ("services", name, "deploy", "resources", "reservations", "devices"),
                      "reads it (GPU and other reservations)", "does not read it (no warning)", service=name,
                      facet={"service": name, "key": "deploy.resources.reservations.devices"})


def r_naming(c):
    d, p, _ = project_names(c)
    compat = c.compat("name_separator_compat")
    if compat:
        return
    for name, svc, _ in c.services():
        if "container_name" not in svc:
            c.add("K10.container_separator", ("services", name), f"{d}-{name}-1", f"{p}_{name}_1",
                  service=name, facet={"service": name})
        if "build" in svc and "image" not in svc:
            c.add("K10b.build_image_name", ("services", name, "build"), f"{d}-{name}", f"{p}_{name}",
                  service=name, facet={"service": name})


def r_depends_on(c):
    for name, svc, _ in c.services():
        deps = svc.get("depends_on")
        if not isinstance(deps, dict):
            continue
        for dn in sorted(deps, key=str):
            dv = deps[dn]
            if isinstance(dv, dict) and dv.get("restart") is True:
                c.add("K14.depends_on_required_restart", ("services", name, "depends_on", dn, "restart"),
                      "restarts the service when the dependency restarts", "does not read it", service=name)


def r_undefined_dependency(c):
    names = {str(k) for k in c.dsvc}
    for name, svc, _ in c.services():
        deps = svc.get("depends_on")
        items = []
        if isinstance(deps, list):
            items = [(str(d), None) for d in deps]
        elif isinstance(deps, dict):
            items = [(str(d), v) for d, v in deps.items()]
        for dn, dv in items:
            if "$" in dn:
                dn = _di(dn, c.env)[0] or dn
            if dn in names:
                continue
            if isinstance(dv, dict) and dv.get("required") is False:
                continue
            c.add("V2.undefined_dependency", ("services", name, "depends_on", dn),
                  f"rejects (depends on undefined service {dn})", "ignores the dependency and reads the file", service=name,
                  facet={"engine": "docker"})


def _extends_base(c, name, svc):
    ext = svc.get("extends")
    if ext is None:
        return svc, None
    if isinstance(ext, str):
        ext = {"service": ext}
    if not isinstance(ext, dict):
        return svc, "unknown extends form"
    if ext.get("file"):
        return svc, f"extends reads another file {ext.get('file')!r}"
    base = c.dsvc.get(ext.get("service"))
    if not isinstance(base, dict):
        return svc, "the extends target service does not exist"
    merged = dict(base)
    merged.update(svc)
    return merged, None


def r_image_or_build(c):
    for name, svc, _ in c.services():
        eff, why = _extends_base(c, name, svc)
        if why:
            c.undecidable.append(("V", f"services/{name}: {why}"))
            continue
        if "build" in eff or "provider" in eff:
            continue
        if "image" in eff:
            img = eff.get("image")
            if isinstance(img, str) and "$" in img and _di(img, c.env)[0] == "":
                c.undecidable.append(("*", f"environment-dependent: services/{name}/image becomes empty through an unset variable; "
                                           "Docker Compose rejects it at load"))
            continue
        c.add("V1.no_image_no_build", ("services", name), "rejects (neither image nor build)",
              f"reads it, assuming the image name {project_names(c)[1]}_{name}", service=name, facet={"engine": "docker"})


def r_anonymous_volumes(c):
    d, p, _ = project_names(c)
    for name, svc, psvc in c.services():
        vols = svc.get("volumes")
        if not isinstance(vols, list):
            continue
        pvols = psvc.get("volumes") if isinstance(psvc, dict) else None
        for i, v in enumerate(vols):
            target = None
            if isinstance(pvols, list) and len(pvols) == len(vols) and isinstance(v, str) and not isinstance(pvols[i], str):
                continue   # podman-compose cannot read the item (K1.podman_type_reject)
            if isinstance(v, Timestamp):
                continue   # Docker Compose rejects a timestamp here (r_schema_values)
            if isinstance(v, str):
                vv, _ = _di(v, c.env)
                # one section only: Docker Compose makes an anonymous volume whatever the
                # target looks like, `data` and `./data` included (FUZZ-AUDIT C-9, probe4: volumes)
                if vv and ":" not in vv:
                    target = vv
            elif isinstance(v, dict) and v.get("type") == "volume" and "source" in v and not v.get("source") \
                    and isinstance(v.get("target"), str):
                target = v["target"]
            if target and not target.startswith("/") and posixpath.normpath(target) != target:
                # compose-go cleans the target (./data -> data); podman-compose keeps it (probe4: volumes)
                c.add("K13.short_volume_target", ("services", name, "volumes", i),
                      f"source None → target {posixpath.normpath(target)!r} (anonymous volume)",
                      f"source None → target {target!r} (named volume {p}_{name}_…)", service=name,
                      facet={"service": name, "target": posixpath.normpath(target)})
                continue
            if target:
                h = hashlib.sha256(target.encode("utf-8")).hexdigest()
                c.add("K18.anonymous_volume", ("services", name, "volumes", i), "anonymous volume (removed by down -v)",
                      f"named volume {p}_{name}_{h[:12]}… (kept after down)", service=name,
                      facet={"service": name, "target": target})


def r_healthcheck(c):
    for name, svc, _ in c.services():
        hc = svc.get("healthcheck")
        if not isinstance(hc, dict):
            continue
        t = hc.get("test")
        if isinstance(t, list) and t and t[0] == "CMD-SHELL" and len(t) > 2:
            c.add("V5.cmd_shell_list", ("services", name, "healthcheck", "test"),
                  "joins the following items and runs them", "cannot create the service ('CMD-SHELL' takes a single string)",
                  service=name, facet={"service": name})


def r_env_secrets(c):
    sec = c.D.get("secrets")
    sec = sec if isinstance(sec, dict) else {}
    env_src = {str(k) for k, v in sec.items() if isinstance(v, dict) and v.get("environment")}
    if not env_src:
        return
    for name, svc, _ in c.services():
        for i, s in enumerate(svc.get("secrets") or []):
            sn = s if isinstance(s, str) else (s.get("source") if isinstance(s, dict) else None)
            if sn in env_src:
                c.add("V6.environment_secret", ("services", name, "secrets", i),
                      "passes the environment variable's value as the secret", "cannot create the service (secrets from environment are not supported)",
                      service=name, facet={"service": name})


def r_external_files(c):
    """Rules that need a file the compose file names: recorded as an assumption or
    as undecidable when the content (not only the presence) decides a class."""
    for name, svc, _ in c.services(active_only=False):
        ext = svc.get("extends")
        if isinstance(ext, dict) and ext.get("file"):
            c.undecidable.append(("*", f"services/{name}: extends reads another file {ext.get('file')!r}"))
    if c.doc.custom_tags:
        tags = sorted({t for _, t in c.doc.custom_tags})
        c.undecidable.append(("*", f"custom tags {tags} (merge rules such as !reset / !override are out of scope)"))


# ---- Phase 2 rules ------------------------------------------------------------------
PODMAN_MOUNT_OPT = re.compile(r"^(?:ro|rw|consistent|delegated|cached|z|Z|O|U|r?shared|r?slave|r?private|"
                              r"r?unbindable|r?bind|(?:no)?(?:exec|dev|suid))$")


def docker_parse_volume(spec):
    """compose-go format.ParseVolume: -> (source or None, target, error)."""
    if len(spec) == 0:
        return None, None, "invalid empty volume spec"
    if len(spec) <= 2:
        return None, spec, None
    src = tgt = None
    buf = ""
    for ch in spec + "\0":
        if ch == ":" and len(buf) == 1 and buf.isalpha():
            buf += ch
        elif ch in (":", "\0"):
            if buf == "":
                return None, None, "empty section between colons"
            if src is None and ch == "\0":
                tgt = buf
            elif src is None:
                src = buf
            elif tgt is None:
                tgt = buf
            elif ch == ":":
                return None, None, "too many colons"
            buf = ""
        else:
            buf += ch
    return src, tgt, None


def podman_parse_volume(spec):
    """podman_compose.parse_short_mount: -> (source or None, target, error)."""
    a = spec.split(":")
    opt = None
    if len(a) == 1:
        src, dst = None, spec
    elif len(a) == 2:
        src, dst = a
        if not dst.startswith("/"):
            dst, opt = a
            src = None
    elif len(a) == 3:
        src, dst, opt = a
    else:
        return None, None, "could not parse mount " + spec
    for o in [x for x in (opt or "").split(",") if x]:
        if not PODMAN_MOUNT_OPT.match(o):
            return None, None, "unknown mount option " + o
    return src, dst, None


def _norm_path(p):
    if p is None or p == "":
        return None
    if p.startswith(("/", "./", "../", "~")) or p in (".", ".."):
        q = posixpath.normpath(p)
        return "/" if q.startswith("//") and q.strip("/") == "" else q.replace("//", "/")
    return p


def r_mounts(c):
    """K12 duplicate targets, K13 short-syntax parsing, K18 long-form anonymous volume."""
    for name, svc, psvc in c.services():
        vols = svc.get("volumes")
        if not isinstance(vols, list):
            continue
        base = ("services", name, "volumes")
        targets = {}
        rejected = False
        pvols = psvc.get("volumes") if isinstance(psvc, dict) else None
        for i, v in enumerate(vols):
            pv = pvols[i] if isinstance(pvols, list) and len(pvols) == len(vols) else v
            if isinstance(v, str) and not isinstance(v, Timestamp) and isinstance(pv, (bool, int, float)) \
                    and ":" not in v:
                # YAML 1.1 reads `off` as a boolean: `argument of type 'bool' is not iterable`
                # (probe4: volume_items; FUZZ-AUDIT C-4). Docker Compose reads the string.
                c.add("K1.podman_type_reject", base + (i,), f"reads it as the volume {v!r}",
                      f"rejects (YAML 1.1 reads it as {py_string(pv)}; TypeError)", service=name,
                      facet={"engine": "podman"})
                rejected = True
                continue
            if isinstance(v, str) and not isinstance(pv, str):
                continue   # both engines fail on it or Docker Compose rejects it (r_schema_values)
            if isinstance(v, dict):
                if v.get("type") == "volume" and "source" not in v and isinstance(v.get("target"), str):
                    c.add("K18.long_anonymous_volume", base + (i,), "reads it as an anonymous volume",
                          "rejects (KeyError: 'source' for a long-syntax volume without source)", service=name,
                          facet={"engine": "podman"})
                    rejected = True
                    continue
                if v.get("type") in ("volume", "bind") and isinstance(v.get("target"), str):
                    tv, _ = _di(v["target"], c.env)
                    if tv:
                        targets.setdefault(_norm_path(tv), []).append(i)
                continue
            if not isinstance(v, str):
                continue
            s, err = _di(v, c.env)
            if err or s is None:
                continue
            if "$" in v and (s == "" or "" in s.split(":")):
                continue  # environment-dependent (r_env_dependent_invalid)
            dsrc, dtgt, derr = docker_parse_volume(s)
            psrc, ptgt, perr = podman_parse_volume(s)
            if derr and perr:
                c.both_fail = True
                continue
            if derr:
                c.add("K13.docker_mount_parse", base + (i,), f"rejects ({derr})", f"reads it as {psrc}:{ptgt}",
                      service=name, facet={"engine": "docker"})
                rejected = True
                continue
            if perr:
                c.add("K13.podman_mount_parse", base + (i,), f"reads it as source {dsrc!r} → target {dtgt!r}",
                      f"rejects ({perr})", service=name, facet={"engine": "podman"})
                rejected = True
                continue
            dn, pn = (_norm_path(dsrc), _norm_path(dtgt)), (_norm_path(psrc), _norm_path(ptgt))
            if dn != pn:
                c.add("K13.short_volume_target", base + (i,),
                      f"source {dsrc!r} → target {dtgt!r}" + (" (anonymous volume)" if not dsrc else ""),
                      f"source {psrc!r} → target {ptgt!r}" + (" (anonymous volume)" if not psrc else ""),
                      service=name, facet={"service": name, "target": _norm_path(dtgt)})
            targets.setdefault(_norm_path(dtgt), []).append(i)
        if rejected:
            continue
        for tgt, idx in sorted(targets.items(), key=lambda x: str(x[0])):
            if len(idx) > 1:
                c.add("K12.duplicate_mount_target", base + (idx[-1],),
                      f"merges the mounts on target {tgt} into one (the later entry, index {idx[-1]}, wins)",
                      f"passes all {len(idx)} mounts to podman run (duplicates on one target)", service=name,
                      facet={"service": name, "target": tgt})


def r_external_networks(c):
    """K11: `external: {name: X}` (legacy form). Docker uses X; podman-compose
    1.6.0 builds --network from the network key (get_net_args_from_networks reads
    the name only when external is a string)."""
    top = c.D.get("networks")
    if not isinstance(top, dict):
        return
    legacy = {}
    for k, d in top.items():
        if not isinstance(d, dict):
            continue
        ext = d.get("external")
        if isinstance(ext, dict) and isinstance(ext.get("name"), str) and "name" not in d:
            n, _ = _di(ext["name"], c.env)
            if n and n != str(k):
                legacy[str(k)] = n
    if not legacy:
        return
    names = [str(k) for k in top]
    compat = c.compat("default_net_behavior_compat")
    nets = list(names) or ["default"]
    if compat and "default" not in nets:
        nets.append("default")
    pdef = nets[0] if len(nets) == 1 else ("default" if "default" in nets else None)
    for name, svc0, _ in c.services():
        svc, why = _extends_base(c, name, svc0)
        if why or "network_mode" in svc:
            continue
        sn = _nets_of(svc)
        used = sn if sn is not None else (["default"] if pdef == "default" else [])
        for n in used:
            if n in legacy:
                c.add("K11.external_network_name", ("networks", n, "external", "name"),
                      f"external network {legacy[n]}", f"network {n} (does not read external.name)",
                      service=name, facet={"service": name, "network": n})


def r_name_patterns(c):
    pat = re.compile(r"^[a-zA-Z0-9._-]+$")
    for top in ("networks", "volumes", "secrets", "configs"):
        defs = c.D.get(top)
        if not isinstance(defs, dict):
            continue
        for k in defs:
            if not pat.match(str(k)):
                c.add("V7.schema_name_pattern", (top, str(k)),
                      f"rejects ({top} name {str(k)!r} does not match the schema pattern ^[a-zA-Z0-9._-]+$)",
                      "reads it unchanged", facet={"engine": "docker"})


def r_undefined_refs(c):
    for top in ("configs", "secrets"):
        defs = c.D.get(top)
        defined = {str(k) for k in defs} if isinstance(defs, dict) else set()
        for name, svc, _ in c.services():
            items = svc.get(top)
            if not isinstance(items, list):
                continue
            for i, it in enumerate(items):
                src = it if isinstance(it, str) else (it.get("source") if isinstance(it, dict) else None)
                if not isinstance(src, str):
                    continue
                if src not in defined:
                    c.add("V10.undefined_config_secret", ("services", name, top, i),
                          f"rejects (refers to undefined {top[:-1]} {src})", "accepts it (does not check the reference)",
                          service=name, facet={"engine": "docker"})


EMPTY_REJECT_FIELDS = ("container_name", "mem_limit", "memswap_limit", "mem_reservation", "shm_size")


def r_env_empty_fields(c):
    for name, svc, _ in c.services():
        for k in EMPTY_REJECT_FIELDS:
            v = svc.get(k)
            if isinstance(v, str) and "$" in v and _di(v, c.env)[0] == "":
                c.undecidable.append(("*", f"environment-dependent: services/{name}/{k} becomes empty through an unset variable; "
                                           "Docker Compose rejects it at load"))
        vols = svc.get("volumes")
        for i, v in enumerate(vols if isinstance(vols, list) else []):
            # 0.5.0 (fuzz): "invalid empty volume spec" (bench/probes4/volumes/env_empty.yml)
            if isinstance(v, str) and "$" in v and _di(v, c.env)[0] == "":
                c.undecidable.append(("*", f"environment-dependent: services/{name}/volumes/{i} becomes empty through an "
                                           "unset variable; Docker Compose rejects it at load"))


# ---- Phase 3: rules that fire only for an older release's pack ------------------------
def r_mapping_keys(c):
    """Interpolation of mapping keys (Phase 3, probe3:key_interp).

    Docker Compose (compose-go) substitutes values only: a mapping key such as
    `${K}_X: v` stays literal, while a list item `- ${K}_X=v` is one string and is
    substituted before it is split. podman-compose 1.5.0 / 1.6.0 substitute mapping
    keys too (V12.mapping_key_interpolated); 1.3.0 turns list items into a mapping
    first and then substitutes no key (V12.mapping_key_not_interpolated)."""
    keys_literal = c.pb.get("mapping_keys") == "not_interpolated"
    for name, svc, psvc in c.services():
        penv = _norm_env(psvc.get("environment")) if isinstance(psvc, dict) else {}
        scope = None
        for key, kind2 in (("labels", "label"), ("environment", "env"), ("depends_on", "depends_on")):
            m = svc.get(key)
            if isinstance(m, list):
                if not keys_literal:
                    continue      # both substitute the whole item
                # normalize_service turns list-form environment / labels / depends_on into
                # a mapping before substitution, so `- KEY=value` items have keys here too
                m = {x: None for x in m if isinstance(x, str)} if key == "depends_on" else _norm_env(m)
                listform = True
            elif isinstance(m, dict):
                if keys_literal or key == "depends_on":
                    continue      # 1.3.0: literal on both sides; depends_on keys: not probed
                listform = False
            else:
                continue
            for k in sorted(m, key=str):
                if not isinstance(k, str) or "$" not in k:
                    continue
                if _refs(k) & PODMAN_BUILTIN_VARS:
                    c.undecidable.append(("K3", f"services/{name}/{key}: key {k!r} refers to variables only podman-compose defines: "
                                                f"{sorted(_refs(k) & PODMAN_BUILTIN_VARS)}"))
                    continue
                if listform:
                    dk, err = _di(k, c.env)
                    if err or dk == k:
                        continue
                    c.add("V12.mapping_key_not_interpolated", ("services", name, key, k), f"key {dk!r}",
                          f"key {k!r} (keys are not interpolated)", service=name,
                          facet={"kind2": kind2, "key": dk, "alt_keys": [k], "service": name})
                    continue
                if scope is None:
                    scope = c.pscope(c.env, penv)
                pk, err = c.pi(k, scope)
                if err:
                    continue   # r_key_interpolation_errors
                if pk == k:
                    continue
                c.add("V12.mapping_key_interpolated", ("services", name, key, k),
                      f"key {k!r} (mapping keys are not interpolated)", f"key {pk!r}", service=name,
                      facet={"kind2": kind2, "key": k, "alt_keys": [pk], "service": name})


def r_env_passthrough(c):
    """K19 (1.3.0): `- KEY` / `KEY:` without a value becomes `podman run -e KEY`, which
    podman fills from podman-compose's own process environment (the subprocess
    inherits os.environ); of .env only the PODMAN_* names are copied there. A name
    defined only in .env is therefore unset. Docker Compose resolves it from the
    shell and .env."""
    if c.pb.get("env_passthrough") != "podman_process_env" or not c.dotenv_keys:
        return
    for name, svc, _ in c.services():
        env = svc.get("environment")
        items = []
        if isinstance(env, dict):
            items = [(k, ("services", name, "environment", k)) for k, v in env.items() if v is None]
        elif isinstance(env, list):
            items = [(x, ("services", name, "environment", i)) for i, x in enumerate(env)
                     if isinstance(x, str) and "=" not in x]
        for k, path in items:
            k = str(k)
            if k in c.dotenv_keys and not k.startswith("PODMAN_"):
                c.add("K19.env_passthrough_dotenv", path, f"{c.env[k]!r} (value from .env)",
                      "unset (`podman run -e " + k + "` reads podman-compose's process environment, not .env)",
                      service=name, facet={"kind2": "env", "key": k, "service": name},
                      condition="when the variable is only in .env, not in the environment")


def r_dotenv_profiles(c):
    """K20 (1.3.0, 1.5.0): COMPOSE_PROFILES in the environment or .env activates
    profiles in Docker Compose; these releases read --profile only."""
    if c.pb.get("compose_profiles_env") is not False:
        return
    raw = c.env.get("COMPOSE_PROFILES")
    if not isinstance(raw, str) or not raw.strip():
        return
    want = {p.strip() for p in raw.split(",") if p.strip()}
    src = ".env" if "COMPOSE_PROFILES" in c.dotenv_keys else "the environment"
    for name in sorted(c.dsvc, key=str):
        svc = c.dsvc[name]
        if not isinstance(svc, dict) or c.active(name, svc):
            continue
        prof = svc.get("profiles")
        if isinstance(prof, list) and want & {str(p) for p in prof}:
            c.add("K20.dotenv_compose_profiles", ("services", str(name), "profiles"),
                  f"active (COMPOSE_PROFILES={raw} from {src})", "inactive (reads --profile only, not COMPOSE_PROFILES)",
                  service=str(name), facet={"service": str(name)})


# ---- 0.5.0: rules for the defects of the adversarial fuzz audit (FUZZ-AUDIT.md) -------
# The podman-side facts below were measured with the pinned releases (bench/probes4,
# bench/run_probes4.py). Packs are frozen, so the per-release facts live here, keyed by
# the pack's version.
def _pver(c):
    return c.ppack.get("version")


def r_depth(c):
    """A-2: PyYAML composes recursively; podman-compose fails from node depth 330."""
    d = c.doc.depth
    if DEPTH_UNSURE <= d < DEPTH_REJECT:
        c.undecidable.append(("*", f"nesting depth {d}: close to the depth at which podman-compose fails at load "
                                   f"(RecursionError from {PODMAN_DEPTH_FAIL}; the exact limit depends on how "
                                   "podman-compose is started)"))
    elif d >= DEPTH_REJECT:
        c.add("V13.podman_nesting_depth", (), "reads it (go-yaml reads up to depth 10000)",
              f"rejects (RecursionError: nesting depth {d}; PyYAML fails from {PODMAN_DEPTH_FAIL})",
              facet={"engine": "podman"})


def _podman_key_fate(c, parent, pv):
    """podman-compose with a key go-yaml does not read as a string (probe4: keys).
    -> "reads", "rejects" or None (not measured)."""
    is_date = isinstance(pv, (datetime.date, datetime.datetime))
    if isinstance(pv, str):
        if len(parent) == 3 and parent[0] == "services" and parent[2] == "networks" \
                and pv not in set(map(str, c.P.get("networks") or {})) and pv != "default":
            return "rejects"                  # "missing networks: 2001-1-2" (probe4: keys/svcnets__date1)
        return "reads"                        # e.g. 2001-1-2: a timestamp for go-yaml only
    if parent == ("services",):
        return "rejects"                      # "sequence item 1: expected str instance" / "+ name"
    if len(parent) == 3 and parent[0] == "services" and parent[2] == "networks":
        return None
    if parent == ("networks",):
        if pv is None and _pver(c) == "1.3.0":   # 1.3.0 reads ~ when a service uses it, fails when not
            used = any(isinstance(sv, dict) and (None in (sv.get("networks") or []))
                       for sv in (c.P.get("services") or {}).values()) if isinstance(c.P.get("services"), dict) else False
            return "reads" if used else "rejects"
        if pv is None or is_date:
            return "rejects"
        return "reads" if _pver(c) == "1.3.0" else "rejects"
    if is_date:                               # the config hash: json.dumps(keys must be str ...)
        if _pver(c) == "1.6.0":
            return "reads"
        if _pver(c) == "1.5.0" and len(parent) == 4 and parent[0] == "services" and parent[2:] == ("build", "args"):
            return "reads"
        return "rejects"
    return "reads"


def r_nonstring_keys(c):
    """B-3, C-5: go-yaml reads keys such as 1, true, ~, 1.5, -0, 2001-12-14 as non-strings and
    compose-go rejects them anywhere in the file ("non-string key in ...")."""
    for path, line, text, dv, pv in c.doc.nonstr_keys:
        parent = path[:-1]
        where = ".".join(str(x) for x in parent) or "the top level"
        fate = _podman_key_fate(c, parent, pv)
        if fate == "reads":
            c.add("V17.non_string_key", path, f"rejects (non-string key {text} in {where})",
                  f"reads it (the key becomes {py_string(pv)!r})", facet={"engine": "docker"})
        elif fate == "rejects":
            c.notes.append(f"{ptr(path)}: neither engine reads the key {text} (Docker Compose: non-string key; "
                           "podman-compose fails)")
            c.both_reject = c.both_reject or f"{ptr(path)}: non-string key {text}"
        else:
            c.undecidable.append(("V", f"{ptr(path)}: Docker Compose rejects the non-string key {text}; "
                                       "what podman-compose does with it here is not measured"))


KEY_TYPED_UNMEASURED = ("annotations", "sysctls", "extra_hosts", "storage_opt", "ulimits")


def r_key_typing(c):
    """C-4: a key go-yaml reads as a string and YAML 1.1 reads as another type (no -> False,
    1:20 -> 80)."""
    active = {n for n, _, _ in c.services()}
    for path, line, text, pv in c.doc.typed_keys:
        if not isinstance(pv, (bool, int, float, datetime.date)) and pv is not None:
            continue
        parent = path[:-1]
        if any(isinstance(x, str) and x.startswith("x-") for x in path):
            continue   # extension fields: neither engine reads them (x-podman's own keys are strings)
        shown = py_string(pv)
        if parent == ("services",):
            c.add("K1.podman_type_reject", path, f"reads the service {text!r}",
                  f"rejects (YAML 1.1 reads the service name as {shown})", service=str(text), facet={"engine": "podman"})
        elif parent == ("networks",):
            if _pver(c) == "1.3.0":
                c.undecidable.append(("K1", f"{ptr(path)}: YAML 1.1 reads the network name {text!r} as {shown}; "
                                            "what podman-compose 1.3.0 does with it is not measured"))
            else:
                c.add("K1.podman_type_reject", path, f"reads the network {text!r}",
                      f"rejects (YAML 1.1 reads the network name as {shown})", facet={"engine": "podman"})
        elif parent[:1] in (("volumes",), ("secrets",), ("configs",)) and len(parent) == 1:
            c.undecidable.append(("K1", f"{ptr(path)}: YAML 1.1 reads the name {text!r} as {shown}; "
                                        "what podman-compose does with it is not measured"))
        elif len(parent) == 3 and parent[0] == "services" and parent[1] in active \
                and parent[2] in ("environment", "labels"):
            c.add("K1.mapping_key", path, f"key {text!r}", f"key {shown!r} (YAML 1.1 reads {text!r} as {shown})",
                  service=parent[1], facet={"kind2": "env" if parent[2] == "environment" else "label", "key": text,
                                            "alt_keys": [shown], "service": parent[1]})
        elif len(parent) >= 3 and parent[0] == "services" and parent[1] in active and \
                (parent[2] in KEY_TYPED_UNMEASURED or parent[2:] == ("build", "args")):
            c.undecidable.append(("K1", f"{ptr(path)}: YAML 1.1 reads the key {text!r} as {shown}; "
                                        "what podman-compose passes on for it here is not measured"))


def r_empty_file(c):
    """C-6: compose-go rejects a file with nothing but version (and an empty include)."""
    rest = [k for k in c.D if str(k) not in ("version", "include")]
    inc = c.D.get("include")
    if rest or inc:
        return
    c.add("V15.empty_file", (), "rejects (empty compose file)", "reads it as zero services", facet={"engine": "docker"})


def r_unicode_escapes(c):
    """C-10: go-yaml rejects \\u escapes in the surrogate range; PyYAML keeps them."""
    for path, line in c.doc.bad_escapes[:1]:
        c.add("V16.yaml_unicode_escape", path, "rejects (YAML: found invalid Unicode character escape code)",
              "reads it (keeps the lone surrogate)", facet={"engine": "docker"})


def r_x_podman(c):
    """C-4: podman-compose reads x-podman with .items() / .get() (probe4: x_podman)."""
    if not isinstance(c.P, dict) or "x-podman" not in c.P:
        return
    xp = c.P.get("x-podman")
    if isinstance(xp, dict):
        return
    c.add("V14.x_podman_type", ("x-podman",), "reads it (an extension field)",
          f"rejects (x-podman is {type(xp).__name__ if xp is not None else 'null'}, not a mapping: AttributeError)",
          facet={"engine": "podman"})


def r_key_interpolation_errors(c):
    """C-7: podman-compose 1.5.0 / 1.6.0 interpolate every mapping key (rec_subs);
    Docker Compose interpolates none. A key podman cannot interpolate fails the file."""
    if c.pb.get("mapping_keys") == "not_interpolated":
        return
    seen = set()

    def walk(node, path, scope):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and "$" in k and not (_refs(k) & PODMAN_BUILTIN_VARS):
                    _, err = c.pi(k, scope)
                    if err and ptr(path) not in seen:
                        seen.add(ptr(path))
                        req = "required variable" in err
                        c.add("V12.mapping_key_interpolation_reject", path + (k,), f"reads the key {k!r} as written",
                              f"rejects ({err[8:]})", facet={"engine": "podman"},
                              condition="when the variable is unset in the environment" if req else None)
                walk(v, path + (str(k),), scope)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + (i,), scope)

    for k, v in c.D.items():
        if k == "services" and isinstance(v, dict):
            for name, svc in v.items():
                psvc = c.psvc.get(str(name))
                scope = c.pscope(c.env, _norm_env(psvc.get("environment"))) if isinstance(psvc, dict) else c.env
                walk({name: svc} if isinstance(name, str) else {}, ("services",), scope)
        else:
            walk({k: v}, (), c.env)


def _lookup(tree, path):
    for k in path:
        if isinstance(tree, dict):
            if k in tree:
                tree = tree[k]
                continue
            hit = [x for x in tree if str(x) == str(k)]
            if len(hit) != 1:
                return SCHEMA.Unsure
            tree = tree[hit[0]]
        elif isinstance(tree, list) and isinstance(k, int) and k < len(tree):
            tree = tree[k]
        else:
            return SCHEMA.Unsure
    return tree


def _service_networks(c):
    for name, svc in c.dsvc.items():
        if not isinstance(svc, dict):
            continue
        nets = svc.get("networks")
        if isinstance(nets, list):
            yield from (n for n in nets if isinstance(n, str))
        elif isinstance(nets, dict):
            yield from (str(n) for n in nets)


def _undefined_networks(c):
    top = c.D.get("networks") if isinstance(c.D, dict) else None
    names = set(map(str, top)) if isinstance(top, dict) else set()
    return sorted({n for n in _service_networks(c) if n != "default" and n not in names and "$" not in n})


def _referenced(c, top, name):
    name = str(name)
    if top == "networks":
        return name in set(_service_networks(c))
    for _, svc in c.dsvc.items():
        vols = svc.get("volumes") if isinstance(svc, dict) else None
        for v in vols if isinstance(vols, list) else []:
            if isinstance(v, str) and v.split(":")[0] == name:
                return True
            if isinstance(v, dict) and str(v.get("source")) == name:
                return True
    return False


def r_name_key_twice(c):
    """A top-level `name` set twice through an alias: the docker CLI reads the project name
    into a struct first and fails ("field name already set in type cli.named"); podman-compose
    keeps the last value (bench/probes4/dupkey_alias/name_alias.yml)."""
    for path, line in c.doc.alias_dups:
        if path == ("name",):
            c.add("V19.name_key_twice", path, "rejects (name is set twice: field name already set)",
                  "reads the last value", facet={"engine": "docker"})


def r_schema_values(c):
    """C-5: Docker Compose's own checks of values: the cast of some strings, the compose-spec
    schema and the conversion to compose-go's types (composescope/schema.py). podman-compose
    reads most such values; what it does is the measured matrix (bench/probes4/schema)."""
    if any(f["effect"] == "docker_rejects" and not f.get("condition") for f in c.findings):
        return   # Docker Compose already rejects the file at an earlier step
    if c.both_reject or c.both_fail or any("neither engine" in n or "both engines fail" in n for n in c.notes):
        return
    if _undefined_networks(c):
        return   # both engines reject a service network that is not defined (schema matrix: networks|list_str)
    res = SCHEMA.docker_errors(c.D, c.env, c.dpack["schema"]["sha256"])
    if res is None:
        return
    errs, unsure, canon_of = res
    # a value with an unset variable in it: its content is unknown; its type is not (a string
    # stays a string unless compose-go casts it)
    keep = [e for e in errs if not any(e["path"][:len(u)] == u for u in unsure)
            or (e.get("kind") == "type" and isinstance(_lookup(c.D, e["path"]), str)
                and SCHEMA.cast_kind(e["path"]) is None)]
    env_errs = sorted((e for e in errs if e not in keep), key=lambda e: _path_key(e["path"]))
    errs = keep
    if env_errs and not errs:
        # as EMPTY_REJECT_FIELDS: the value Docker Compose rejects comes from an unset variable
        e = env_errs[0]
        c.undecidable.append(("*", f"environment-dependent: {ptr(e['path'])} gets its value from an unset "
                                   f"variable; Docker Compose rejects that value at load ({e['msg']})"))
        return
    if not errs:
        return
    seen, uniq = set(), []
    for e in sorted(errs, key=lambda e: _path_key(e["path"])):   # same answer whatever the order of services
        if e["path"] not in seen:
            seen.add(e["path"])
            uniq.append(e)
    t = SCHEMA.table()
    measured = set(t["measured"])
    ver = _pver(c)
    fates = []
    for e in uniq:
        canon = ".".join(e.get("canon") or ())
        if e.get("kind") == "unknown_key":
            fates.append("reads")   # as V7: podman-compose does not look at keys it does not know
            continue
        pv = _lookup(c.P, e["path"])
        dv = _lookup(c.D, e["path"])
        if pv is SCHEMA.Unsure:
            fates.append("?")
            continue
        p = e["path"]
        if len(p) == 2 and p[0] in ("volumes", "networks") and not isinstance(pv, dict) and _referenced(c, p[0], p[1]):
            # podman-compose reads a used definition with .get(); "" and [] read as none
            # (bench/probes4/schema/refdef.jsonl)
            fates.append("rej" if pv else "reads")
            continue
        if isinstance(pv, (datetime.date, datetime.datetime)):
            # podman-compose fails at load on a date (K1.timestamp), unless the service is left out
            # by its profiles (bench/probes4/timestamps/inactive_*.yml)
            fates.append("reads" if _inactive(c, p) else "rej")
            continue
        sh = "date1" if isinstance(dv, Timestamp) and isinstance(pv, str) else SCHEMA.shape(pv)
        if sh is None or canon not in measured:
            fates.append("?")
            continue
        fate = {"rej": "rej", "?": "?"}.get(t["podman"].get(f"{canon}|{sh}", {}).get(ver), "reads")
        if fate == "rej" and _inactive(c, p):
            fate = "?"   # measured on an enabled service only
        fates.append(fate)
    first = uniq[0]
    where = ptr(first["path"])
    if "rej" in fates:
        c.notes.append(f"{where}: neither engine reads the file (Docker Compose: {first['msg']}; podman-compose fails "
                       "on a value here too)")
        c.both_reject = c.both_reject or f"{where}: {first['msg']}"
        return
    if "?" in fates:
        bad = uniq[fates.index("?")]
        c.undecidable.append(("V", f"{ptr(bad['path'])}: Docker Compose rejects the value ({bad['msg']}); "
                                   "what podman-compose does with it is not measured"))
        return
    if c.podman_rejects:
        c.notes.append(f"{where}: Docker Compose rejects the file as well ({first['msg']})")
        c.both_reject = c.both_reject or f"{where}: {first['msg']}"
        return
    for e in uniq[:5]:
        svc = e["path"][1] if len(e["path"]) > 1 and e["path"][0] == "services" else None
        c.add("V18.schema_value", e["path"], f"rejects ({ptr(e['path'])}: {e['msg']})", "reads the file",
              service=str(svc) if svc is not None else None, facet={"engine": "docker"})


def r_podman_typed_values(c):
    """C-4, the remaining values: a plain scalar go-yaml reads as a string and YAML 1.1 as a
    boolean, a number or null, at a location where the schema matrix measured that
    podman-compose fails on that type (e.g. a labels list item 1.0e+999 -> inf:
    'float' object has no attribute 'split'). Other rules own commands, keys, names, volumes."""
    if c.podman_rejects or c.docker_rejects or c.both_fail:
        return
    canon_of = SCHEMA.canon_map(c.D, c.env, c.dpack["schema"]["sha256"])
    if not canon_of:
        return
    t = SCHEMA.table()
    measured, ver = set(t["measured"]), _pver(c)
    owned = {f["path"] for f in c.findings}
    for path in sorted(canon_of, key=lambda p: [str(x) for x in p]):
        canon = canon_of[path]
        if len(path) < 3 or path[0] != "services" or any(isinstance(x, str) and x.startswith("x-") for x in path):
            continue
        if _inactive(c, path):
            continue   # measured on an enabled service only
        if canon[2:3] in (("command",), ("entrypoint",), ("volumes",), ("environment",)) or ptr(path) in owned:
            continue
        dv, pv = _lookup(c.D, path), _lookup(c.P, path)
        if not isinstance(dv, str) or isinstance(dv, Timestamp) or pv is SCHEMA.Unsure or isinstance(pv, str) \
                or not isinstance(pv, (bool, int, float)) and pv is not None:
            continue
        loc = ".".join(canon)
        sh = SCHEMA.shape(pv)
        if loc in measured and t["podman"].get(f"{loc}|{sh}", {}).get(ver) == "rej" \
                and f"{loc}|str" not in t["podman"]:
            c.add("K1.podman_type_reject", path, f"reads it as the string {str(dv)!r}",
                  f"rejects (YAML 1.1 reads it as {py_string(pv)})", service=str(path[1]),
                  facet={"engine": "podman"})
            return


# 0.5.0 rules (FUZZ-AUDIT fixes). A file one of them shows both engines reject has no
# difference to report, whatever else the other rules found (plan: "both reject -> no
# difference with a note"). Files where only older rules meet keep their 0.4.0 answers.
NEW_REJECT_RULES = {"V12.mapping_key_interpolation_reject", "V13.podman_nesting_depth", "V14.x_podman_type",
                    "V15.empty_file", "V16.yaml_unicode_escape", "V17.non_string_key", "V18.schema_value",
                    "V19.name_key_twice", "K1.podman_type_reject"}


def _path_key(p):
    return [(0, x, "") if isinstance(x, int) else (1, 0, str(x)) for x in p]


def both_engines_reject(c):
    sure = sorted((f for f in c.findings if f["effect"] in ("docker_rejects", "podman_rejects")
                   and not f.get("condition")), key=lambda f: (f["path"], f["rule"]))
    d = [f for f in sure if f["effect"] == "docker_rejects"]
    p = [f for f in sure if f["effect"] == "podman_rejects"]
    why = c.both_reject
    if why is None and d and p and any(f["rule"] in NEW_REJECT_RULES for f in d + p):
        why = f"{d[0]['path']}: {d[0]['engines'][D_ID]}; {p[0]['path']}: {p[0]['engines'][c.p_id]}"
    if why is None:
        return
    dropped = len(c.findings) + len([u for u in c.undecidable if u[0] != "*"])
    if dropped:
        c.notes.append("neither engine reads the file (" + why + "); "
                       f"{dropped} other finding(s) or open question(s) withdrawn")
    c.findings = []
    c.undecidable = [u for u in c.undecidable if u[0] == "*"]


ALL_RULES = [
    r_duplicate_keys, r_timestamps, r_nonfinite, r_top_level, r_schema_keys, r_include,
    r_external_files, r_interpolation, r_env_dependent_invalid, r_typing, r_networks, r_replicas,
    r_container_names, r_project_name, r_ignored_keys, r_naming, r_depends_on, r_undefined_dependency,
    r_image_or_build, r_anonymous_volumes, r_healthcheck, r_env_secrets,
    r_commands, r_mounts, r_external_networks, r_name_patterns, r_undefined_refs, r_env_empty_fields,
    r_mapping_keys, r_env_passthrough, r_dotenv_profiles,
    # 0.5.0
    r_depth, r_nonstring_keys, r_key_typing, r_empty_file, r_unicode_escapes, r_x_podman,
    r_key_interpolation_errors, r_name_key_twice, r_schema_values, r_podman_typed_values,
]
