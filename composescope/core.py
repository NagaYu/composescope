"""analyze(): the pure function at the centre of ComposeScope.

Input is data only (file text, declared environment, project directory name,
active profiles). No file system, network, clock, randomness or engine is used,
so the same input always yields the same report, byte for byte once rendered.
"""
import hashlib, json, math, pathlib

from . import __version__
from . import rules as R
from .yamlio import load

PACK_DIR = pathlib.Path(__file__).resolve().parent / "packs"
DOCKER_ID = "docker-compose@5.8.1"
# podman-compose releases with a frozen pack (Phase 3 added the two older ones).
PODMAN_VERSIONS = ("1.6.0", "1.5.0", "1.3.0")
DEFAULT_PODMAN = "1.6.0"
PAIR = (DOCKER_ID, "podman-compose@" + DEFAULT_PODMAN)


def pair_for(podman=DEFAULT_PODMAN):
    if podman not in PODMAN_VERSIONS:
        raise ValueError(f"no pinned pack for podman-compose {podman} (have {', '.join(PODMAN_VERSIONS)})")
    return (DOCKER_ID, "podman-compose@" + podman)

DIFF, NO_DIFF, UNDECIDABLE = "diff", "no_diff", "undecidable"
LABEL = {DIFF: "differs", NO_DIFF: "no difference", UNDECIDABLE: "cannot decide"}


def load_packs(pair=PAIR):
    out = []
    for pid in pair:
        raw = (PACK_DIR / (pid.replace("@", "-") + ".json")).read_bytes()
        pack = json.loads(raw)
        if pack["id"] != pid:
            raise ValueError(f"pack id mismatch: {pack['id']} != {pid}")
        pack["_sha256"] = hashlib.sha256(raw).hexdigest()
        out.append(pack)
    return tuple(out)


_PACKS = {}


def packs(podman=DEFAULT_PODMAN):
    pair = pair_for(podman)
    if pair not in _PACKS:
        _PACKS[pair] = load_packs(pair)
    return _PACKS[pair]


def parse_dotenv(text):
    """Simple KEY=VALUE lines. Lines the two engines may read differently
    (quotes, expansion, export, multi-line) are reported, not guessed."""
    env, odd = {}, []
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        k, eq, v = s.partition("=")
        k = k.strip()
        if not eq or not k.replace("_", "").isalnum() or k.startswith("export "):
            odd.append(n)
            continue
        v = v.strip()
        if v[:1] in "\"'" or "$" in v or " #" in v:
            odd.append(n)
            continue
        env[k] = v
    return env, odd


def analyze(text, *, name="compose.yml", env=None, dotenv=None, project_dir="proj", profiles=(),
            podman=DEFAULT_PODMAN):
    """Return the report (a dict of plain JSON data) for one compose file.
    `podman` picks the pinned podman-compose release to compare with."""
    pk = packs(podman)
    declared = dict(env or {})
    assumptions = [
        "files the compose file refers to (env_file, bind sources, build contexts, secret files) exist",
        f"active profiles: {sorted(profiles) if profiles else 'none'}",
        "only declared environment variables are set (undeclared ones count as unset)",
        "PWD has the same value for both engines",
    ]
    undecidable = []
    if dotenv is not None:
        denv, odd = parse_dotenv(dotenv)
        for k, v in denv.items():
            declared.setdefault(k, v)
        if odd:
            undecidable.append(("*", f".env lines {odd[:5]} may be read differently by the two engines (quotes, expansion and similar)"))
    declared.setdefault("PWD", "/" + project_dir)
    report = {
        "tool": {"name": "composescope", "version": __version__},
        "packs": [{"id": p["id"], "sha256": p["_sha256"]} for p in pk],
        "input": {
            "name": name,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "project_dir": project_dir,
            "environment": sorted(declared),
            "dotenv": dotenv is not None,
            "profiles": sorted(profiles),
        },
        "assumptions": assumptions,
    }
    try:
        return _analyze(report, text, env, declared, dotenv, project_dir, profiles, pk, undecidable)
    except Exception as e:  # noqa: BLE001  safety net (FUZZ-AUDIT A group)
        report.update(verdict=UNDECIDABLE, label=LABEL[UNDECIDABLE],
                      reasons=[f"internal error: {type(e).__name__} (ComposeScope could not finish its analysis)"],
                      classes={c: {"verdict": UNDECIDABLE} for c in R.classes_for(pk[1])},
                      findings=[], systematic=[], notes=[])
        return report


def _analyze(report, text, env, declared, dotenv, project_dir, profiles, pk, undecidable):
    doc = load(text)
    if doc.error is None and not isinstance(doc.docker, dict):
        doc.error = "the top level is not a mapping (cannot be read as a compose file)"
    if doc.error is None and doc.podman_error:
        doc.error = "PyYAML cannot construct a value: " + doc.podman_error
    if doc.error:
        report.update(verdict=UNDECIDABLE, label=LABEL[UNDECIDABLE],
                      reasons=[doc.error], classes={c: {"verdict": UNDECIDABLE} for c in R.classes_for(pk[1])},
                      findings=[], systematic=[], notes=[])
        return report
    ctx = R.Ctx(doc, declared, project_dir, profiles, pk)
    if dotenv is not None:
        ctx.dotenv_keys = set(parse_dotenv(dotenv)[0]) - set(env or {})
    ctx.undecidable.extend(undecidable)
    for rule in R.ALL_RULES:
        try:
            rule(ctx)
        except Exception as e:  # noqa: BLE001  safety net (FUZZ-AUDIT A group): never a traceback, never exit 1
            ctx.undecidable.append(("*", f"internal error in {rule.__name__}: {type(e).__name__} "
                                         "(ComposeScope could not finish its analysis)"))
    R.both_engines_reject(ctx)
    findings = sorted(ctx.findings, key=lambda f: (f["line"], f["rule"], f["path"], json.dumps(f["engines"], sort_keys=True, ensure_ascii=False)))
    file_reasons = sorted({r for c, r in ctx.undecidable if c == "*"})
    cls_reasons = {}
    for c, r in ctx.undecidable:
        if c != "*":
            cls_reasons.setdefault(c, set()).add(r)
    classes = {}
    for c in R.classes_for(pk[1]):
        fs = [f for f in findings if f["class"] == c]
        if fs:
            v = {"verdict": DIFF, "findings": len(fs)}
        elif file_reasons:
            v = {"verdict": UNDECIDABLE}
        elif c in cls_reasons:
            v = {"verdict": UNDECIDABLE, "reasons": sorted(cls_reasons[c])}
        else:
            v = {"verdict": NO_DIFF}
        if c in R.SYSTEMATIC:
            v["systematic"] = True
        classes[c] = v
    nonsys = [f for f in findings if f["class"] not in R.SYSTEMATIC]
    if file_reasons:
        verdict = UNDECIDABLE
    elif nonsys:
        verdict = DIFF
    elif any(v["verdict"] == UNDECIDABLE for c, v in classes.items() if c not in R.SYSTEMATIC):
        verdict = UNDECIDABLE
    else:
        verdict = NO_DIFF
    reasons = file_reasons + sorted({f"{c}: {r}" for c, rs in cls_reasons.items() for r in rs})
    report.update(
        verdict=verdict, label=LABEL[verdict], reasons=reasons, classes=classes,
        findings=[f for f in findings if f["class"] not in R.SYSTEMATIC],
        systematic=[f for f in findings if f["class"] in R.SYSTEMATIC],
        notes=sorted(set(ctx.notes)),
    )
    return report


def _finite(v):
    """Strict JSON (FUZZ-AUDIT A-5): a non-finite float is written as Go prints it."""
    if isinstance(v, float) and (math.isinf(v) or math.isnan(v)):
        return "NaN" if math.isnan(v) else ("+Inf" if v > 0 else "-Inf")
    if isinstance(v, dict):
        return {k: _finite(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_finite(x) for x in v]
    return v


def render_json(report):
    return json.dumps(_finite(report), sort_keys=True, ensure_ascii=False, indent=1, allow_nan=False) + "\n"


def render_text(report):
    out = [f"{report['input']['name']}: {report['label']} ({report['verdict']})"]
    out.append("  compared: " + " vs ".join(f"{p['id']} [{p['sha256'][:12]}]" for p in report["packs"]))
    for r in report["reasons"]:
        out.append(f"  cannot decide because: {r}")
    for f in report["findings"]:
        out.append(f"  - line {f['line']} {f['path']} [{f['rule']}] {R.CLASS_TITLES.get(f['class'], f['class'])}")
        for eid, v in sorted(f["engines"].items()):
            out.append(f"      {eid}: {v}")
        if f.get("condition"):
            out.append(f"      condition: {f['condition']}")
        out.append(f"      evidence: {', '.join(f['evidence'])}")
    if report.get("systematic"):
        out.append(f"  systematic differences (naming separator): {len(report['systematic'])} (listed by --format json)")
    for n in report.get("notes", []):
        out.append(f"  note: {n}")
    out.append("  assumptions: " + " / ".join(report["assumptions"]))
    return "\n".join(out) + "\n"
