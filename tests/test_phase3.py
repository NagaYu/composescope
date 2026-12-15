"""Phase 3: older podman-compose packs (1.5.0, 1.3.0) against the engines'
observations on bench/probes3.

    python3 -s -E -m unittest discover -s tests -v
"""
import json, pathlib, re, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from composescope import interp as I  # noqa: E402
from composescope import rules as R  # noqa: E402
from composescope.core import PODMAN_VERSIONS, analyze, packs, render_json  # noqa: E402
from composescope.yamlio import load  # noqa: E402

P3 = ROOT / "bench/probes3"
OBS = {json.loads(l)["probe"]: json.loads(l) for l in open(P3 / "observed.jsonl")}
# Phase 2 pack digests: Phase 3 must not change them
PACK_SHA = {"docker-compose@5.8.1": "163785e9ea031e08bda49c925b01edde67967261d2dcdd51e6bfa2581aae7cc6",
            "podman-compose@1.6.0": "9ecaf0ef313351bd9c3486ed2adafdc78941b1dbf94612fd4a1183646c7ecaec"}
ARTEFACT = {"1.6.0": "10df1662477a673dc803c03e89c1bc1fba6c8c091e716fb6c7dd09c0081e1255",
            "1.5.0": "7a39883eda17dbf8473e8ebdfd7d27a893bd518ea9583eeaaafee3cca7e50338",
            "1.3.0": "678dc84f5d2bf04d8f1c07aabae93893288ceaf001d3b9020101331e9c9c29c9"}


def run(name, v):
    d = P3 / name
    env = d / ".env"
    return analyze((d / "compose.yml").read_text(), dotenv=env.read_text() if env.is_file() else None,
                   project_dir="proj", podman=v)


class Packs(unittest.TestCase):
    def test_phase2_packs_unchanged(self):
        for v in PODMAN_VERSIONS:
            for p in packs(v):
                if p["id"] in PACK_SHA:
                    self.assertEqual(p["_sha256"], PACK_SHA[p["id"]], p["id"])

    def test_each_pack_names_its_artefact(self):
        for v in PODMAN_VERSIONS:
            pp = [p for p in packs(v) if p["id"].startswith("podman-compose@")]
            self.assertEqual([p["id"] for p in pp], [f"podman-compose@{v}"])
            self.assertEqual(pp[0]["artefact"]["sha256"], ARTEFACT[v])

    def test_older_packs_record_distribution_and_behaviour(self):
        for v in ("1.5.0", "1.3.0"):
            p = [p for p in packs(v) if p["id"] == f"podman-compose@{v}"][0]
            self.assertTrue(p["distribution"], v)
            self.assertEqual(p["behaviour"]["interpolation"], "var_re")

    def test_version_only_classes(self):
        self.assertNotIn("K19", R.classes_for([p for p in packs("1.6.0") if "podman" in p["id"]][0]))
        self.assertIn("K19", R.classes_for([p for p in packs("1.3.0") if "podman" in p["id"]][0]))
        self.assertIn("K20", R.classes_for([p for p in packs("1.5.0") if "podman" in p["id"]][0]))


class RegexInterpolation(unittest.TestCase):
    def test_pattern_is_the_pinned_one(self):
        for v in ("1.5.0", "1.3.0"):
            src = next((ROOT / f".engines/pc-{v}/lib").glob("*/site-packages/podman_compose.py"), None)
            if src is None:
                self.skipTest(f"podman-compose {v} venv not present")
            m = re.search(r'var_re = re\.compile\(\s*r"""(.*?)"""', src.read_text(), re.S)
            self.assertEqual(m.group(1), I._VAR_RE.pattern, v)

    def test_against_observed_labels(self):
        obs = OBS["regex_interp"]
        env = {"A": "1", "B": "2"}
        for v in ("1.5.0", "1.3.0"):
            pc = obs["podman"][v]["services"]["a"]["containers"][0]["other"]
            got = dict(pc[i + 1].split("=", 1) for i, x in enumerate(pc) if x == "--label"
                       and not pc[i + 1].startswith(("io.podman", "com.docker", "PODMAN_")))
            src = load((P3 / "regex_interp/compose.yml").read_text()).podman["services"]["a"]["labels"]
            for k, raw in src.items():
                self.assertEqual(I.podman_var_re(raw, env)[0], got[k], f"{v} {k}")

    def test_required_variable(self):
        with self.assertRaises(I.InterpError):
            I.podman_var_re("${X?must}", {})


class ProbesAgainstOracle(unittest.TestCase):
    def test_findings_match_recorded(self):
        for name, obs in sorted(OBS.items()):
            for v in PODMAN_VERSIONS:
                rep = run(name, v)
                self.assertEqual(sorted({f["rule"] for f in rep["findings"]}), obs["composescope"][v]["findings"],
                                 f"{name} {v}")

    def test_no_false_positive(self):
        for name, obs in sorted(OBS.items()):
            for v, sc in obs["score"].items():
                self.assertNotIn("FP", [s for _, s in sc["findings"]], f"{name} {v}")

    def test_only_known_unattributed(self):
        # replicas_mode/g: `deploy.mode: global` is not modelled (since Phase 1)
        known = {("replicas_mode", "1.6.0"), ("replicas_mode", "1.5.0")}
        for name, obs in sorted(OBS.items()):
            for v, sc in obs["score"].items():
                if (name, v) not in known:
                    self.assertEqual(sc["unattributed"], [], f"{name} {v}")

    def test_version_split(self):
        f = lambda n, v: set(OBS[n]["composescope"][v]["findings"])  # noqa: E731
        self.assertIn("K19.env_passthrough_dotenv", f("env_passthrough", "1.3.0"))
        self.assertNotIn("K19.env_passthrough_dotenv", f("env_passthrough", "1.5.0"))
        self.assertIn("K20.dotenv_compose_profiles", f("dotenv_profiles", "1.5.0"))
        self.assertFalse(f("dotenv_profiles", "1.6.0"))
        self.assertIn("V12.mapping_key_interpolated", f("key_interp", "1.6.0"))
        self.assertIn("V12.mapping_key_not_interpolated", f("key_interp", "1.3.0"))


class Determinism(unittest.TestCase):
    def test_same_bytes(self):
        for name in OBS:
            for v in PODMAN_VERSIONS:
                self.assertEqual(render_json(run(name, v)), render_json(run(name, v)))


if __name__ == "__main__":
    unittest.main()
