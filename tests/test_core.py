"""ComposeScope tests (stdlib unittest). Run from the project root:

    python3 -s -E -m unittest discover -s tests -v
"""
import builtins, json, os, pathlib, socket, subprocess, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from composescope import interp as I  # noqa: E402
from composescope.core import analyze, packs, render_json  # noqa: E402
from composescope.yamlio import docker_resolve, go_string, load, py_string  # noqa: E402

PROBES = ROOT / "bench/probes"
OBSERVED = {json.loads(l)["probe"]: json.loads(l) for l in open(PROBES / "observed.jsonl")}


def rules_of(rep):
    return sorted({f["rule"] for f in rep["findings"]})


def probe(name, **kw):
    return analyze((PROBES / name).read_text(), name=name, project_dir="proj", **kw)


class TypingAgainstObservedEngines(unittest.TestCase):
    """The docker emulation and podman's str() must reproduce what the pinned
    engines printed for the probe files (bench/probes/observed.jsonl)."""

    def check(self, probe_name, section):
        obs = OBSERVED[probe_name]
        doc = load((PROBES / probe_name).read_text())
        dsv = obs["docker"]["model"]["services"]["a"]
        penv = dict(e.partition("=")[::2] for e in obs["podman"]["services"]["a"]["containers"][0]["env"])
        src_d = doc.docker["services"]["a"][section]
        src_p = doc.podman["services"]["a"][section]
        for k, v in src_d.items():
            if v is None:
                continue
            want_d = dsv[section][k].replace("$$", "$")
            self.assertEqual(go_string(v) if not isinstance(v, str) else v, want_d, f"docker {k}")
            if section == "environment":
                self.assertEqual(py_string(src_p[k]), penv[k], f"podman {k}")

    def test_typing_env(self):
        self.check("typing.yml", "environment")

    def test_typing_float_env(self):
        self.check("typing_float.yml", "environment")

    def test_resolve_table(self):
        self.assertEqual(docker_resolve("yes"), "yes")
        self.assertIs(docker_resolve("True"), True)
        self.assertEqual(docker_resolve("0755"), 493)
        self.assertEqual(docker_resolve("0o17"), 15)
        self.assertEqual(docker_resolve("22:22"), "22:22")
        self.assertEqual(go_string(docker_resolve("1234567.0")), "1.234567e+06")
        self.assertEqual(go_string(docker_resolve("100000.0")), "100000")


class Interpolation(unittest.TestCase):
    def test_same(self):
        env = {"TAG": "3"}
        for s, want in [("${TAG}-$TAG", "3-3"), ("a ${X:-${TAG}} b", "a 3 b"), ("$$HOME", "$HOME"),
                        ("${A:+x}", ""), ("price $5", "price $5")]:
            self.assertEqual(I.docker_interpolate(s, env)[0], want)
            self.assertEqual(I.podman_interpolate(s, env)[0], want)

    def test_brace_nesting_differs(self):
        self.assertEqual(I.docker_interpolate("${X:-{a}", {})[0], "{a")
        with self.assertRaises(I.InterpError):
            I.podman_interpolate("${X:-{a}", {})

    def test_operator_is_the_one_after_the_name(self):
        with self.assertRaises(I.InterpError):  # not a "-" default (dev file 0228)
            I.docker_interpolate("${V:?set it or pass --env-file x}", {})
        self.assertEqual(I.docker_interpolate("${V---x}", {})[0], "--x")


class ProbeRules(unittest.TestCase):
    """Each probe yields the finding the engines showed (observed.jsonl)."""

    def test_expected(self):
        cases = {
            "anchors.yml": [],  # merge keys: both read yes as... see K1 below
            "boolfield.yml": [],
            "brace.yml": ["V3.podman_interpolation_syntax"],
            "dash.yml": ["V3.podman_interpolation_syntax"],
            "dupkey.yml": ["K6.duplicate_key"],
            "envint.yml": ["K3.non_string_env_value"],
            "inf_label.yml": ["K1.nonfinite", "K1.scalar_string"],
            "k3default.yml": ["K3.service_env_scope"],
            "noimage_profile.yml": [],
            "octal_port.yml": ["K1.field_scalar"],
            "projname.yml": ["K8.project_name"],
            "restartnone.yml": [],
            "timestamp_x.yml": ["K1.timestamp"],
            "typing.yml": ["K1.field_scalar", "K1.scalar_string", "K2.bool_case"],
            "typing_float.yml": ["K1.scalar_string"],
        }
        cases["anchors.yml"] = ["K1.scalar_string"]
        for name, want in cases.items():
            with self.subTest(probe=name):
                rep = probe(name)
                self.assertEqual(rules_of(rep), sorted(want))
                obs = OBSERVED[name]
                accept = (obs["docker"]["ok"], bool(obs["podman"].get("ok")))
                effects = {f["effect"] for f in rep["findings"]}
                self.assertEqual("docker_rejects" in effects, not accept[0])
                self.assertEqual("podman_rejects" in effects, not accept[1])

    def test_values_match_observation(self):
        rep = probe("k3default.yml")
        b = [f for f in rep["findings"] if f["path"] == "services/a/environment/B"][0]
        obs = OBSERVED["k3default.yml"]
        self.assertEqual(b["engines"]["docker-compose@5.8.1"], obs["docker"]["model"]["services"]["a"]["environment"]["B"])
        self.assertIn("B=" + b["engines"]["podman-compose@1.6.0"],
                      obs["podman"]["services"]["a"]["containers"][0]["env"])

    def test_profiles_inactive_services_ignored(self):
        self.assertEqual(probe("noimage_profile.yml")["verdict"], "no_diff")


class Verdicts(unittest.TestCase):
    def test_tristate(self):
        self.assertEqual(analyze("services:\n  a:\n    image: x\n")["verdict"], "no_diff")
        self.assertEqual(analyze("services: [\n")["verdict"], "undecidable")
        self.assertEqual(analyze("- a\n- b\n")["verdict"], "undecidable")
        r = analyze("include:\n  - other.yml\nservices:\n  a:\n    image: x\n")
        self.assertEqual(r["verdict"], "undecidable")
        self.assertTrue(r["reasons"])

    def test_env_dependent_is_not_clean(self):
        r = analyze("services:\n  a:\n    image: x\n    ports:\n      - \"${P}:80\"\n")
        self.assertEqual(r["verdict"], "undecidable")
        r2 = analyze("services:\n  a:\n    image: x\n    ports:\n      - \"${P}:80\"\n", env={"P": "8080"})
        self.assertEqual(r2["verdict"], "no_diff")

    def test_systematic_does_not_make_diff(self):
        r = analyze("services:\n  a:\n    build: .\n")
        self.assertEqual(r["verdict"], "no_diff")
        self.assertEqual({f["rule"] for f in r["systematic"]}, {"K10.container_separator", "K10b.build_image_name"})

    def test_x_podman_compat_flags(self):
        r = analyze("x-podman:\n  name_separator_compat: true\nservices:\n  a:\n    image: x\n")
        self.assertEqual(r["systematic"], [])

    def test_default_network(self):
        y = "services:\n  a:\n    image: x\n  b:\n    image: y\n    networks: [n1]\nnetworks:\n  n1: {}\n"
        r = analyze(y)
        self.assertEqual(rules_of(r), ["K4.default_network"])
        r = analyze("x-podman:\n  default_net_behavior_compat: true\n" + y)
        self.assertEqual(rules_of(r), [])

    def test_attribution_fields(self):
        r = probe("typing.yml")
        for f in r["findings"]:
            self.assertTrue(f["evidence"])
            self.assertIsInstance(f["line"], int)
            self.assertEqual(set(f["engines"]), {"docker-compose@5.8.1", "podman-compose@1.6.0"})
        self.assertEqual([p["id"] for p in r["packs"]], ["docker-compose@5.8.1", "podman-compose@1.6.0"])


class Packs(unittest.TestCase):
    def test_pinned(self):
        d, p = packs()
        self.assertEqual(d["artefact"]["sha256"], "775ddf9cfad37b21a29dd83707481d3806c2a83ed2139bc5f19543857d341d81")
        self.assertEqual(p["artefact"]["sha256"], "10df1662477a673dc803c03e89c1bc1fba6c8c091e716fb6c7dd09c0081e1255")
        self.assertEqual(len(d["schema_keys"]["service"]), 94)
        self.assertEqual(len(p["ignored_service_keys"]), 34)


class PureAndDeterministic(unittest.TestCase):
    def test_no_io_during_analyze(self):
        packs()  # packs are read once, before
        text = (PROBES / "typing.yml").read_text()
        real_open, real_sock = builtins.open, socket.socket

        def deny(*a, **k):
            raise AssertionError("I/O during analyze")
        builtins.open, socket.socket = deny, deny
        try:
            r = analyze(text, name="typing.yml")
        finally:
            builtins.open, socket.socket = real_open, real_sock
        self.assertEqual(r["verdict"], "diff")

    def test_same_bytes_twice_in_process(self):
        for f in sorted(PROBES.glob("*.yml")):
            t = f.read_text()
            self.assertEqual(render_json(analyze(t, name=f.name)), render_json(analyze(t, name=f.name)))

    def test_same_bytes_across_processes(self):
        outs = []
        for seed in ("0", "777"):
            env = {"PATH": "/usr/bin:/bin", "PYTHONHASHSEED": seed}
            outs.append([subprocess.run([sys.executable, "-s", "-E", "-m", "composescope", "check", str(f),
                                         "--format", "json", "--project-dir", "proj"],
                                        cwd=ROOT, env=env, capture_output=True).stdout
                         for f in sorted(PROBES.glob("*.yml"))])
        self.assertEqual(outs[0], outs[1])
        self.assertTrue(all(o for o in outs[0]))


if __name__ == "__main__":
    unittest.main()
