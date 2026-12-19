"""0.5.0: the defects of the adversarial fuzz audit (FUZZ-AUDIT.md), one test per defect on its
reproduction input, plus the Docker-side value checks (C-5) and determinism.

    python3 -s -E -m unittest discover -s tests -v
"""
import hashlib, json, pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bench"))

from composescope import schema as S  # noqa: E402
from composescope.core import analyze, packs, render_json, render_text  # noqa: E402
from composescope.yamlio import load  # noqa: E402

P4 = ROOT / "bench/probes4"
ALL = ("1.6.0", "1.5.0", "1.3.0")
B = "services:\n  app:\n    image: busybox\n"


def rules(rep):
    return sorted({f["rule"] for f in rep["findings"]})


def check(test, text, expect, podman=ALL):
    """expect: verdict, or (verdict, rule) with the rule among the findings."""
    for v in podman:
        rep = analyze(text, podman=v)
        verdict, rule = expect if isinstance(expect, tuple) else (expect, None)
        test.assertEqual(rep["verdict"], verdict, f"{v}: {rep['verdict']} {rules(rep)} {rep['reasons'][:2]}")
        if rule:
            test.assertIn(rule, rules(rep), v)


def nested(n):
    """A mapping nested n levels below x-deep (block form)."""
    return "x-deep:\n" + "".join(" " * i + "k%d:\n" % i for i in range(1, n + 1)) + "services: {s: {image: busybox}}\n"


class GroupA(unittest.TestCase):
    def test_a1_alias_cycle(self):
        check(self, "services: &a\n  s: *a\n", "undecidable")

    def test_a2_depth_bands(self):
        for n, want in ((300, "no_diff"), (325, "undecidable"), (345, ("diff", "V13.podman_nesting_depth")),
                        (420, "undecidable"), (491, "undecidable")):
            d = load(nested(n)).depth
            check(self, nested(n), want)
            self.assertTrue(d >= n, d)

    def test_a3_a4_non_scalar_names(self):
        check(self, B + "    container_name: {a: b}\n", "no_diff")
        check(self, "name: [a]\n" + B, "no_diff")

    def test_a5_strict_json(self):
        rep = analyze(B + "    environment:\n      E: [.inf]\n")
        out = render_json(rep)

        def bad(x):
            raise ValueError(x)
        json.loads(out, parse_constant=bad)
        self.assertIn("K1.nonfinite", rules(rep))

    def test_twentieth_crash_escape_out_of_range(self):
        check(self, 'services:\n  s:\n    image: "busybox\\U00110000"\n', "undecidable")

    def test_no_traceback_on_any_probe(self):
        for p in sorted(P4.glob("*/*.yml")):
            for v in ALL:
                rep = analyze(p.read_text(encoding="utf-8", errors="surrogateescape"), podman=v)
                self.assertIn(rep["verdict"], ("diff", "no_diff", "undecidable"), p.name)
                self.assertFalse(any("internal error" in r for r in rep["reasons"]), (p.name, rep["reasons"]))


class GroupB(unittest.TestCase):
    def test_b1_overflowing_float(self):
        check(self, B + "    labels:\n      L: 1e999\n", "no_diff")
        check(self, B + "    labels:\n      L: 1.0e+999\n", ("diff", "K1.scalar_string"))

    def test_b2_alias_keys(self):
        check(self, "services:\n  &k a:\n    image: busybox\n  *k :\n    image: alpine\n", "no_diff")
        check(self, "services:\n  &k a:\n    image: busybox\n  *k :\n    image: alpine\n  *k :\n    image: x\n",
              ("diff", "K6.duplicate_key"))

    def test_b2_value_replaced_through_alias_key(self):
        # the first value is gone for both engines: nothing in it is reported (fuzz d-00299, d-01431)
        check(self, "services:\n  &k a: +.inf\n  *k :\n    image: alpine\n", "no_diff")
        check(self, B + "    &k working_dir:\n      0O17: x\n    *k : /app\n", "no_diff")

    def test_b3_date_key(self):
        text = B + "    environment:\n      2001-12-14: x\n"
        check(self, text, ("diff", "V17.non_string_key"), ("1.6.0",))
        check(self, text, "no_diff", ("1.5.0", "1.3.0"))


class GroupC(unittest.TestCase):
    def test_c1_trailing_brace(self):
        check(self, B + '    labels: {L: "abc${"}\n', ("diff", "V3.docker_interpolation_syntax"), ("1.6.0",))

    def test_c2_negative_zero(self):
        check(self, B + "    labels: {L: -0}\n", ("diff", "K1.scalar_string"))

    def test_c3_one_digit_date(self):
        check(self, B + "    labels: {L: 2001-1-2}\n", ("diff", "K1.scalar_string"))

    def test_c4_yaml11_typing(self):
        check(self, B + "    command: NO\n", ("diff", "K1.scalar_command"))
        check(self, "name: off\n" + B, ("diff", "K8.project_name"), ("1.6.0", "1.5.0"))
        check(self, "name: off\n" + B, ("diff", "K1.podman_type_reject"), ("1.3.0",))
        check(self, B + "    environment: {no: x}\n", ("diff", "K1.mapping_key"))
        check(self, B + "    volumes: [off]\n", ("diff", "K1.podman_type_reject"))
        check(self, "x-podman: a=b=c\n" + B, ("diff", "V14.x_podman_type"))

    def test_c5_docker_only_checks(self):
        for extra in ("    stop_grace_period: 10\n", '    container_name: "a b"\n', "    dns: 1\n", "    restart: 1\n",
                      "    user: 1\n", "    extra_hosts: [a]\n", '    ports: ["a:80"]\n', "    stop_grace_period: 1x\n",
                      "    mem_limit: 1.2.3m\n", "    init: maybe\n", "    ports: [100000]\n",
                      "    healthcheck:\n      test: [x]\n", "    ports: ['0001-01-01']\n", "    ports: ['+0']\n"):
            check(self, B + extra, ("diff", "V18.schema_value"))
        check(self, B + "    environment:\n      1: x\n", ("diff", "V17.non_string_key"))

    def test_c5_values_docker_reads(self):
        for extra in ("    stop_grace_period: 1m30s\n", "    mem_limit: 512m\n", "    cpus: '0.5'\n",
                      '    ports: ["127.0.0.1:8080:80/tcp", "8080-8081:80-81", "[::1]:53:53/udp"]\n',
                      "    ulimits:\n      memlock: {soft: -1, hard: -1}\n      nofile: 65536\n",
                      "    init: 'yes'\n", "    extra_hosts: ['a:1.2.3.4', 'b=::1']\n", "    restart: unless-stopped\n",
                      "    healthcheck:\n      test: [CMD-SHELL, x]\n      interval: 5s\n      retries: 3\n",
                      "    cap_add: [NET_ADMIN, NET_ADMIN]\n", "    environment: [A=1, A=1]\n",
                      "    ports: ['+80', '8080:+80', '+80-+81', '08']\n"):
            rep = analyze(B + extra)
            self.assertNotIn("V18.schema_value", rules(rep), extra)
            self.assertFalse([r for r in rep["reasons"] if "Docker Compose rejects the value" in r], extra)

    def test_c5_both_reject_is_a_note(self):
        rep = analyze("services:\n  app:\n    image: busybox\n    volumes:\n    - xv:/data\nvolumes:\n  xv: 1\n")
        self.assertEqual(rep["verdict"], "no_diff")
        self.assertTrue(any("neither engine" in n for n in rep["notes"]), rep["notes"])

    def test_c5_unset_variable_keeps_the_type(self):
        check(self, B + "    ports: ${P}\n", ("diff", "V18.schema_value"))
        rep = analyze(B + "    mem_limit: ${M}\n")
        self.assertNotIn("V18.schema_value", rules(rep))

    def test_c5_service_left_out_by_profiles(self):
        # podman-compose does not serialise a service whose profiles are not enabled; Docker Compose
        # checks every service (bench/probes4/timestamps/inactive_*.yml)
        inactive = "services:\n  a:\n    image: busybox\n  b:\n    image: alpine\n    profiles: [p]\n"
        check(self, inactive + "    labels: {L: 2001-12-14}\n", "no_diff")
        check(self, "services:\n  a:\n    image: busybox\n  b:\n    image: 2001-12-14\n    profiles: [p]\n",
              ("diff", "V18.schema_value"))
        rep = analyze(inactive.replace("[p]", "[2001-12-14]"))
        self.assertIn("services.b.profiles", json.dumps(rep["findings"]))

    def test_c5_unset_variable_is_environment_dependent(self):
        rep = analyze(B + "    stop_grace_period: ${X}\n", env={})
        self.assertEqual(rep["verdict"], "undecidable")
        rep = analyze(B + "    volumes:\n      - ${X:+a}\n", env={})
        self.assertEqual(rep["verdict"], "undecidable")
        check(self, B + "    stop_grace_period: ${X:-10s}\n", "no_diff")

    def test_c6_empty_file(self):
        check(self, 'version: "3"\n', ("diff", "V15.empty_file"))
        check(self, "{}\n", ("diff", "V15.empty_file"))
        check(self, "name: x\n", "no_diff")

    def test_c7_key_interpolation_error(self):
        check(self, B + '    environment: {"${}": x}\n', ("diff", "V12.mapping_key_interpolation_reject"), ("1.6.0",))

    def test_c8_empty_networks(self):
        check(self, B + "    networks: []\nnetworks: {other: {}}\n", ("diff", "K4.default_network"))

    def test_c9_relative_volume_target(self):
        check(self, B + "    volumes: [data]\n", ("diff", "K18.anonymous_volume"))

    def test_c10_surrogate_escape(self):
        check(self, 'services:\n  app:\n    image: "busybox\\ud800"\n', ("diff", "V16.yaml_unicode_escape"))

    def test_c11_replicas_prefix(self):
        check(self, B + "    deploy: {replicas: 0X1f}\n", ("diff", "K5.replicas_without_mode"))

    def test_name_set_twice_through_alias(self):
        check(self, "&a name: &b proj\n*a: *b\n" + B, ("diff", "V19.name_key_twice"))


class SchemaPieces(unittest.TestCase):
    def test_bundled_schema_is_the_pack_schema(self):
        dpack = packs("1.6.0")[0]
        data = (ROOT / "composescope" / "spec" / "compose-spec.v2.17.0.json").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), dpack["schema"]["sha256"])
        self.assertEqual(data, (ROOT / dpack["schema"]["file"]).read_bytes())

    def test_table_is_built_from_the_matrix(self):
        import build_schema_table as T
        built = json.loads(json.dumps(T.build()))
        self.assertEqual(built, json.loads((ROOT / "composescope" / "schema_table.json").read_text()))

    def test_go_parsers(self):
        for s, ok in (("10s", True), ("1m30s", True), ("0", True), ("10", False), ("1x", False), ("", False),
                      (".5s", True), ("1.s", True), ("9999999999h", False), ("2µs", True)):
            try:
                S.go_duration(s)
                got = True
            except S.GoError:
                got = False
            self.assertEqual(got, ok, s)
        for s, ok in (("512m", True), ("1 g", True), ("1e3", True), ("1KiB", True), ("1.2.3m", False),
                      ("-1m", False), ("1mm", False)):
            try:
                S.go_ram_in_bytes(s)
                got = True
            except S.GoError:
                got = False
            self.assertEqual(got, ok, s)
        self.assertEqual(S.go_parse_uint0("010"), 8)
        self.assertEqual(S.go_parse_uint0("0x1f"), 31)
        self.assertTrue(S.go_bool("tRuE"))
        self.assertRaises(S.GoError, S.go_bool, "1")
        self.assertRaises(S.GoError, S.go_atoi, " 3")

    def test_ports_match_the_probe(self):
        for line in (P4 / "schema" / "ports.jsonl").read_text().splitlines():
            r = json.loads(line)
            port = r["label"][len("port:"):]
            if "$" in port:
                continue
            got = S.port_error(port)
            if r["docker"] == "ok":
                self.assertIsNone(got, port)
            else:
                self.assertIsNotNone(got, port)


class Determinism(unittest.TestCase):
    def test_same_bytes_twice(self):
        for p in sorted(P4.glob("*/*.yml"))[:120]:
            t = p.read_text(encoding="utf-8", errors="surrogateescape")
            for v in ALL:
                a, b = analyze(t, podman=v), analyze(t, podman=v)
                self.assertEqual(render_json(a), render_json(b), p.name)
                self.assertEqual(render_text(a), render_text(b), p.name)


if __name__ == "__main__":
    unittest.main()
