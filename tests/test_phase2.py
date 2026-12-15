"""Phase 2 rules against the engines' observations on bench/probes2.

    python3 -s -E -m unittest discover -s tests -v
"""
import json, pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from composescope import interp as I  # noqa: E402
from composescope.core import analyze  # noqa: E402
from composescope.rules import docker_parse_volume, podman_parse_volume  # noqa: E402
from composescope.shellwords import SplitError, go_shellwords, py_shlex  # noqa: E402
from composescope.yamlio import load  # noqa: E402

P2 = ROOT / "bench/probes2"
OBS = {json.loads(l)["probe"]: json.loads(l) for l in open(P2 / "observed.jsonl")}


def probe(name):
    return analyze((P2 / name).read_text(), name=name, project_dir="proj")


class ShellWordsAgainstEngines(unittest.TestCase):
    def test_every_command_word_list(self):
        n = 0
        for name, obs in sorted(OBS.items()):
            if not name.startswith("shellwords") or not (obs["docker"]["ok"] and obs["podman"].get("ok")):
                continue
            doc = load((P2 / name).read_text())
            for s, sv in doc.docker["services"].items():
                key = "entrypoint" if "entrypoint" in sv else "command"
                d_str = I.docker_interpolate(sv[key], {})[0]
                want_d = [x.replace("$$", "$") for x in obs["docker"]["model"]["services"][s][key]]
                self.assertEqual(go_shellwords(d_str), want_d, f"{name} {s} docker")
                pc = obs["podman"]["services"][s]["containers"][0]
                want_p = pc["command"] if key == "command" else json.loads(pc["other"][pc["other"].index("--entrypoint") + 1])
                got_p = [I.podman_interpolate(t, {})[0] for t in py_shlex(doc.podman["services"][s][key])]
                self.assertEqual(got_p, want_p, f"{name} {s} podman")
                n += 1
        self.assertGreaterEqual(n, 29)

    def test_errors(self):
        for line in ("echo (x)", "echo x)", 'echo "a', "echo a\\"):
            with self.assertRaises(SplitError):
                go_shellwords(line)


class VolumeParse(unittest.TestCase):
    def test_parsers(self):
        self.assertEqual(docker_parse_volume("v:/docker/mongo/db:/data/db")[:2], ("v:/docker/mongo/db", "/data/db"))
        self.assertEqual(podman_parse_volume("v:/docker/mongo/db:/data/db")[2], "unknown mount option /data/db")
        self.assertEqual(docker_parse_volume("/data:ro")[:2], ("/data", "ro"))
        self.assertEqual(podman_parse_volume("/data:ro")[:2], (None, "/data"))
        self.assertEqual(docker_parse_volume("./a:/b:ro:z")[2], "too many colons")
        self.assertIsNone(podman_parse_volume("./x:/a:z,ro")[2])


class Phase2Probes(unittest.TestCase):
    def test_expected(self):
        cases = {
            "anon_long.yml": ["K18.long_anonymous_volume"],
            "anon_long_empty_source.yml": ["K18.anonymous_volume"],
            "anon_opt.yml": ["K13.podman_mount_parse", "K13.short_volume_target"],
            "anon_opt_ok.yml": ["K13.short_volume_target"],
            "dupmount.yml": ["K12.duplicate_mount_target", "K18.anonymous_volume"],
            "ext_netname.yml": ["K11.external_network_name"],
            "ext_netname_default.yml": ["K11.external_network_name"],
            "ext_volname.yml": [],
            "long_tmpfs.yml": [],
            "mount3.yml": ["K13.podman_mount_parse"],
            "mount_bad_opt.yml": ["K13.podman_mount_parse"],
            "mount_drive.yml": ["K13.podman_mount_parse"],
            "mount_nocopy.yml": ["K13.podman_mount_parse"],
            "mount_opts_ok.yml": [],
            "mount_volume_opt.yml": ["K13.podman_mount_parse"],
            "netpat.yml": ["V7.schema_name_pattern"],
            "volpat.yml": ["V7.schema_name_pattern"],
            "shellwords.yml": ["V9.command_shell_split"],
            "shellwords2.yml": ["V9.command_shell_split"],
            "shellwords_bad.yml": ["V9.docker_command_split_error"],
            "shellwords_paren.yml": ["V9.docker_command_split_error"],
            "shellwords_rparen.yml": ["V9.docker_command_split_error"],
            "shellwords_paren_q.yml": [],
            "undef_config.yml": ["K9.ignored_key", "V10.undefined_config_secret"],
            "undef_config_inactive.yml": [],
            "undef_secret.yml": ["V10.undefined_config_secret"],
            "undef_secret_long.yml": ["V10.undefined_config_secret"],
        }
        for name, want in cases.items():
            with self.subTest(probe=name):
                rep = probe(name)
                self.assertEqual(sorted({f["rule"] for f in rep["findings"]}), sorted(want))
                obs = OBS[name]
                effects = {f["effect"] for f in rep["findings"]}
                self.assertEqual("docker_rejects" in effects, not obs["docker"]["ok"])
                self.assertEqual("podman_rejects" in effects, not obs["podman"].get("ok"))

    def test_env_dependent_empty_values(self):
        for name in ("cn_empty.yml", "memlimit_empty.yml", "vol_empty_target.yml"):
            with self.subTest(probe=name):
                self.assertEqual(probe(name)["verdict"], "undecidable")

    def test_shell_split_values(self):
        rep = probe("shellwords.yml")
        s03 = [f for f in rep["findings"] if f["path"] == "services/s03/command"][0]
        self.assertEqual(s03["engines"]["docker-compose@5.8.1"], ["echo", "a"])
        self.assertEqual(s03["engines"]["podman-compose@1.6.0"], ["echo", "a", "&&", "echo", "b"])


if __name__ == "__main__":
    unittest.main()
