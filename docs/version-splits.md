# How podman-compose releases realise the same Compose file differently from Docker Compose

Status: 2026-12-15, ComposeScope 0.4.0. Material for checking the tool's public claims.

This table says, for each behaviour, whether podman-compose **1.3.0**, **1.5.0** and
**1.6.0** realise a Compose file the same way as **Docker Compose 5.8.1**
(compose-go v2.17.0). "Differs" means: given the same file and the same
environment, the two tools produce a different model or different `podman run`
arguments, or one of them refuses the file. It does **not** say which side is
right. Several of these differences are deliberate choices, some are documented
upstream, and some were changed in a later release. The table records what was
measured and where in the source it comes from. It does not judge them.

## How each row was established

| Mark | Meaning |
|---|---|
| **P** | Probe measured: a small Compose file realised by Docker Compose (`config --format json`) and by each podman-compose release through a recorder harness that replaces every `podman` call (nothing is executed, no container is started). Probes are in `bench/probes*`. |
| **S** | Source location in the pinned `podman_compose.py` of that release (function names below). |
| **F** | A single function of the release called directly with a fixed input. |
| **M** | Counted on a sample of 444 public Compose files from GitHub (not redistributed) with detector 0.3.0, frozen before the count; 0.4.0 gives the same findings. The count is the number of files where ComposeScope reports the rule. Each report was checked against the engines' realisations (precision per pack below). |

Pinned artefacts (sha256 of `podman_compose.py`): 1.3.0 `678dc84f…29c9`, 1.5.0
`7a39883e…0338`, 1.6.0 `10df1662…1255`; Docker Compose 5.8.1
`docker-compose-darwin-aarch64` `775ddf9c…1d81`. Where each release is
distributed: 1.3.0 in Debian 13 and Ubuntu 25.10; 1.5.0 in Ubuntu 26.04 LTS and
EPEL 9/10; 1.6.0 in Debian testing/unstable and Fedora 44.

## A. Behaviours that change between releases

| Behaviour | Docker Compose 5.8.1 | 1.3.0 | 1.5.0 | 1.6.0 | Evidence |
|---|---|---|---|---|---|
| Interpolation syntax: `${A:+x}`, `${A+x}`, nested `${A:-${B}}`, an unclosed `${` | compose-go: all supported; unclosed `${` is an error | Regular expression `var_re`: `:+`/`+` and nesting are left as text, the default stops at the first `}`, unclosed `${` stays literal. **Differs** | Same as 1.3.0. **Differs** | Parser `var_interpolate`: same results as Docker on these probes | P `probes3/regex_interp`, `regex_reject`, `regex_unclosed`; S `var_re`, `rec_subs` / `var_interpolate`; M V11: 0 / 7 / 7 files (1.6.0 / 1.5.0 / 1.3.0) |
| Non-string values inside interpolation (e.g. an integer env value) | Accepted | `str()` of the value: accepted | Same as 1.3.0 | TypeError in this path. **Differs** | S; M K3.non_string_env_value: 1 / 0 / 0 |
| Service `environment` used as an interpolation source | Not a source (shell and `.env` only) | A source, **unsubstituted**: `TZ: ${TZ}` becomes the literal `${TZ}` when TZ is unset. **Differs** | A source, substituted first: a service variable referenced elsewhere in the service takes the service's value. **Differs** in those cases | Same as 1.5.0 | P `probes/k3default.yml`, `probes3/env_scope_raw`; S `rec_subs` caller; M K3.service_env_scope: 8 / 8 / 167 files |
| Mapping key with a variable: `${K}_X: v` | Key kept literal (only values are interpolated) | Literal. Same | Interpolated (`foo_X`). **Differs** | Interpolated. **Differs** | P `probes3/key_interp`; M 0 files with such a key in 1270 sampled files |
| List item with a variable in its key part: `- ${K}_X=v` | Whole item interpolated, then split | List turned into a mapping first, key not interpolated. **Differs** | Interpolated. Same | Interpolated. Same | P `probes3/key_interp`; S `normalize_service`; M V12 in development samples only |
| Top-level `name:` with a variable | Interpolated, normalised | Interpolated, used without normalisation; `name:` wins over `COMPOSE_PROJECT_NAME` | Normalised **without** interpolation (`${N:-x}` → `-x`). **Differs** | Interpolated, normalised. Same | P `probes3/projname_interp`; S `_parse_compose_file`; M K8.project_name: 0 / 3 / 0 |
| `COMPOSE_PROFILES` set in `.env` or the environment | Read | Not read: profiled services are not started. **Differs** | Not read. **Differs** | Read. Same | P `probes3/dotenv_profiles`; S `_parse_compose_file`; incident getsentry/self-hosted#4356 |
| `environment: [KEY]` (no value) with KEY only in `.env` | Value from `.env` | Passed as `podman run -e KEY`; podman fills it from podman-compose's own process environment, where `.env` values are not present (except `PODMAN_*`). **Differs** | Resolved from `.env`. Same | Same | P `probes3/env_passthrough`; S `container_to_args` (`-e`); incident containers/podman-compose#1160 |
| `deploy.replicas` without `deploy.mode` | Read | Read (any mode). Same | Read only with `mode: replicated`. **Differs** | Same as 1.5.0. **Differs** | S `_parse_compose_file` (replica count); M K5.replicas_without_mode: 6 / 6 / 0 |
| `scale:` | Read | Not read. **Differs** | Read | Read | P `probes3/replicas_mode`; M K9 `scale` |
| Service keys never read by the release | — | 37 keys (the 34 of 1.6.0 + `cpuset`, `pids_limit`, `scale`) | 34 | 34 | S (string-literal criterion, `spec/podman-unreferenced-keys-*.txt`); M K9.ignored_key: 18 / 18 / 29 |
| Network `ipam.driver: default` | Default driver | Not passed. Same | Same | Same | F `get_network_create_args`. For reference, 1.1.0 passes `--ipam-driver default`, which podman rejects (mailcow-dockerized#5483); 1.0.6 has no IPAM handling; 1.2.0 and later skip `default` |
| Relative bind source paths | Made absolute against the project directory | `os.path.realpath` of the joined path (symlinks in the source resolved on the host) | Same as 1.3.0 | Joined to the real path of the project directory; symlinks in the source kept | S `assert_volume`; host-dependent, not judged by the tool |

## B. Behaviours that do not change between 1.3.0 and 1.6.0

Measured with the same probes for all three releases (`bench/probes`,
`bench/probes2`, observations `observed*.jsonl`). In each of these the release
realises the file differently from Docker Compose 5.8.1, and the difference is
the same in 1.3.0, 1.5.0 and 1.6.0:

- YAML 1.1 vs 1.2 typing of plain scalars (`yes`, `on`, octal, timestamps) — K1, K2
- the implicit `default` network — K4, K16
- `external: {name: X}` networks (old syntax) — K11
- several mounts on one target — K12
- short volume syntax such as `/data:ro` and unknown mount options — K13
- long-form `type: volume` without `source` (`KeyError: 'source'`, containers/podman-compose#1568) — K18
- top-level names outside the schema pattern — V7
- string `command` split by shlex rather than go-shellwords — V9
- references to undefined configs and secrets — V10
- container naming separator (`_` vs `-`) — K10

What does change across releases in this area is spelling, not meaning: `-v` vs
`--mount`, `--healthcheck-*` vs `--health-*` flags, and error message texts.

## C. Counts on one sample (444 files)

Same 444 files and same Docker records for all three packs.

| | 1.6.0 pack | 1.5.0 pack | 1.3.0 pack |
|---|---|---|---|
| Files where ComposeScope reports a difference outside K9/K10/K14 | 63 | 70 | 201 |
| Verdict "differs" / "no difference" / "cannot decide" | 64 / 296 / 84 | 67 / 293 / 84 | 163 / 208 / 73 |
| Precision of reports (file × class, excl. K9/K10/K14) | 41/44 | 47/50 | 146/146 |
| Files said "no difference" that measured a difference | 2/248 = 0.81% | 2/244 = 0.82% | 4/176 = 2.27% (above the < 1% reference threshold) |

The three precision misses in the 1.6.0 and 1.5.0 columns, and three of the four
"no difference" misses in the 1.3.0 column, are the same three files with
`deploy.replicas: 0`. There, we believe, the measurement counted `0` as `1` (a known
error on the measurement side, not fixed; the table counts these files as misses).
The 1.6.0 column is the pre-registered evaluation described in the README (detector
0.2.0; 0.3.0 and 0.4.0 give the same verdicts and findings). The 1.5.0 and 1.3.0
columns were measured once, after the detector was frozen.

Verdict transitions over the same files (1.6.0 → 1.5.0 → 1.3.0): 202 files "no
difference" for all three; 90 files "no difference" for 1.6.0 and 1.5.0 but
"differs" for 1.3.0; 59 "differs" for all three; 73 "cannot decide" for all three.

## Limits

- The podman side is podman-compose's translation into `podman` calls, recorded without
  running podman. What podman itself then does with those arguments (for example
  with `-e KEY`) is taken from podman's documented behaviour, not observed.
- Releases 1.0.6, 1.1.0, 1.2.0, 1.4.x were not measured: the harness cannot drive
  1.0.6 and 1.1.0, and 1.1.0, 1.2.0, 1.4.x are not in a supported distribution.
- The sample is public GitHub Compose files with four common file names. It says
  nothing about private files.
- Measured on macOS (arm64). Bind sources that go through `realpath` depend on the host.
- The 444-file sample and the measurement records are not in this repository, so the
  counts marked M and section C cannot be reproduced from it. The probes (P) and their
  recorded observations are included.
