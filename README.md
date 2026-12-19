# ComposeScope

**ComposeScope reads a Compose file and tells you, before you run anything, where
Docker Compose and podman-compose would realise it differently.** The answer for a
file is *differs*, *no difference* or *cannot decide*. Every reported difference
names the line, what each tool will do there, and the evidence for that claim.

It compares Docker Compose 5.8.1 with one pinned podman-compose release:
**1.6.0** (default), **1.5.0** (shipped in Ubuntu 26.04 LTS, EPEL 9 / 10) or
**1.3.0** (shipped in Debian 13, Ubuntu 25.10). Older releases matter because
distributions ship them for years: a file that works with Docker Compose can lose
a service, an environment value or a mount under the podman-compose a server
actually has.

This repository is public for evaluation only. It is **All Rights Reserved**: you
may read it and run it on your own computers to evaluate it, and nothing more (see
[LICENSE](LICENSE)). To run ComposeScope in CI, use the free
[ComposeScope GitHub Action](https://github.com/NagaYu/composescope-action), whose own licence permits that,
commercial use included. The whole project is **available for transfer or licensing**:
see [Status](#status).

## What it answers

```
$ python3 -m composescope check compose.yml --podman 1.3.0
compose.yml: differs (diff)
  compared: docker-compose@5.8.1 [163785e9ea03] vs podman-compose@1.3.0 [a0998b400b7b]
  - line 5 services/a/environment/0 [K19.env_passthrough_dotenv] Source of value-less environment entries (.env)
      docker-compose@5.8.1: 'from_dotenv' (value from .env)
      podman-compose@1.3.0: unset (`podman run -e FOO` reads podman-compose's process environment, not .env)
      condition: when the variable is only in .env, not in the environment
      evidence: probe3:env_passthrough, src:container_to_args -e, issue:podman-compose#1160, pack:podman-compose@1.3.0:behaviour.env_passthrough=podman_process_env
  systematic differences (naming separator): 1 (listed by --format json)
  assumptions: files the compose file refers to (env_file, bind sources, build contexts, secret files) exist / active profiles: none / only declared environment variables are set (undeclared ones count as unset) / PWD has the same value for both engines
```

(This is the probe `bench/probes3/env_passthrough`. `--format json` gives the full
report.)

- Exit status: `0` no difference, `1` differs, `2` cannot decide, `64` usage error.
- *Cannot decide* is its own answer, not a pass. It is given when the result
  depends on something the file does not contain: an unset variable, a variable
  only one tool defines, another file pulled in by `include` or `extends`, `.env`
  lines the two tools may read differently. ComposeScope never reports such a file
  as *no difference*. On the 444-file sample below, 16–19% of files get this answer.
- *No difference* means: no rule fired and nothing made the file undecidable. It is
  a statement about the rules ComposeScope has, not a guarantee (see the measured
  miss rates below).
- Every report contains the sha256 of the two engine packs it used, so you can
  check which rule set gave the answer.

## What it does not do

- It runs nothing: no Docker, no podman, no containers, no network. It reads the
  file and the `.env` beside it (unless `--no-dotenv`). It does not read your shell
  environment; declare variables with `--env KEY=VALUE`.
- It compares how the two tools *realise* the file: the Compose model and the
  `podman run` arguments podman-compose builds. What podman then does with those
  arguments, and anything that appears only at run time (name clashes, DNS,
  health-check timing, podman's own runtime errors), is out of scope.
- It does not say which tool is right, and a reported difference is not a claim
  that either tool has a bug. Many differences are deliberate, documented upstream,
  or changed in a later release. Each finding says what was measured and where it
  comes from.

## Supported pairs

| Docker side | podman side | Pack sha256 (podman side) | Where that release is distributed (checked 2026-12-15) |
|---|---|---|---|
| Docker Compose 5.8.1 (compose-go v2.17.0), pack `163785e9…7cc6` | podman-compose 1.6.0 (default) | `9ecaf0ef…caec` | Debian testing / unstable, Fedora 44 |
| | podman-compose 1.5.0 | `ea7b68e2…1934` | Ubuntu 26.04 LTS, EPEL 9, EPEL 10 |
| | podman-compose 1.3.0 | `a0998b40…8797` | Debian 13, Ubuntu 25.10 |

Packs are frozen: a pack is never changed after release. A new upstream release
gets a new pack, built from that release's sha256-pinned artefact, probe
measurements and a re-measurement on development samples. `python3 -m composescope
packs --podman <version>` prints the packs and the artefacts they pin.

How the three releases differ from Docker Compose and from each other, row by row
with evidence: [docs/version-splits.md](docs/version-splits.md).

## How well it works (measured, with denominators)

Ground truth is the engines themselves: Docker Compose `config --format json`, and
podman-compose driven through a recorder that captures every `podman` call without
running it. Samples are public Compose files from GitHub (four common file names,
in size strata). The figures below come from files that were **not** used to write
the rules they measure.

**podman-compose 1.6.0.** A pre-registered evaluation: the thresholds were written
down and the detector was frozen (version 0.2.0) before a new sample of 444 files
was collected and sealed. Versions 0.3.0 and 0.4.0 give the same verdicts and
findings on those 444 files.

| | Threshold set in advance | Result |
|---|---|---|
| Same bytes on two runs (different hash seeds) | 100% | 444/444 |
| Files decided (not *cannot decide*) | reported only | 360/444 = 81.1% |
| Measured differences that a report explains | ≥ 80% | 60/63 = 95.2% |
| Reported differences that are real (file × class) | ≥ 90%, n ≥ 30 | 41/44 = 93.2% (Wilson 95%: 81.8–97.7%) |
| Files reported *no difference* that do differ | < 1% | 2/248 = 0.81% (Wilson 95%: 0.22–2.89%) |

The recorded outcome of that evaluation is **conditional GO** (proceed, with a condition open): every accuracy threshold
was met at the point estimate, and one commercial condition was not (a price
anchor; see [Status](#status)). Both intervals still cross their thresholds, so
the accuracy claim is a point estimate. The 3 wrong reports are three files with
`deploy.replicas: 0`, where we believe the measurement side counted 0 as 1; that
error is not fixed, and the figures above count them as wrong. The 2 missed files:
one rule gap (a non-numeric host port only Docker Compose rejects) and one
environment-dependent case not marked *cannot decide*.

**podman-compose 1.5.0 and 1.3.0.** The same 444 files, measured once after the
version rules were frozen (detector 0.3.0). The version rules were written from
other files. The rules shared with 1.6.0 had already been scored on these files,
so only the version-specific rules are new evidence here. The thresholds are the
1.6.0 ones, used as a reference.

| | 1.5.0 | 1.3.0 |
|---|---|---|
| Same bytes on two runs | 444/444 | 444/444 |
| Files decided | 360/444 = 81.1% | 371/444 = 83.6% |
| Measured differences that a report explains | 74/78 = 94.9% | 1024/1050 = 97.5% (968 of the 1050 are environment values) |
| Reported differences that are real (file × class) | 47/50 = 94.0% | 146/146 = 100% (Wilson lower bound 97.4%) |
| Files reported *no difference* that do differ | 2/244 = 0.82% | **4/176 = 2.27% (Wilson 95%: 0.89–5.70%)** |

For 1.3.0 the miss rate **does not meet** the < 1% reference threshold. Of the 4
missed files, 3 are the same `deploy.replicas: 0` files as above; the fourth is
the host-port rule gap. Any corrected figure would be measured after the fact, so
it is not given here. For 1.5.0 the 3 wrong reports are the same `replicas: 0`
files.

**Detector 0.5.0, measured after the fact.** Version 0.5.0 fixes the defects an
adversarial fuzz audit found (the audit record is not part of this repository; the
probes behind the fixes are `bench/probes4/`). It was written after the figures above
were known, and one of its changes (Docker Compose's own value checks) is what turns
the host-port miss into a reported difference, so the figures below are **not** a
pre-registered result; the tables above stay the evaluation of record. Same 444
files, same engine records; 3 files change per pack (the host-port file, and two
files both engines reject that are now *no difference* with a note).

| | 1.6.0 | 1.5.0 | 1.3.0 |
|---|---|---|---|
| Same bytes on two runs | 444/444 | 444/444 | 444/444 |
| Files decided | 360/444 = 81.1% | 360/444 = 81.1% | 371/444 = 83.6% |
| Measured differences that a report explains | 61/63 = 96.8% | 75/78 = 96.2% | 1025/1050 = 97.6% |
| Reported differences that are real (file × class) | 42/45 = 93.3% (Wilson 95%: 82.1–97.7%) | 48/51 = 94.1% | 147/147 = 100% |
| Files reported *no difference* that do differ | 1/247 = 0.40% (Wilson 95%: 0.07–2.26%) | 1/243 = 0.41% | 3/175 = 1.71% (Wilson 95%: 0.58–4.92%) |

The 3 wrong reports and the 3 remaining 1.3.0 misses are still the `replicas: 0`
files; the remaining 1.6.0 / 1.5.0 miss is the environment-dependent case. For
1.3.0 the miss rate still **does not meet** the < 1% reference threshold.

Why version packs: on the two development samples (357 and 469 files; the version
rules were written from these, so this is not independent evidence), using the
1.6.0 rules for a 1.3.0 host reports *no difference* for 42 of 213 and 75 of 263
files that do differ. With the 1.3.0 pack the figures are 0/172 and 1/186.

What these numbers do not show: precision per rule (most rules fire on a handful
of files), behaviour on private Compose files, run-time effects, or results on
hosts other than the one measured (macOS arm64).

### Public issue reports

For five public reports of a Compose file that behaved differently under
podman-compose, we took the file from the commit (or issue text) the report refers to and ran
ComposeScope with the pack of the release named in the report. These checks were
not part of the sealed sample.

| Report | Release in the report | ComposeScope with the matching pack |
|---|---|---|
| containers/podman-compose#1022 | 1.2.0 | finding `K2.bool_case` (all three packs), file *differs* |
| containers/podman-compose#1568 | 1.6.0 | finding `K18.long_anonymous_volume` (all three packs), file *differs* |
| getsentry/self-hosted#4356 | 1.5.0 | 41 findings `K20.dotenv_compose_profiles` (1.5.0 and 1.3.0 packs), file *differs*; nothing with the 1.6.0 pack, which reads `COMPOSE_PROFILES` |
| containers/podman-compose#1160 | 1.3.0 | 7 findings `K19.env_passthrough_dotenv` (1.3.0 pack only); the file as a whole is *cannot decide* because its `.env` uses `$` expansion |
| mailcow/mailcow-dockerized#5483 | 1.0.7 (development build) | **not detected**. The difference (`--ipam-driver default`) exists around 1.1.0 only and is absent from every release we have a pack for |

## Evidence references

Each finding lists its evidence. What each kind of reference points to, and
whether you can follow it from this repository:

| Reference | Meaning | In this repository |
|---|---|---|
| `probe:`, `probe2:`, `probe3:`, `probe4:` | A probe file realised by both engines; observations recorded next to it | yes: `bench/probes*/`, `observed*.jsonl` (for `probe4:schema/…`, the `.jsonl` records in `bench/probes4/schema/`) |
| `src:` | A function or location in the pinned upstream source (`podman_compose.py`, or compose-go) | no; the artefacts are identified by sha256 in the packs |
| `issue:` | A public upstream issue | link only |
| `pack:` | A field of a pack in `composescope/packs/` | yes |
| `emulation` | ComposeScope's emulation of compose-go interpolation (`composescope/interp.py`) | yes |
| `private-sample:` | The rule was written from, or confirmed on, the stated number of files of the development samples | **no**: see below |

The development samples are third-party Compose files collected from GitHub. They
are not redistributed here, and neither are the measurement records. A
`private-sample:` reference therefore discloses where a rule came from; it cannot
be followed from this copy.

## Reproducing the numbers

What you **can** check from this repository alone:

- the unit tests (`python3 -s -E -m unittest discover -s tests`, 69 tests), which
  compare the rules with the recorded engine observations on the probes. One test
  is skipped here: it compares a pattern with the pinned podman-compose source,
  which is not included;
- the probes themselves and the engines' recorded output on them;
- that the packs have the sha256 shown above, and that two runs of the CLI on the
  same input give the same bytes.

What you **cannot** reproduce from this repository alone: every figure in [How well
it works](#how-well-it-works-measured-with-denominators) and in the issue table.
They come from the samples, the engine records and the third-party files, none of
which are included. The harness that drives the engines (`bench/engines.py`,
`bench/oracle.py`, `scripts/pc_effective.py`) is included; the engine binaries are
not, and are identified by sha256 in the packs. Re-measuring needs your own
sample of Compose files and the pinned engine artefacts.

## Quick start

Requires Python 3 and PyYAML (tested with Python 3.13 and PyYAML 6.0). No other
dependency. Run from the repository root:

```
python3 -m composescope check path/to/compose.yml
python3 -m composescope check path/to/compose.yml --podman 1.5.0 --format json
python3 -m composescope check path/to/compose.yml --env TAG=1.2 --profile debug
python3 -s -E -m unittest discover -s tests     # 69 tests (1 skipped without the pinned podman-compose)
```

In GitHub Actions: `uses: NagaYu/composescope-action@v1` (see [its README](https://github.com/NagaYu/composescope-action)).

## Status

- Version 0.5.0 (2026-12-19; 0.4.0 was 2026-12-15). The CLI, the packs above and
  the GitHub Action that bundles them are the product. There is no hosted service.
- Commercial form: the free [GitHub Action](https://github.com/NagaYu/composescope-action) checks every
  Compose file of a repository and can fail CI. A paid CI licence adds a
  pull-request diff (did this pull request add a place where the two tools
  differ?) and organisation-wide scans, with SARIF and JUnit: **US$240 per GitHub
  account for 12 months**, one payment, no automatic renewal, refund within 14
  days. Buy a licence key: <https://buy.polar.sh/polar_cl_Sz2gzxPTYgcEl4IAnysmVV2ucRYoz9StSqVCm2dSrRz>.
  This is a price for testing demand, not a market price: no public price for a
  comparable cross-tool Compose audit has been found to anchor it.
- Known gaps: `deploy.mode: global` replica counts are not modelled; YAML
  `!reset` / `!override` tags make a file *cannot decide*; one 1.3.0 rule
  (`K3.service_env_mount_reject`) also fires on long-syntax binds, where
  podman-compose 1.3.0 accepts the file (one wrong report in the 1.3.0 column
  above); podman-compose 1.0.6, 1.1.0, 1.2.0 and 1.4.x have no pack.
- Docker Compose's own value checks (0.5.0) are emulated from the bundled
  compose-spec schema and from measured conversions; values inside volumes, ports,
  devices, secrets, configs, extends, env_file, label_file, gpus and include are
  checked only for the measured short forms. Misses the fuzz audit found and 0.5.0
  does not fix: a service-level `x-podman` that is not a mapping, interpolation
  errors before `=` (or with no `=`) in list-form `environment` / `labels`
  entries, `secrets: [{}]`, `external` networks given as a mapping, some port
  forms (`[::1]:80:80` with 1.6.0, `08` with 1.3.0), an empty project name from an
  unset variable, a `${X:=d}` mapping key with 1.3.0, and a service without
  `image` left out by a profile that a variable selects.
- Licence: All Rights Reserved ([LICENSE](LICENSE)). The repository is public so
  that it can be read and run for evaluation; it grants no right to copy, modify,
  redistribute or use it in production.
- Third-party file: `composescope/spec/compose-spec.v2.17.0.json` (and the same
  bytes at `spec/compose-spec.v2.17.0.json`, the path the Docker pack names) is the
  Compose Specification schema from compose-go v2.17.0 (`schema/compose-spec.json`),
  Copyright 2020 The Compose Specification Authors, under the Apache License 2.0
  ([composescope/spec/LICENSE](composescope/spec/LICENSE),
  [NOTICE](composescope/spec/NOTICE)). The All Rights Reserved licence above does
  not cover it.
- **Transfer or licensing of the whole project** (code, packs, measurement harness,
  and the private samples and records) is possible. Contact: through
  https://nagayu-portfolio.nagayu.workers.dev/en only.
