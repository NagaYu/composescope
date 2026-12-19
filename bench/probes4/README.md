# Probe set 4 (0.5.0: the fixes of FUZZ-AUDIT.md)

Minimal compose files behind the rules and changes of detector 0.5.0, realised with the pinned
engines (Docker Compose 5.8.1, podman-compose 1.6.0 / 1.5.0 / 1.3.0 via `bench/engines.py`; no
container is started). `python3 bench/run_probes4.py [group ...]` writes `<group>/observed.jsonl`:
what each engine did (`ok`, the Docker error, `reject:` / `svcerr:` for podman-compose), the service
Docker realised, ComposeScope's verdict and rules per pack, and ComposeScope's node depth.

| Group | Files | For |
|---|---|---|
| `alias_cycle` | 1 | A-1: an alias that contains itself |
| `crash` | 3 | A-3, A-4 (non-scalar `container_name` / `name`), the 20th crash (`"\U00110000"`) |
| `depth` | 21 | A-2, `V13.podman_nesting_depth`: block / flow / in-service nesting around node depth 330 |
| `numbers` | 10 | A-5, B-1, C-2: `.inf`, overflowing floats, `-0` |
| `dupkey_alias` | 4 | B-2, `V19.name_key_twice`: keys repeated through aliases |
| `keys` | 290 | B-3, C-4, `V17.non_string_key`, `K1.mapping_key`: typed keys (int, bool, null, float, `-0`, dates, sexagesimal) at every kind of mapping |
| `key_interp_error` | 3 | C-1, C-7, `V12.mapping_key_interpolation_reject` |
| `timestamps` | 16 | C-3: one-digit dates, impossible dates, timestamps at string places |
| `command`, `entrypoint` | 11, 10 | C-4: typed scalar `command` / `entrypoint` (`K1.scalar_command`) |
| `name` | 14 | C-4: typed `name:` (`K8.project_name`, podman rejects) |
| `volume_items`, `volumes` | 7, 11 | C-4, C-9: typed volume items, relative targets (`K18.anonymous_volume`) |
| `x_podman` | 8 | C-4, `V14.x_podman_type` |
| `empty` | 18 | C-6, `V15.empty_file` |
| `escapes` | 10 | C-10, `V16.yaml_unicode_escape` |
| `networks` | 6 | C-8: `networks: []` / `{}` |
| `replicas` | 15 | C-11: `replicas` written in other bases, with and without a mode |
| `schema` | - | C-5, `V18.schema_value`: the location × value matrix (own README) |

Paths in the recorded errors are replaced by `F`. The files are inputs made for this audit; none
comes from a third-party repository.
