# Schema matrix (0.5.0, FUZZ-AUDIT C-5)

What Docker Compose 5.8.1 (compose-go v2.17.0) and podman-compose 1.6.0 / 1.5.0 / 1.3.0 do with
one value at one place of an otherwise minimal file. Realised with the pinned engines
(`docker compose config --format json`, the podman-compose recorder); no container was started.

| File | Rows | What |
|---|---|---|
| `matrix.jsonl` | 8,082 | every location of `spec/compose-spec.v2.17.0.json` (`schema_locs.py`; services as `app`, names as `n` / `v` / `s` / `c` / `m`, mapping keys as `kk`, list items as `0`) × 13 value shapes (`probe_matrix.py`), plus the items of the lists of scalars and the top-level keys |
| `cast.jsonl` | 51 | strings at the paths compose-go casts to bool / int / float / uint before the schema step |
| `edge.jsonl` | 84 | durations, sizes, `mem_swappiness`, negative counts, `healthcheck.test`, deploy cpus / pids |
| `unique.jsonl` | 43 | `uniqueItems`: where repeated items are rejected |
| `refdef.jsonl` | 36 | top-level volumes / networks / secrets / configs that are not mappings, used by a service |
| `ports.jsonl` | 47 | the short port syntax |

Shapes: `int0` `0`, `int1` `1`, `float` `1.5`, `bool_f` `false`, `bool_t` `true`, `null` `~`,
`str` `zz`, `str_empty` `""`, `list_empty` `[]`, `list_str` `[zz]`, `map_empty` `{}`, `map` `{zz: zz}`,
`date1` `2001-1-2` (a timestamp for go-yaml, a string for PyYAML).

Columns: `docker` is `ok` or `reject:<message>`; `p<release>` is `ok`, `reject:<error>` (podman-compose
fails to load the file) or `svcerr:<error>` (it loads the file and fails to build a container).

`bench/build_schema_table.py` turns `matrix.jsonl` into `composescope/schema_table.json`
(deterministic). `dprobe.py <spec.json> <out.jsonl> --podman` realises a list of `[label, yaml]`.

Limits: one value at a time in a minimal file. A row where an engine fails because of the minimal
file around the value (a long-syntax volume without `type`, a missing mount target, an undefined
reference) is kept out of the table (see the patterns in `bench/build_schema_table.py`).
