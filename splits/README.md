# Pinned split assignments

`v1.0.csv` is the published v1.0 `split` for all 16,597 rows (15,107 `train` / 1,490 `eval`).
`pipeline/make_split.py` reads it so that scores stay comparable between releases.

CVEs sharing a patch, fix commit or alias form a lineage group. Each group is assigned as follows:

1. All previously released rows are on one side: the whole group takes that side.
2. Previously released rows are on both sides: the whole group goes to `train`.
3. No row was released before: the group is assigned by hash.

A row released in `train` therefore never moves to `eval`. On the v1.0 rows, this moves 19 rows from
`eval` to `train` and leaves 15,126 `train` / 1,471 `eval`. v1.0 records only the first fix commit of
each row, so overlaps in later commits may move more rows once `patch_commits` is available.

Pins apply to `split` only, not to `split_project` or `split_temporal`.

## Releasing

Each run writes `out/split_pins.csv`: this build's assignments plus any earlier pins missing from it.
When a release is published, commit that file as `splits/<version>.csv` and update the default
`PINS_PATH` in `pipeline/make_split.py`. Set `PW_SPLIT_PINS` to use another file. A missing or
invalid file stops the run.
