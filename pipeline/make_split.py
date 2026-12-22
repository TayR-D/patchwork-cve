#!/usr/bin/env python3
"""Add lineage-aware, leakage-verified benchmark splits to dataset_final.

Grouping only by aggregate ``patch_sha256`` misses partial commit overlap
(for example, one CVE containing commit ``[A]`` and another containing
``[A, B]``) and shared CVE/OSV aliases.  This module builds connected components
over:

  - ``patch_sha256``
  - every constituent fix commit ``(repo_owner, repo_name, sha)`` (case-folded)
  - ``osv_id`` and every CVE alias in ``all_cves``

It produces three deterministic split columns:

  - ``split``: commit/patch/alias-disjoint (0% patch or commit overlap)
  - ``split_project``: additionally groups by case-folded repository and
    ``(ecosystem, package)`` (0% repo, package, or commit overlap)
  - ``split_temporal``: component-aligned temporal holdout (``eval`` when the
    component's latest year is >= ``PW_TEMPORAL_EVAL_YEAR``, default 2026)

``split`` is stable across releases: a component containing any row from the
pinned previous release (``PW_SPLIT_PINS``, default ``splits/v1.0.csv``) keeps
that row's side. If its pinned rows disagree, the component goes to ``train``,
so a row released in ``train`` never enters ``eval``. Only components with no
pinned row are hashed. See ``splits/README.md`` for the release procedure.

Re-running on an already-split table is idempotent, and any detected leakage
raises RuntimeError (non-zero exit).
"""
import collections
import csv
import hashlib
import json
import os
import re
import subprocess
import sys

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "pipeline"))
import batch

P = batch.PROJECT
PROJECT_ID_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
EVAL_PCT = int(os.environ.get("PW_EVAL_PCT", "9"))
TEMPORAL_EVAL_YEAR = int(os.environ.get("PW_TEMPORAL_EVAL_YEAR", "2026"))
PINS_PATH = os.environ.get("PW_SPLIT_PINS", os.path.join(R, "splits", "v1.0.csv"))
PIN_FIELDS = ["cve", "split"]
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
SPLIT_COLUMNS = (
    "dup_group_size",
    "lineage_group_size",
    "split",
    "split_project",
    "split_temporal",
)
SPLIT_SCHEMA = [
    {"name": "cve", "type": "STRING", "mode": "REQUIRED"},
    {"name": "dup_group_size", "type": "INTEGER", "mode": "REQUIRED"},
    {"name": "lineage_group_size", "type": "INTEGER", "mode": "REQUIRED"},
    {"name": "split", "type": "STRING", "mode": "REQUIRED"},
    {"name": "split_project", "type": "STRING", "mode": "REQUIRED"},
    {"name": "split_temporal", "type": "STRING", "mode": "REQUIRED"},
]


class _UnionFind:
    def __init__(self, items):
        self.parent = {item: item for item in items}

    def find(self, x):
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            nxt = self.parent[x]
            self.parent[x] = root
            x = nxt
        return root

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _commit_keys(row):
    keys = set()
    owner = str(row.get("repo_owner") or "").casefold()
    repo = str(row.get("repo_name") or "").casefold()
    sha = str(row.get("fix_sha") or "").casefold()
    if owner and repo and sha:
        keys.add(("commit", owner, repo, sha))
    raw_commits = row.get("patch_commits")
    if isinstance(raw_commits, str) and raw_commits.strip():
        try:
            raw_commits = json.loads(raw_commits)
        except json.JSONDecodeError:
            raw_commits = []
    for commit in (raw_commits or []):
        if not isinstance(commit, dict):
            continue
        co = str(commit.get("owner") or "").casefold()
        cr = str(commit.get("repo") or "").casefold()
        cs = str(commit.get("sha") or "").casefold()
        if co and cr and cs:
            keys.add(("commit", co, cr, cs))
    for commit in (row.get("commits") or []):
        if not isinstance(commit, dict):
            continue
        co = str(commit.get("owner") or "").casefold()
        cr = str(commit.get("repo") or "").casefold()
        cs = str(commit.get("sha") or "").casefold()
        if co and cr and cs:
            keys.add(("commit", co, cr, cs))
    return keys


def _lineage_keys(row):
    keys = set(_commit_keys(row))
    if row.get("patch_sha256"):
        keys.add(("patch", str(row["patch_sha256"])))
    if row.get("osv_id"):
        keys.add(("osv", str(row["osv_id"])))
    if row.get("cve"):
        keys.add(("cve", str(row["cve"])))
    for alias in (row.get("all_cves") or []):
        if alias:
            keys.add(("cve", str(alias)))
    return keys


def _project_keys(row):
    keys = _lineage_keys(row)
    owner = str(row.get("repo_owner") or "").casefold()
    repo = str(row.get("repo_name") or "").casefold()
    if owner and repo:
        keys.add(("repo", owner, repo))
    eco = str(row.get("ecosystem") or "")
    for pkg in (row.get("packages") or []):
        if pkg:
            keys.add(("pkg", eco, str(pkg)))
    return keys


def _row_year(row):
    pub = str(row.get("published") or "")
    if len(pub) >= 4 and pub[:4].isdigit():
        return int(pub[:4])
    cve = str(row.get("cve") or "")
    parts = cve.split("-")
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return 0


def _bucket(component_id, eval_pct, salt):
    digest = hashlib.sha256(f"{salt}\0{component_id}".encode("utf-8")).hexdigest()
    return "eval" if (int(digest, 16) % 100) < eval_pct else "train"


def _components(rows, key_fn):
    cves = [row["cve"] for row in rows]
    uf = _UnionFind(cves)
    owners_by_key = {}
    for row in rows:
        cve = row["cve"]
        for key in key_fn(row):
            prev = owners_by_key.get(key)
            if prev is None:
                owners_by_key[key] = cve
            else:
                uf.union(prev, cve)
    groups = collections.defaultdict(list)
    for cve in cves:
        groups[uf.find(cve)].append(cve)
    return {root: sorted(members) for root, members in groups.items()}, uf


def load_pins(path=PINS_PATH):
    """Load released ``{cve: split}`` assignments, rejecting missing or bad input."""
    pins = {}
    with open(path, encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames != PIN_FIELDS:
            raise ValueError(f"split pins must have columns {PIN_FIELDS}: {path}")
        for row in reader:
            cve, side = row["cve"], row["split"]
            if (CVE_RE.fullmatch(cve or "") is None or side not in ("train", "eval")
                    or cve in pins):
                raise ValueError(f"invalid or duplicate split pin: {cve!r}={side!r}")
            pins[cve] = side
    if not pins:
        raise ValueError(f"split pins file is empty: {path}")
    return pins


def write_pins(path, pins, assignments):
    """Write pins for the next release, retaining rows absent from this build."""
    merged = {**pins, **{a["cve"]: a["split"] for a in assignments}}
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(PIN_FIELDS)
        writer.writerows(sorted(merged.items()))


def _pinned_side(member_rows, pins):
    """Return a component's released side, or None if none of it was released."""
    cves = {cve for row in member_rows
            for cve in (row["cve"], *(row.get("all_cves") or []))}
    sides = {pins[cve] for cve in cves if cve in pins}
    if not sides:
        return None
    return "eval" if sides == {"eval"} else "train"


def assign_splits(rows, eval_pct=EVAL_PCT, temporal_eval_year=TEMPORAL_EVAL_YEAR,
                  pins=None):
    """Deterministically assign lineage-, project-, and time-disjoint splits.

    ``pins`` maps previously released CVEs to their side and applies to ``split``.
    """
    pins = pins or {}
    if not 0 <= eval_pct <= 100:
        raise ValueError(f"eval_pct must be within [0, 100], got {eval_pct}")
    by_cve = {}
    for row in rows:
        cve = row.get("cve")
        if not cve or cve in by_cve:
            raise ValueError(f"missing or duplicate CVE in split input: {cve!r}")
        by_cve[cve] = row

    ordered_rows = [by_cve[cve] for cve in sorted(by_cve)]
    patch_counts = collections.Counter(
        row.get("patch_sha256") for row in ordered_rows if row.get("patch_sha256")
    )

    lineage_groups, lineage_uf = _components(ordered_rows, _lineage_keys)
    project_groups, project_uf = _components(ordered_rows, _project_keys)

    lineage_split = {}
    temporal_split = {}
    for root, members in lineage_groups.items():
        comp_id = "|".join(members)
        lineage_split[root] = (
            _pinned_side([by_cve[c] for c in members], pins)
            or _bucket(comp_id, eval_pct, "lineage-v1")
        )
        max_year = max(_row_year(by_cve[c]) for c in members)
        temporal_split[root] = "eval" if max_year >= temporal_eval_year else "train"

    project_split = {}
    for root, members in project_groups.items():
        comp_id = "|".join(members)
        project_split[root] = _bucket(comp_id, eval_pct, "project-v1")

    assignments = []
    for row in ordered_rows:
        cve = row["cve"]
        lroot = lineage_uf.find(cve)
        proot = project_uf.find(cve)
        patch_hash = row.get("patch_sha256")
        assignments.append({
            "cve": cve,
            "dup_group_size": patch_counts[patch_hash] if patch_hash else 1,
            "lineage_group_size": len(lineage_groups[lroot]),
            "split": lineage_split[lroot],
            "split_project": project_split[proot],
            "split_temporal": temporal_split[lroot],
        })
    return assignments


def verify_no_leakage(assignments, rows):
    """Verify zero cross-split leakage across patches, commits, aliases, and projects."""
    split_by_cve = {a["cve"]: a for a in assignments}
    checks = {
        "patch_sha256": collections.defaultdict(set),
        "commit": collections.defaultdict(set),
        "alias_or_osv": collections.defaultdict(set),
        "project_repo": collections.defaultdict(set),
        "project_package": collections.defaultdict(set),
        "temporal_commit": collections.defaultdict(set),
    }
    for row in rows:
        cve = row["cve"]
        a = split_by_cve[cve]
        sp = a["split"]
        sp_proj = a["split_project"]
        sp_temp = a["split_temporal"]
        if row.get("patch_sha256"):
            checks["patch_sha256"][row["patch_sha256"]].add(sp)
        for ckey in _commit_keys(row):
            checks["commit"][ckey].add(sp)
            checks["temporal_commit"][ckey].add(sp_temp)
        if row.get("osv_id"):
            checks["alias_or_osv"][("osv", row["osv_id"])].add(sp)
        for alias in (row.get("all_cves") or []):
            checks["alias_or_osv"][("cve", alias)].add(sp)
        owner = str(row.get("repo_owner") or "").casefold()
        repo = str(row.get("repo_name") or "").casefold()
        if owner and repo:
            checks["project_repo"][(owner, repo)].add(sp_proj)
        eco = str(row.get("ecosystem") or "")
        for pkg in (row.get("packages") or []):
            if pkg:
                checks["project_package"][(eco, str(pkg))].add(sp_proj)

    leaks = {
        name: sum(1 for sides in mapping.values() if len(sides) > 1)
        for name, mapping in checks.items()
    }
    failures = {name: count for name, count in leaks.items() if count > 0}
    if failures:
        raise RuntimeError(f"split leakage check failed: {failures}")
    return leaks


def build_join_sql(project, existing_columns):
    """Build idempotent SQL that replaces any prior split columns cleanly."""
    if not isinstance(project, str) or PROJECT_ID_RE.fullmatch(project) is None:
        raise ValueError(f"invalid GCP project id: {project!r}")
    drop = [col for col in SPLIT_COLUMNS if col in set(existing_columns)]
    select_base = f"b.* EXCEPT ({', '.join(drop)})" if drop else "b.*"
    return f"""
CREATE OR REPLACE TABLE `{project}.patchwork.dataset_final` AS
SELECT {select_base},
       s.dup_group_size,
       s.lineage_group_size,
       s.split,
       s.split_project,
       s.split_temporal
FROM `{project}.patchwork.dataset_final` AS b
JOIN `{project}.patchwork.dataset_splits` AS s USING (cve)
""".strip()


def bq(*a, timeout=1800):
    if not isinstance(P, str) or PROJECT_ID_RE.fullmatch(P) is None:
        raise ValueError(f"invalid GCP project id: {P!r}")
    cp = subprocess.run(["bq", "--project_id=" + P, *a], capture_output=True, text=True, timeout=timeout)
    if cp.returncode != 0:
        raise RuntimeError(((cp.stderr or "") + (cp.stdout or ""))[:500])
    return cp.stdout


def _load_candidate_aliases():
    path = os.path.join(R, "out", "candidates.jsonl")
    aliases = {}
    if not os.path.exists(path):
        return aliases
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("cve") and row.get("all_cves"):
                aliases[row["cve"]] = row["all_cves"]
    return aliases


def main():
    pins = load_pins()
    schema_rows = json.loads(bq(
        "query", "--use_legacy_sql=false", "--format=json",
        f"SELECT column_name FROM `{P}.patchwork.INFORMATION_SCHEMA.COLUMNS` "
        f"WHERE table_name = 'dataset_final'",
    ))
    existing_cols = [r["column_name"] for r in schema_rows]
    has_patch_commits = "patch_commits" in set(existing_cols)
    select_commits = ", patch_commits" if has_patch_commits else ""
    rows = json.loads(bq(
        "query", "--use_legacy_sql=false", "--format=json", "--max_rows=1000000",
        f"SELECT cve, osv_id, ecosystem, packages, published, "
        f"repo_owner, repo_name, fix_sha, patch_sha256{select_commits} "
        f"FROM `{P}.patchwork.dataset_final`",
    ))
    aliases = _load_candidate_aliases()
    for row in rows:
        if row["cve"] in aliases:
            row["all_cves"] = aliases[row["cve"]]

    assignments = assign_splits(rows, pins=pins)
    verify_no_leakage(assignments, rows)

    out_dir = os.path.join(R, "out")
    os.makedirs(out_dir, exist_ok=True)
    splits_path = os.path.join(out_dir, "_dataset_splits.jsonl")
    schema_path = os.path.join(out_dir, "_dataset_splits_schema.json")
    with open(splits_path, "w", encoding="utf-8") as fh:
        for item in assignments:
            fh.write(json.dumps(item) + "\n")
    with open(schema_path, "w", encoding="utf-8") as fh:
        json.dump(SPLIT_SCHEMA, fh)

    bq("load", "--source_format=NEWLINE_DELIMITED_JSON",
       f"--schema={schema_path}", "--replace=true",
       "patchwork.dataset_splits", splits_path)
    bq("query", "--use_legacy_sql=false", "--nouse_cache",
       build_join_sql(P, existing_cols))

    pins_path = os.path.join(out_dir, "split_pins.csv")
    write_pins(pins_path, pins, assignments)
    moved = sum(1 for a in assignments if pins.get(a["cve"], a["split"]) != a["split"])
    print(f"  {moved:,} previously released rows changed side; next-release pins: {pins_path}")
    for col in ("split", "split_project", "split_temporal"):
        counts = collections.Counter(item[col] for item in assignments)
        print(f"  {col:<15} train={counts['train']:,}  eval={counts['eval']:,}")
    print("  LEAKAGE CHECK: 0 patch, commit, alias, or project leaks across splits OK")
    return assignments


if __name__ == "__main__":
    main()
