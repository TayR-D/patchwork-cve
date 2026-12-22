#!/usr/bin/env python3
"""Plan Pass A/B shards over the rows that actually have patches.

Shards are stratified by ecosystem and commit-count so that any single shard is a
representative sample -- this matters because cost and quality are re-measured
from whichever shard lands first, and a skewed shard would mis-tune the governor.
"""
import argparse, json, os, sys, collections, hashlib

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "pipeline"))
import batch, fetch_patches
SHARD_ROWS = int(os.environ.get("PW_SHARD_ROWS", "1300"))
STAGE_CONFIG = {
    "pass_a": {"prefix": "a", "model": "gemini-2.5-pro", "thinking": 1024},
    "pass_b": {"prefix": "b", "model": "gemini-2.5-flash", "thinking": 1024},
}

def eligible():
    rows = {}
    with open(os.path.join(R, "out", "candidates.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            rows[row["cve"]] = row
    status_path = os.path.join(R, "out", "fetch_status.jsonl")
    statuses = fetch_patches.load_latest_status(status_path)
    out = []
    for cve in sorted(rows):
        row = rows[cve]
        if batch.verified_patch_path(row, statuses):
            out.append(row)
    return out

def plan_shards(rows, stages=("pass_a", "pass_b"), shard_rows=SHARD_ROWS):
    """Build stratified Pass A and/or Pass B shard plans sharing identical row groups."""
    for stage in stages:
        if stage not in STAGE_CONFIG:
            raise ValueError(f"unsupported stage: {stage}")
    buckets = collections.defaultdict(list)
    for r in rows:
        buckets[(r["ecosystem"], r["n_commits"] > 1)].append(r["cve"])
    for k in buckets:
        buckets[k].sort(key=lambda c: hashlib.md5(c.encode()).hexdigest())  # stable shuffle
    order = []
    keys = sorted(buckets, key=lambda k: (-len(buckets[k]), k))
    idx = {k: 0 for k in keys}
    while True:
        added = False
        for k in keys:
            if idx[k] < len(buckets[k]):
                order.append(buckets[k][idx[k]]); idx[k] += 1; added = True
        if not added: break
    n_shards = (len(order) + shard_rows - 1) // shard_rows if order else 0
    assign, shards = {}, []
    for stage in stages:
        cfg = STAGE_CONFIG[stage]
        for i in range(n_shards):
            chunk = order[i * shard_rows:(i + 1) * shard_rows]
            sid = f"{cfg['prefix']}{i + 1:02d}"
            if stage == "pass_a":
                for c in chunk:
                    assign[c] = sid
            elif not assign:
                for c in chunk:
                    assign[c] = f"a{i + 1:02d}"
            shards.append({
                "id": sid, "stage": stage, "rows": len(chunk), "status": "pending",
                "job": None, "model": cfg["model"], "thinking": cfg["thinking"],
            })
    return {"corpus": len(order), "shard_rows": shard_rows, "shards": shards, "measured": {}}, assign, n_shards

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--stages",
        default="pass_a,pass_b",
        help="comma-separated stages to plan (default: pass_a,pass_b)",
    )
    args = parser.parse_args([] if argv is None and __name__ != "__main__" else argv)
    stages = tuple(s.strip() for s in args.stages.split(",") if s.strip())
    os.makedirs(os.path.join(R, "state"), exist_ok=True)
    os.makedirs(os.path.join(R, "out"), exist_ok=True)
    rows = eligible()
    st, assign, n_shards = plan_shards(rows, stages=stages, shard_rows=SHARD_ROWS)
    state_path = os.path.join(R, "state", "shards.json")
    assign_path = os.path.join(R, "out", "shard_assign.json")
    with open(state_path, "w", encoding="utf-8") as state_file:
        json.dump(st, state_file, indent=1)
    with open(assign_path, "w", encoding="utf-8") as assignment_file:
        json.dump(assign, assignment_file)
    print(f"eligible rows : {st['corpus']:,}")
    print(f"shards        : {len(st['shards'])} ({n_shards} per stage x ~{SHARD_ROWS}; stages={','.join(stages)})")
    print(f"multi-commit  : {sum(1 for r in rows if r['n_commits']>1):,}")
    ec = collections.Counter(r["ecosystem"] for r in rows)
    print("ecosystems    :", dict(ec.most_common(6)))

if __name__ == "__main__":
    main()
