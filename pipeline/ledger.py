#!/usr/bin/env python3
"""Patchwork spend ledger: self-accounted from usageMetadata.

Cloud Billing data lags ~24h, so the authoritative in-run spend number is this
ledger, computed from tokens actually returned by every API call at verified
SKU rates. Append-only JSONL locally, mirrored to GCS, loaded into BigQuery.
"""
import json, os, sys, subprocess, datetime

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(R, "out", "ledger.jsonl")
BUCKET = os.environ.get("PW_BUCKET", "gs://patchwork-cve-a1adb1-forge")
THB_PER_USD = 34.5
RATES = {"gemini-2.5-pro":   {"batch": (0.625, 5.00), "ondemand": (1.25, 10.00)},
         "gemini-2.5-flash": {"batch": (0.15,  1.25), "ondemand": (0.30,  2.50)},
         "gemini-2.5-flash-lite": {"batch": (0.05, 0.20), "ondemand": (0.10, 0.40)}}

def cost(model, mode, tin, tout):
    ri, ro = RATES[model][mode]
    usd = (tin*ri + tout*ro)/1e6
    return round(usd, 6), round(usd*THB_PER_USD, 4)

def entries():
    """Return all recorded ledger entries in append order."""
    if not os.path.exists(LEDGER):
        return []
    out = []
    with open(LEDGER, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            out.append(json.loads(line))
    return out

def recorded_rows():
    """Index recorded row counts for crash-window reconciliation.

    Returns ``{"by_attempt": {(stage, shard, attempt_id): rows},
    "by_shard": {(stage, shard): rows}}`` where ``by_shard`` covers legacy
    entries written before ``attempt_id`` was recorded.
    """
    by_attempt = {}
    by_shard = {}
    for d in entries():
        stage = d.get("stage")
        shard = d.get("shard")
        if not stage or not shard:
            continue
        rows = int(d.get("rows", 0) or 0)
        attempt_id = d.get("attempt_id")
        if attempt_id:
            key = (stage, shard, attempt_id)
            by_attempt[key] = by_attempt.get(key, 0) + rows
        else:
            key = (stage, shard)
            by_shard[key] = by_shard.get(key, 0) + rows
    return {"by_attempt": by_attempt, "by_shard": by_shard}

def append(stage, model, shard, mode, tin, tout, rows=0, note="", attempt_id=None):
    if attempt_id:
        for existing in entries():
            if (existing.get("stage") == stage
                    and existing.get("shard") == shard
                    and existing.get("attempt_id") == attempt_id):
                return existing
    usd, thb = cost(model, mode, tin, tout)
    rec = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "stage": stage, "model": model, "shard": shard, "mode": mode,
           "rows": rows, "tokens_in": tin, "tokens_out": tout,
           "usd": usd, "thb": thb, "note": note}
    if attempt_id:
        rec["attempt_id"] = attempt_id
    os.makedirs(os.path.dirname(os.path.abspath(LEDGER)), exist_ok=True)
    with open(LEDGER, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return rec

def totals():
    t = {"calls": 0, "rows": 0, "tokens_in": 0, "tokens_out": 0, "usd": 0.0, "thb": 0.0}
    for d in entries():
        t["calls"] += 1; t["rows"] += d.get("rows", 0)
        t["tokens_in"] += d["tokens_in"]; t["tokens_out"] += d["tokens_out"]
        t["usd"] += d["usd"]; t["thb"] += d["thb"]
    t["usd"] = round(t["usd"], 4); t["thb"] = round(t["thb"], 2)
    return t

def sync():
    """Regenerate spend_todate.json (dashboard input) and mirror ledger to GCS."""
    t = totals()
    spend_path = os.path.join(R, "out", "spend_todate.json")
    os.makedirs(os.path.dirname(spend_path), exist_ok=True)
    tmp_path = spend_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(t, fh, indent=1)
    os.replace(tmp_path, spend_path)
    if os.path.exists(LEDGER):
        cp = subprocess.run(["gcloud","storage","cp",LEDGER,f"{BUCKET}/state/ledger.jsonl"],
                            capture_output=True, text=True, timeout=300)
        if cp.returncode != 0:
            raise RuntimeError(f"gcloud storage cp ledger failed: {cp.stderr[:400]}")
    return t

def seed_from_pilots():
    """One-time: fold day-1 on-demand pilot spend into the ledger."""
    if os.path.exists(LEDGER):
        print("ledger exists; refusing to double-seed"); return totals()
    with open(os.path.join(R, "out", "spend_todate.json"), encoding="utf-8") as fh:
        sp = json.load(fh)
    # day-1 pilots ran on-demand; recorded as a single reconciling entry
    rec = {"ts": "2026-08-30T00:00:00+00:00", "stage": "day1-pilot", "model": "gemini-2.5-pro",
           "shard": "pilot", "mode": "ondemand", "rows": 52,
           "tokens_in": sp["tokens_in"], "tokens_out": sp["tokens_out"],
           "usd": sp["usd"], "thb": sp["thb"], "note": "day-1 on-demand pilots (pro+flash mixed)"}
    os.makedirs(os.path.dirname(os.path.abspath(LEDGER)), exist_ok=True)
    with open(LEDGER, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return totals()

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "seed":
        print(json.dumps(seed_from_pilots(), indent=1))
    else:
        print(json.dumps(sync(), indent=1))
