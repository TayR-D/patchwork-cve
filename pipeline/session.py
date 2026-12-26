#!/usr/bin/env python3
"""Patchwork session driver -- the daily runbook, in one command.

  python3 pipeline/session.py status     what is in flight / done / pending
  python3 pipeline/session.py submit N   build+submit up to N shards (governor-gated; no-op on block)
  python3 pipeline/session.py harvest    collect finished jobs -> BQ + ledger
  python3 pipeline/session.py run        harvest completed jobs, then governor-gated submit up to MAX_INFLIGHT

State lives in state/shards.json, mirrored to GCS after every transition, so a
session that dies mid-run resumes rather than restarts.
"""
import json, os, sys, subprocess, datetime
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "pipeline"))
import batch, ledger, governor

STATE = os.path.join(R, "state", "shards.json")
ASSIGN = os.path.join(R, "out", "shard_assign.json")
PASS_SCHEMA = os.path.join(R, "schema", "bq_pass.json")
# Measured 2026-08-31: Pro and Flash draw from SEPARATE batch throughput pools --
# running Pass B alongside Pass A left Pro at +11.9 rows/min (unchanged). So each
# stage gets its own in-flight budget rather than sharing one.
# Legacy name: this caps new submissions per `run`; stage caps below bound live jobs.
MAX_INFLIGHT = int(os.environ.get("PW_MAX_INFLIGHT", "3"))
INFLIGHT_BY_STAGE = {"pass_a": int(os.environ.get("PW_INFLIGHT_A", "4")),
                     "pass_b": int(os.environ.get("PW_INFLIGHT_B", "6")),
                     "pass_c": int(os.environ.get("PW_INFLIGHT_C", "4"))}
# Retry shards allowed after the original attempt, so a row or job that always
# fails cannot be resubmitted forever.
MAX_RETRIES = int(os.environ.get("PW_MAX_RETRIES", "2"))
BUCKET = batch.BUCKET

def load():
    with open(STATE, encoding="utf-8") as fh:
        return json.load(fh)

def save(st):
    os.makedirs(os.path.dirname(os.path.abspath(STATE)), exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh, indent=1)
    os.replace(tmp, STATE)
    cp = subprocess.run(["gcloud","storage","cp",STATE,f"{BUCKET}/state/shards.json"],
                        capture_output=True, text=True, timeout=300)
    if cp.returncode != 0:
        raise RuntimeError(f"gcloud storage cp state failed: {cp.stderr[:400]}")

def _record_ledger(stage, model, shard_id, cost, rows, attempt_id=None):
    import inspect
    kwargs = {"rows": rows}
    if "attempt_id" in inspect.signature(ledger.append).parameters:
        kwargs["attempt_id"] = attempt_id
    return ledger.append(
        stage, model, shard_id, "batch",
        cost["tokens_in"], cost["tokens_out"], **kwargs,
    )

def _retry_limit_reached(st, parent, cves):
    """Record ``cves`` on ``parent`` and return True once its retries are used up."""
    by_id = {sh["id"]: sh for sh in st.get("shards", [])}
    used, ancestor = 0, parent
    while ancestor and ancestor.get("retry_of"):
        used += 1
        ancestor = by_id.get(ancestor["retry_of"])
    if used < MAX_RETRIES:
        return False
    parent["retry_exhausted_cves"] = list(cves)
    print(f"    {parent['id']}: retry limit ({MAX_RETRIES}) reached; "
          f"{len(cves)} rows will not be retried")
    return True

def _enqueue_retry_shard(st, parent, missing_cves):
    """Materialize missing CVEs from a failed/partial shard as a pending retry shard."""
    if not missing_cves:
        return None
    existing_ids = {sh["id"] for sh in st.get("shards", [])}
    parent_attempt = parent.get("attempt_id")
    for sh in st.get("shards", []):
        if (sh.get("retry_of") == parent["id"]
                and sh.get("retry_of_attempt") == parent_attempt):
            return None
    if _retry_limit_reached(st, parent, missing_cves):
        return None
    base = parent["id"].split("_r")[0]
    suffix = 1
    while f"{base}_r{suffix}" in existing_ids:
        suffix += 1
    retry_shard = {
        "id": f"{base}_r{suffix}",
        "stage": parent["stage"],
        "rows": len(missing_cves),
        "status": "pending",
        "job": None,
        "model": parent["model"],
        "thinking": parent["thinking"],
        "retry_cves": list(missing_cves),
        "retry_of": parent["id"],
        "retry_of_attempt": parent_attempt,
    }
    st["shards"].append(retry_shard)
    return retry_shard

def rows_for(shard_id):
    st = load()
    sh = next((s for s in st["shards"] if s["id"] == shard_id), None)
    if sh and sh.get("retry_cves") is not None:
        want = set(sh["retry_cves"])
    else:
        with open(ASSIGN, encoding="utf-8") as fh:
            assign = json.load(fh)
        src = shard_id
        if shard_id.startswith("b"):      # pass_b mirrors the pass_a shard of the same number
            src = "a" + shard_id[1:]
        want = {c for c, s in assign.items() if s == src and not c.startswith("_b:")}
    out = []
    with open(os.path.join(R, "out", "candidates.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            if row["cve"] in want:
                out.append(row)
    return out

def bq_load(table, recs):
    """Load harvested rows into BigQuery (newline JSON, explicit schema)."""
    if not recs: return
    batch.validate_project(batch.PROJECT)
    tmp = os.path.join(R, "out", f"_bq_{table}.jsonl")
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as fh:
        for r in recs:
            # NOTE: a failed analysis serialises to the STRING "null", not SQL NULL.
            # Kept deliberately: 24 shards load into these tables and a mid-run schema
            # change would drift. Detection happens at export via analysis != 'null'.
            fh.write(json.dumps({**r, "analysis": json.dumps(r.get("analysis"))}) + "\n")
    cp = subprocess.run(["bq","--project_id="+batch.PROJECT,"load","--source_format=NEWLINE_DELIMITED_JSON",
                         "--schema="+PASS_SCHEMA,"--replace=false",
                         "--schema_update_option=ALLOW_FIELD_ADDITION",
                         f"patchwork.{table}",tmp],
                        capture_output=True, text=True, timeout=900)
    if cp.returncode != 0:
        raise RuntimeError(f"bq load {table} failed: {cp.stderr[:500]}")
    print(f"  bq: loaded {len(recs)} rows -> patchwork.{table}")

def reconcile_submitting(st):
    """Resolve shards left in ``submitting`` by a crash around ``batch.submit``.

    If Vertex accepted the job for the reserved attempt id, attach it and mark
    ``submitted`` so we neither orphan nor duplicate paid work. If no job exists
    for that displayName, revert the shard to ``pending``. If lookup fails, leave
    the shard ``submitting`` (failing closed so it still counts toward in-flight).
    """
    changed = False
    for s in st.get("shards", []):
        if s.get("status") != "submitting":
            continue
        attempt_id = s.get("attempt_id")
        if not attempt_id:
            s["status"] = "pending"
            s.pop("built", None); s.pop("missing", None)
            save(st)
            changed = True
            continue
        try:
            name = batch.display_name(s["id"], attempt_id)
            job = batch.find_job(name)
        except Exception as e:
            print(f"  {s['id']}: reconcile submitting failed {type(e).__name__}: {str(e)[:150]}")
            continue
        if job and job.get("name"):
            s["status"] = "submitted"
            s["job"] = job["name"]
            s["submitted_at"] = (
                job.get("createTime")
                or datetime.datetime.now(datetime.timezone.utc).isoformat()
            )
            print(f"  {s['id']}: recovered submitted job={job['name'].split('/')[-1]}")
        else:
            s["status"] = "pending"
            s.pop("attempt_id", None); s.pop("built", None); s.pop("missing", None)
            print(f"  {s['id']}: no Vertex job found for reserved attempt; reverted to pending")
        save(st)
        changed = True
    return changed

def cmd_status():
    st = load()
    byst = {}
    for s in st["shards"]: byst.setdefault(s["status"], []).append(s["id"])
    print(f"corpus {st['corpus']:,} in {len(st['shards'])} shards")
    for k in ("pending","built","submitting","submitted","harvested","empty","failed"):
        if k in byst: print(f"  {k:<10} {len(byst[k]):>3}  {' '.join(byst[k][:14])}")
    exhausted = [s for s in st["shards"] if s.get("retry_exhausted_cves")]
    if exhausted:
        n_rows = sum(len(s["retry_exhausted_cves"]) for s in exhausted)
        print(f"  retry limit reached for {n_rows} rows: "
              f"{' '.join(s['id'] for s in exhausted)}")
    print(f"\nledger: {json.dumps(ledger.totals())}")

def cmd_harvest():
    st = load(); changed = False
    if any(s.get("status") == "submitting" for s in st.get("shards", [])):
        reconcile_submitting(st)
    for s in list(st["shards"]):
        if s["status"] != "submitted" or not s.get("job"): continue
        try: j = batch.get_job(s["job"])
        except Exception as e:
            print(f"  {s['id']}: poll failed {str(e)[:150]}"); continue
        state = j.get("state")
        if state == "JOB_STATE_SUCCEEDED":
            attempt_id = s.get("attempt_id")
            if not attempt_id:
                print(f"  {s['id']}: harvest skipped (missing attempt_id)")
                continue
            try:
                recs, errs, cost = batch.harvest(
                    s["id"], s["model"], attempt_id
                )
            except Exception as e:
                print(f"  {s['id']}: harvest failed {type(e).__name__}: {str(e)[:200]}")
                continue
            ok = sum(1 for r in recs if r.get("analysis"))
            print(f"  {s['id']}: SUCCEEDED {len(recs)} recs ({ok} parsed), {len(errs)} errs, THB {cost['thb']}")
            bq_load(s["stage"], recs)
            _record_ledger(s["stage"], s["model"], s["id"], cost, len(recs), attempt_id)
            s["status"] = "harvested"; s["harvested"] = len(recs); s["parsed"] = ok
            s["thb"] = cost["thb"]; s["errors"] = len(errs)
            err_cves = sorted({e["cve"] for e in errs if e.get("cve")})
            if err_cves:
                s["error_cves"] = err_cves
                retry_sh = _enqueue_retry_shard(st, s, err_cves)
                if retry_sh:
                    print(f"    {len(err_cves)} row errors -> queued retry shard {retry_sh['id']}")
            # re-measure per-row cost for the governor
            if len(recs):
                st.setdefault("measured", {})[s["stage"]] = round(cost["thb"]/len(recs), 4)
            save(st)
            changed = True
        elif state in ("JOB_STATE_FAILED","JOB_STATE_CANCELLED","JOB_STATE_EXPIRED"):
            err = json.dumps(j.get("error",{}))[:200]
            print(f"  {s['id']}: {state} -- {err}")
            # Vertex batch writes predictions incrementally, so a job that hit the
            # 24h wall (or was cancelled) usually still has real output in GCS.
            # Salvage it -- the alternative is silently discarding paid-for work.
            try:
                attempt_id = s.get("attempt_id")
                recs, errs, cost = batch.harvest(
                    s["id"], s["model"], attempt_id, allow_partial=True
                )
                ok = sum(1 for r in recs if r.get("analysis"))
                if recs:
                    bq_load(s["stage"], recs)
                    _record_ledger(s["stage"], s["model"], s["id"], cost, len(recs), attempt_id)
                    print(f"    salvaged {len(recs)} rows ({ok} parsed), THB {cost['thb']}")
                done_cves = {r["cve"] for r in recs if r.get("cve")}
                shard_rows = rows_for(s["id"])
                all_cves = {r["cve"] for r in shard_rows}
                missing = sorted(all_cves - done_cves)
                s["salvaged"] = len(recs); s["salvaged_thb"] = cost["thb"] if recs else 0
                s["missing_cves"] = missing
                retry_sh = _enqueue_retry_shard(st, s, missing)
                if retry_sh:
                    print(f"    missing {len(missing)} rows -> queued retry shard {retry_sh['id']}")
                else:
                    print(f"    missing {len(missing)} rows")
            except Exception as e:
                # Paid output may still exist, so neither drop these rows nor pay to
                # rerun them: leave the job submitted and salvage again next time.
                print(f"    salvage failed, will try again next harvest: "
                      f"{type(e).__name__} {str(e)[:150]}")
                continue
            s["status"] = "failed"; s["job_state"] = state
            save(st)
            changed = True
        else:
            print(f"  {s['id']}: {state}")
    if changed: ledger.sync()
    return st

def cmd_submit(n=1):
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ValueError("submission limit must be a non-negative integer")
    if n == 0:
        print("submission limit is 0; nothing to submit")
        return True

    st = load()
    if any(s.get("status") == "submitting" for s in st.get("shards", [])):
        reconcile_submitting(st)
    gov = governor.project(st, st["corpus"])
    action, notes = governor.decide(gov)
    # Fail closed: CUT describes changes an operator must apply before spending.
    # Treating it as advisory would submit the uncut workload that exceeded target.
    if action not in ("PROCEED", "STRETCH"):
        print(f"GOVERNOR {action}: submission blocked")
        for note in notes:
            print("  " + note)
        return False
    print(f"governor: {action} (projected THB {gov['projected_total_thb']})")
    submitted = 0
    for stage, cap in INFLIGHT_BY_STAGE.items():
        infl = sum(1 for s in st["shards"]
                   if s["status"] in ("submitting", "submitted") and s["stage"] == stage)
        free = max(0, cap - infl)
        pend = [s for s in st["shards"] if s["status"] == "pending" and s["stage"] == stage]
        if pend and free == 0:
            print(f"  {stage}: no slots ({infl}/{cap} in flight)")
        for s in pend:
            if submitted == n or free == 0:
                break
            rows = rows_for(s["id"])
            _, kept, missing, attempt_id = batch.build(
                rows, s["id"], s["model"], s["thinking"]
            )
            if kept == 0:
                s["status"] = "empty"
                s["built"] = 0
                s["missing"] = missing
                print(f"  {s['id']}: no rows with patches, marking empty")
                save(st)
                continue
            # Reserve the attempt durably BEFORE submitting to Vertex so a crash
            # before post-submit persistence can be reconciled instead of double-submitted.
            s["status"] = "submitting"
            s["attempt_id"] = attempt_id
            s["built"] = kept
            s["missing"] = missing
            save(st)
            job = batch.submit(s["id"], s["model"], attempt_id)
            s["status"] = "submitted"
            s["job"] = job["name"]
            s["submitted_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            job_id = job["name"].split("/")[-1]
            print(
                f"  {s['id']}: submitted {kept} rows "
                f"({missing} missing patches) job={job_id}"
            )
            save(st)
            submitted += 1
            free -= 1
        if submitted == n:
            break
    return True

def _submit_limit(argv):
    if len(argv) > 3:
        raise ValueError("usage: session.py submit [non-negative integer]")
    try:
        limit = int(argv[2]) if len(argv) > 2 else 1
    except ValueError as exc:
        raise ValueError("submission limit must be a non-negative integer") from exc
    if limit < 0:
        raise ValueError("submission limit must be a non-negative integer")
    return limit

def main(argv=None):
    argv = sys.argv if argv is None else argv
    cmd = argv[1] if len(argv) > 1 else "status"
    if cmd == "status":
        cmd_status()
    elif cmd == "harvest":
        cmd_harvest(); cmd_status()
    elif cmd == "submit":
        try:
            limit = _submit_limit(argv)
        except ValueError as e:
            print(f"submit: {e}", file=sys.stderr)
            return 2
        allowed = cmd_submit(limit)
        if not allowed:
            return 3
    elif cmd == "run":
        # Harvest finished jobs first so actual spend lands in the ledger before
        # the governor decides whether to authorize new paid submissions.
        cmd_harvest(); allowed = cmd_submit(MAX_INFLIGHT); cmd_status()
        if not allowed:
            return 3
    else:
        print(__doc__)
        return 2
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
