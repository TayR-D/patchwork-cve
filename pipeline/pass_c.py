#!/usr/bin/env python3
"""Pass C driver: build, submit and harvest adjudication shards.

Runs after score_agreement.py has produced out/adjudicate_cves.json. Uses 4-6
shards in flight (not the maximum) so shards complete progressively -- Pro
throughput is globally capped, so extra concurrency only spreads it thinner.
"""
import json, os, sys, collections, uuid
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "pipeline"))
import batch, ledger, adjudicate, session, governor

SHARD_ROWS = int(os.environ.get("PW_C_SHARD_ROWS", "700"))
INFLIGHT   = int(os.environ.get("PW_INFLIGHT_C", "4"))
STATE      = os.path.join(R, "state", "pass_c.json")

CACHE = os.path.join(R, "out", "pass_c_analyses.json")


def eligible_for_adjudication(pro_record, flash_record):
    """Defence-in-depth for stale candidate lists and cached pass outputs."""
    import score_agreement as sa
    if not (sa.analysis_usable(pro_record) and sa.analysis_usable(flash_record)):
        return False
    pro_cwe = pro_record["analysis"].get("cwe_primary")
    flash_cwe = flash_record["analysis"].get("cwe_primary")
    return sa.cwe_rel.resolve(pro_cwe, flash_cwe)[1] == "needs_adjudication"


def load_analyses():
    """Pro+Flash analyses for the adjudication candidates only.

    Cached to disk: the loop calls this every cycle, and re-pulling 33k rows from
    BigQuery each time is slow and pointless -- the analyses are immutable now that
    Pass A and B are complete.
    """
    import score_agreement as sa
    with open(f"{R}/out/adjudicate_cves.json", encoding="utf-8") as want_file:
        want = set(json.load(want_file))
    with open(f"{R}/out/candidates.jsonl", encoding="utf-8") as candidate_file:
        rows = {row["cve"]: row for row in
                (json.loads(line) for line in candidate_file)
                if row["cve"] in want}
    with open(f"{R}/out/agreement.jsonl", encoding="utf-8") as agreement_file:
        agreement = {
            row["cve"]: row for row in
            (json.loads(line) for line in agreement_file)
            if row["cve"] in want
        }
    statuses = batch.fetch_patches.load_latest_status(f"{R}/out/fetch_status.jsonl")
    selection = {}
    for cve, row in rows.items():
        status = statuses.get(cve, {})
        scored = agreement.get(cve, {})
        if not batch.fetch_patches.status_matches_patch(
                status, row, patch_dir=f"{R}/out/patches"):
            continue
        patch_sha256 = status["patch_sha256"]
        candidate_sha256 = batch.fetch_patches.candidate_fingerprint(
            row, patch_sha256
        )
        pro_sha = scored.get("pass_pro_record_sha256")
        flash_sha = scored.get("pass_flash_record_sha256")
        expected_pair = sa.analysis_pair_sha256(
            cve, patch_sha256,
            {"record_sha256": pro_sha,
             "candidate_fingerprint": candidate_sha256},
            {"record_sha256": flash_sha,
             "candidate_fingerprint": candidate_sha256},
        )
        if (not expected_pair
                or scored.get("label_source") != "needs_adjudication"
                or scored.get("crosscheck_usable") is not True
                or scored.get("analysis_patch_sha256") != patch_sha256
                or scored.get("analysis_candidate_fingerprint") != candidate_sha256
                or scored.get("analysis_pair_sha256") != expected_pair):
            continue
        selection[cve] = {
            "patch_sha256": patch_sha256,
            "candidate_fingerprint": candidate_sha256,
            "pro_record_sha256": pro_sha,
            "flash_record_sha256": flash_sha,
            "analysis_pair_sha256": expected_pair,
        }
    selection_sha256 = batch.stable_sha256(selection)
    if os.path.exists(CACHE):
        with open(CACHE, encoding="utf-8") as cache_file:
            d = json.load(cache_file)
        cached_pro, cached_flash = d.get("pro", {}), d.get("flash", {})
        cache_records_match = (
            isinstance(cached_pro, dict)
            and isinstance(cached_flash, dict)
            and set(cached_pro) == set(selection) == set(cached_flash)
            and all(
                isinstance(cached_pro.get(cve), dict)
                and isinstance(cached_flash.get(cve), dict)
                and cached_pro[cve].get("record_sha256") == item["pro_record_sha256"]
                and cached_flash[cve].get("record_sha256") == item["flash_record_sha256"]
                and batch.analysis_record_sha256(cached_pro[cve])
                    == item["pro_record_sha256"]
                and batch.analysis_record_sha256(cached_flash[cve])
                    == item["flash_record_sha256"]
                for cve, item in selection.items()
            )
        )
        if d.get("selection_sha256") == selection_sha256 and cache_records_match:
            return d["pro"], d["flash"]
    expected_patch_sha256 = {cve: item["patch_sha256"]
                             for cve, item in selection.items()}
    expected_candidate = {cve: item["candidate_fingerprint"]
                          for cve, item in selection.items()}
    expected_pro = {cve: item["pro_record_sha256"]
                    for cve, item in selection.items()}
    expected_flash = {cve: item["flash_record_sha256"]
                      for cve, item in selection.items()}
    pro = sa.load_pass(
        "pass_a", expected_patch_sha256, expected_candidate, expected_pro
    )
    fla = sa.load_pass(
        "pass_b", expected_patch_sha256, expected_candidate, expected_flash
    )
    with open(CACHE, "w", encoding="utf-8") as cache_file:
        json.dump({"selection_sha256": selection_sha256,
                   "pro": pro, "flash": fla}, cache_file)
    print(f"  cached {len(pro)} pro / {len(fla)} flash analyses -> {CACHE}")
    return pro, fla

def save_state(st, mirror_gcs=True):
    os.makedirs(os.path.dirname(os.path.abspath(STATE)), exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as state_file:
        json.dump(st, state_file, indent=1)
    os.replace(tmp, STATE)
    if mirror_gcs:
        batch.gs("cp", STATE, f"{batch.BUCKET}/state/pass_c.json")


def _governor_state(pass_c_state):
    """Merge shards.json (if present) with Pass C state for budget projection."""
    shards_path = os.path.join(R, "state", "shards.json")
    if os.path.exists(shards_path):
        with open(shards_path, encoding="utf-8") as fh:
            base = json.load(fh)
    else:
        base = {"shards": [], "measured": {}, "corpus": 0}
    other = [sh for sh in base.get("shards", []) if sh.get("stage") != "pass_c"]
    merged_shards = other + list(pass_c_state.get("shards", []))
    corpus = base.get("corpus") or pass_c_state.get("total", 0)
    conflict_rate = (
        pass_c_state["total"] / corpus
        if corpus and pass_c_state.get("total")
        else None
    )
    return {**base, "shards": merged_shards}, corpus, conflict_rate


def _enqueue_retry(st, parent, missing_cves):
    if not missing_cves:
        return None
    existing_ids = {sh["id"] for sh in st.get("shards", [])}
    parent_attempt = parent.get("attempt_id")
    for sh in st.get("shards", []):
        if (sh.get("retry_of") == parent["id"]
                and sh.get("retry_of_attempt") == parent_attempt):
            return None
    if session._retry_limit_reached(st, parent, missing_cves):
        return None
    base = parent["id"].split("_r")[0]
    suffix = 1
    while f"{base}_r{suffix}" in existing_ids:
        suffix += 1
    retry_sh = {
        "id": f"{base}_r{suffix}",
        "stage": "pass_c",
        "cves": list(missing_cves),
        "status": "pending",
        "job": None,
        "model": parent["model"],
        "thinking": parent["thinking"],
        "retry_of": parent["id"],
        "retry_of_attempt": parent_attempt,
    }
    st["shards"].append(retry_sh)
    return retry_sh


def plan():
    with open(f"{R}/out/adjudicate_cves.json", encoding="utf-8") as fh:
        cves = json.load(fh)
    shards = []
    for i in range(0, len(cves), SHARD_ROWS):
        shards.append({"id": f"c{i//SHARD_ROWS+1:02d}", "stage": "pass_c",
                       "cves": cves[i:i+SHARD_ROWS], "status": "pending", "job": None,
                       "model": "gemini-2.5-pro", "thinking": 1024})
    st = {"total": len(cves), "shards": shards}
    save_state(st, mirror_gcs=False)
    print(f"pass C: {len(cves):,} candidates -> {len(shards)} shards of {SHARD_ROWS}")
    return st

def build_shard(sh, rows, pro, fla):
    import score_agreement as sa
    shard_id = batch.validate_shard(sh["id"])
    attempt_id = uuid.uuid4().hex
    sh["attempt_id"] = attempt_id
    local = os.path.join(
        R, "out", "batch_in", f"{shard_id}.{attempt_id}.jsonl"
    )
    os.makedirs(os.path.dirname(local), exist_ok=True)
    kept, slots, index_rows = [], {}, []
    statuses = batch.fetch_patches.load_latest_status(
        os.path.join(R, "out", "fetch_status.jsonl")
    )
    with open(local, "w", encoding="utf-8") as fh:
        for cve in sh["cves"]:
            row = rows.get(cve)
            pro_record, flash_record = pro.get(cve), fla.get(cve)
            pa = (pro_record or {}).get("analysis")
            fb = (flash_record or {}).get("analysis")
            pf = batch.verified_patch_path(row, statuses) if row else None
            expected_patch_sha256 = statuses.get(cve, {}).get("patch_sha256")
            candidate_sha256 = batch.fetch_patches.candidate_fingerprint(
                row, expected_patch_sha256
            ) if row else None
            analyses_match_patch = (
                pro_record is not None and flash_record is not None
                and pro_record.get("patch_sha256") == expected_patch_sha256
                and flash_record.get("patch_sha256") == expected_patch_sha256
                and pro_record.get("candidate_fingerprint") == candidate_sha256
                and flash_record.get("candidate_fingerprint") == candidate_sha256
                and pro_record.get("record_sha256")
                and flash_record.get("record_sha256")
            )
            if not (pf and analyses_match_patch
                    and eligible_for_adjudication(pro_record, flash_record)):
                continue
            with open(pf, encoding="utf-8", errors="replace") as patch_file:
                patch_text = patch_file.read()
            body, sl = adjudicate.build_adj_request(
                row, pa, fb, patch_text, thinking=sh["thinking"])
            pair_sha256 = sa.analysis_pair_sha256(
                cve, expected_patch_sha256, pro_record, flash_record
            )
            input_sha256 = batch.attach_request_provenance(
                body, attempt_id, expected_patch_sha256, candidate_sha256,
                pair_sha256, pro_record["record_sha256"],
                flash_record["record_sha256"],
            )
            fh.write(json.dumps({"request": body}) + "\n")
            kept.append(cve); slots[cve] = sl
            index_rows.append({
                "cve": cve,
                "patch_sha256": expected_patch_sha256,
                "candidate_fingerprint": candidate_sha256,
                "input_sha256": input_sha256,
                "analysis_pair_sha256": pair_sha256,
                "pass_pro_record_sha256": pro_record["record_sha256"],
                "pass_flash_record_sha256": flash_record["record_sha256"],
            })
    input_uri = f"{batch.BUCKET}/batch_in/{shard_id}/{attempt_id}.jsonl"
    batch.gs("cp", local, input_uri)
    slot_path = os.path.join(
        R, "out", "batch_in", f"{shard_id}.{attempt_id}.slots.json"
    )
    with open(slot_path, "w", encoding="utf-8") as slot_file:
        json.dump({"rows": kept, "slots": slots}, slot_file)
    index_path = os.path.join(
        R, "out", "batch_in", f"{shard_id}.{attempt_id}.index.json"
    )
    with open(index_path, "w", encoding="utf-8") as index_file:
        json.dump({"shard": shard_id, "attempt_id": attempt_id,
                   "model": sh.get("model"), "input_uri": input_uri,
                   "rows": index_rows}, index_file)
    return len(kept)


def reconcile_submitting(st):
    """Resolve Pass C shards left in ``submitting`` by a crash around submit."""
    changed = False
    for sh in st.get("shards", []):
        if sh.get("status") != "submitting":
            continue
        attempt_id = sh.get("attempt_id")
        if not attempt_id:
            sh["status"] = "pending"
            sh.pop("built", None)
            save_state(st)
            changed = True
            continue
        try:
            name = batch.display_name(sh["id"], attempt_id)
            job = batch.find_job(name)
        except Exception as e:
            print(f"  {sh['id']}: reconcile submitting failed {type(e).__name__}: {str(e)[:150]}")
            continue
        if job and job.get("name"):
            sh["status"] = "submitted"
            sh["job"] = job["name"]
            print(f"  {sh['id']}: recovered submitted job={job['name'].split('/')[-1]}")
        else:
            sh["status"] = "pending"
            sh.pop("attempt_id", None); sh.pop("built", None)
            print(f"  {sh['id']}: no Vertex job found for reserved attempt; reverted to pending")
        save_state(st)
        changed = True
    return changed

def run(max_submit=None):
    if max_submit is not None and (
            isinstance(max_submit, bool) or not isinstance(max_submit, int)
            or max_submit < 0):
        raise ValueError("submission limit must be a non-negative integer")
    if os.path.exists(STATE):
        with open(STATE, encoding="utf-8") as state_file:
            st = json.load(state_file)
    else:
        st = plan()
    rows = {}
    with open(f"{R}/out/candidates.jsonl", encoding="utf-8") as candidate_file:
        for line in candidate_file:
            if not line.strip():
                continue
            row = json.loads(line)
            rows[row["cve"]] = row
    pro, fla = load_analyses()
    if any(sh.get("status") == "submitting" for sh in st.get("shards", [])):
        reconcile_submitting(st)
    harvest_changed = False
    # harvest finished
    for sh in list(st["shards"]):
        if sh["status"] != "submitted" or not sh.get("job"): continue
        try:
            j = batch.get_job(sh["job"])
        except Exception as e:
            print(f"  {sh['id']}: poll failed {str(e)[:150]}")
            continue
        state = j.get("state")
        if state == "JOB_STATE_SUCCEEDED":
            attempt_id = sh.get("attempt_id")
            if not attempt_id:
                print(f"  {sh['id']}: harvest skipped (missing attempt_id)")
                continue
            try:
                recs, errs, cost = batch.harvest(sh["id"], sh["model"], attempt_id)
            except Exception as e:
                print(f"  {sh['id']}: harvest failed {type(e).__name__}: {str(e)[:200]}")
                continue
            ok = sum(1 for r in recs if r.get("analysis"))
            print(f"  {sh['id']}: SUCCEEDED {len(recs)} recs ({ok} parsed), THB {cost['thb']}")
            session.bq_load("pass_c", recs)
            session._record_ledger("pass_c", sh["model"], sh["id"], cost, len(recs), attempt_id)
            sh["status"] = "harvested"; sh["harvested"] = len(recs); sh["thb"] = cost["thb"]
            err_cves = sorted({e["cve"] for e in errs if e.get("cve")})
            if err_cves:
                sh["error_cves"] = err_cves
                _enqueue_retry(st, sh, err_cves)
            save_state(st)
            harvest_changed = True
        elif state in ("JOB_STATE_FAILED","JOB_STATE_CANCELLED","JOB_STATE_EXPIRED"):
            print(f"  {sh['id']}: {state}")
            try:
                attempt_id = sh.get("attempt_id")
                recs, errs, cost = batch.harvest(
                    sh["id"], sh["model"], attempt_id, allow_partial=True
                )
                if recs:
                    session.bq_load("pass_c", recs)
                    session._record_ledger("pass_c", sh["model"], sh["id"], cost, len(recs), attempt_id)
                done_cves = {r["cve"] for r in recs if r.get("cve")}
                missing = sorted(set(sh.get("cves", [])) - done_cves)
                sh["salvaged"] = len(recs); sh["salvaged_thb"] = cost["thb"] if recs else 0
                sh["missing_cves"] = missing
                _enqueue_retry(st, sh, missing)
            except Exception as e:
                # Paid output may still exist, so neither drop these rows nor pay to
                # rerun them: leave the job submitted and salvage again next time.
                print(f"    salvage failed, will try again next harvest: "
                      f"{type(e).__name__} {str(e)[:150]}")
                continue
            sh["status"] = "failed"; sh["job_state"] = state
            save_state(st)
            harvest_changed = True
        else:
            print(f"  {sh['id']}: {state}")

    blocked = False
    pending = [s for s in st["shards"] if s["status"] == "pending"]
    infl = sum(1 for s in st["shards"] if s["status"] in ("submitting", "submitted"))
    slots_free = max(0, INFLIGHT - infl)
    cap = slots_free if max_submit is None else min(slots_free, max_submit)
    if pending and cap > 0:
        gov_state, corpus, conflict_rate = _governor_state(st)
        gov = governor.project(gov_state, corpus, conflict_rate=conflict_rate)
        action, notes = governor.decide(gov)
        if action not in ("PROCEED", "STRETCH"):
            print(f"GOVERNOR {action}: Pass C submission blocked")
            for note in notes:
                print("  " + note)
            blocked = True
        else:
            submitted = 0
            for sh in pending:
                if submitted == cap:
                    break
                n = build_shard(sh, rows, pro, fla)
                if n == 0:
                    sh["status"] = "empty"
                    save_state(st)
                    continue
                sh["status"] = "submitting"
                sh["built"] = n
                save_state(st)
                j = batch.submit(sh["id"], sh["model"], sh["attempt_id"])
                sh["status"] = "submitted"; sh["job"] = j["name"]
                save_state(st)
                print(f"  {sh['id']}: submitted {n} rows")
                submitted += 1
    if harvest_changed:
        ledger.sync()
    c = collections.Counter(s["status"] for s in st["shards"])
    print(f"  pass C status: {dict(c)}")
    return st, not blocked

def main(argv=None):
    argv = sys.argv if argv is None else argv
    cmd = argv[1] if len(argv) > 1 else "run"
    if cmd == "plan":
        plan()
        return 0
    if cmd == "run":
        limit = None
        if len(argv) > 2:
            try:
                limit = int(argv[2])
            except ValueError:
                print("run: submission limit must be a non-negative integer", file=sys.stderr)
                return 2
            if limit < 0 or len(argv) > 3:
                print("run: submission limit must be a non-negative integer", file=sys.stderr)
                return 2
        _, allowed = run(max_submit=limit)
        return 0 if allowed else 3
    print(__doc__)
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
