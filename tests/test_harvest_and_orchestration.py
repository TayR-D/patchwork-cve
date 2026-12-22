import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))

import batch
import make_shards
import pass_c
import session


def _make_response(cve, attempt_id, patch_sha, cand_sha, body_text='{"analyzable":true}'):
    req = {"contents": [{"parts": [{"text": f"CVE: {cve}\n"}]}]}
    input_sha = batch.attach_request_provenance(req, attempt_id, patch_sha, cand_sha)
    resp = {
        "request": req,
        "response": {
            "candidates": [{
                "content": {"parts": [{"text": body_text}]},
                "finishReason": "STOP",
            }],
            "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 50},
        },
    }
    return resp, input_sha


class HarvestCompletenessTests(unittest.TestCase):
    def _write_index(self, directory, shard, attempt_id, rows):
        index_dir = Path(directory) / "out" / "batch_in"
        index_dir.mkdir(parents=True, exist_ok=True)
        (index_dir / f"{shard}.{attempt_id}.index.json").write_text(
            json.dumps({
                "shard": shard,
                "model": "gemini-2.5-pro",
                "attempt_id": attempt_id,
                "rows": rows,
            }),
            encoding="utf-8",
        )

    def test_harvest_rejects_empty_prediction_listing(self):
        attempt = "1" * 32
        with tempfile.TemporaryDirectory() as directory:
            self._write_index(directory, "a01", attempt, [{
                "cve": "CVE-2099-1001", "patch_sha256": "a" * 64,
                "candidate_fingerprint": "b" * 64, "input_sha256": "c" * 64,
            }])
            with mock.patch.object(batch, "R", directory), \
                    mock.patch.object(batch, "gs", return_value=""), \
                    self.assertRaisesRegex(RuntimeError, "no prediction files"):
                batch.harvest("a01", "gemini-2.5-pro", attempt)

    def test_harvest_rejects_missing_cve_unless_allow_partial(self):
        attempt = "2" * 32
        resp1, in1 = _make_response("CVE-2099-1001", attempt, "a" * 64, "b" * 64)
        _, in2 = _make_response("CVE-2099-1002", attempt, "d" * 64, "e" * 64)
        with tempfile.TemporaryDirectory() as directory:
            self._write_index(directory, "a01", attempt, [
                {"cve": "CVE-2099-1001", "patch_sha256": "a" * 64,
                 "candidate_fingerprint": "b" * 64, "input_sha256": in1},
                {"cve": "CVE-2099-1002", "patch_sha256": "d" * 64,
                 "candidate_fingerprint": "e" * 64, "input_sha256": in2},
            ])
            def fake_gs(cmd, *args, **kwargs):
                if cmd == "ls":
                    return "gs://bucket/prediction-00001.jsonl\n"
                return json.dumps(resp1) + "\n"

            with mock.patch.object(batch, "R", directory), \
                    mock.patch.object(batch, "gs", side_effect=fake_gs):
                with self.assertRaisesRegex(RuntimeError, "missing 1/2 indexed CVEs"):
                    batch.harvest("a01", "gemini-2.5-pro", attempt)
                recs, errs, _ = batch.harvest(
                    "a01", "gemini-2.5-pro", attempt, allow_partial=True
                )
        self.assertEqual([r["cve"] for r in recs], ["CVE-2099-1001"])
        self.assertEqual(errs, [])

    def test_harvest_rejects_duplicate_cve_output(self):
        attempt = "3" * 32
        resp1, in1 = _make_response("CVE-2099-1001", attempt, "a" * 64, "b" * 64)
        with tempfile.TemporaryDirectory() as directory:
            self._write_index(directory, "a01", attempt, [
                {"cve": "CVE-2099-1001", "patch_sha256": "a" * 64,
                 "candidate_fingerprint": "b" * 64, "input_sha256": in1},
            ])
            def fake_gs(cmd, *args, **kwargs):
                if cmd == "ls":
                    return "gs://bucket/prediction-00001.jsonl\n"
                return json.dumps(resp1) + "\n" + json.dumps(resp1) + "\n"

            with mock.patch.object(batch, "R", directory), \
                    mock.patch.object(batch, "gs", side_effect=fake_gs), \
                    self.assertRaisesRegex(RuntimeError, "duplicate batch output"):
                batch.harvest("a01", "gemini-2.5-pro", attempt)

    def test_build_skips_gcs_upload_when_zero_rows_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "out").mkdir()
            with mock.patch.object(batch, "R", directory), \
                    mock.patch.object(batch, "gs") as gs:
                _, kept, missing, _ = batch.build(
                    [{"cve": "CVE-2099-1009", "n_commits": 1, "commits": []}],
                    "a01", "gemini-2.5-pro", 1024,
                )
        self.assertEqual((kept, missing), (0, 1))
        gs.assert_not_called()


class SessionHarvestAndRetryTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(session, "MAX_RETRIES", 2)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_failed_job_salvages_and_materializes_retry_shard(self):
        attempt = "4" * 32
        state = {
            "corpus": 2,
            "shards": [
                {
                    "id": "a01", "stage": "pass_a", "status": "submitted",
                    "job": "jobs/a01", "model": "gemini-2.5-pro", "thinking": 1024,
                    "attempt_id": attempt,
                },
            ],
        }
        salvaged = [{"cve": "CVE-2099-2001", "analysis": {"analyzable": True}}]
        cost = {"tokens_in": 10, "tokens_out": 5, "usd": 0.01, "thb": 0.35}
        with mock.patch.object(session, "load", return_value=state), \
                mock.patch.object(session, "save") as save, \
                mock.patch.object(session.ledger, "sync") as sync, \
                mock.patch.object(session.ledger, "append") as append, \
                mock.patch.object(session, "bq_load") as bq_load, \
                mock.patch.object(session, "rows_for", return_value=[
                    {"cve": "CVE-2099-2001"}, {"cve": "CVE-2099-2002"},
                ]) as rows_for, \
                mock.patch.object(session.batch, "get_job", return_value={"state": "JOB_STATE_EXPIRED"}), \
                mock.patch.object(session.batch, "harvest", return_value=(salvaged, [], cost)) as harvest, \
                mock.patch("builtins.print"):
            out_state = session.cmd_harvest()

        harvest.assert_called_once_with("a01", "gemini-2.5-pro", attempt, allow_partial=True)
        rows_for.assert_called_once_with("a01")
        bq_load.assert_called_once()
        append.assert_called_once()
        save.assert_called_once()
        sync.assert_called_once()
        retry_shards = [s for s in out_state["shards"] if s["id"] == "a01_r1"]
        self.assertEqual(len(retry_shards), 1)
        self.assertEqual(retry_shards[0]["status"], "pending")
        self.assertEqual(retry_shards[0]["retry_cves"], ["CVE-2099-2002"])

    def test_corrupt_shard_does_not_abort_later_finished_shard(self):
        state = {
            "corpus": 2,
            "shards": [
                {
                    "id": "a01", "stage": "pass_a", "status": "submitted",
                    "job": "jobs/a01", "model": "gemini-2.5-pro", "thinking": 1024,
                },
                {
                    "id": "a02", "stage": "pass_a", "status": "submitted",
                    "job": "jobs/a02", "model": "gemini-2.5-pro", "thinking": 1024,
                    "attempt_id": "5" * 32,
                },
            ],
        }
        recs = [{"cve": "CVE-2099-2003", "analysis": {"analyzable": True}}]
        cost = {"tokens_in": 10, "tokens_out": 5, "usd": 0.01, "thb": 0.35}
        with mock.patch.object(session, "load", return_value=state), \
                mock.patch.object(session, "save") as save, \
                mock.patch.object(session.ledger, "sync") as sync, \
                mock.patch.object(session.ledger, "append"), \
                mock.patch.object(session, "bq_load"), \
                mock.patch.object(session.batch, "get_job", return_value={"state": "JOB_STATE_SUCCEEDED"}), \
                mock.patch.object(session.batch, "harvest", return_value=(recs, [], cost)), \
                mock.patch("builtins.print"):
            out_state = session.cmd_harvest()

        self.assertEqual(out_state["shards"][0]["status"], "submitted")
        self.assertEqual(out_state["shards"][1]["status"], "harvested")
        save.assert_called_once()
        sync.assert_called_once()

    def test_save_raises_when_gcs_mirror_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state" / "shards.json"
            failed = mock.Mock(returncode=1, stderr="upload error")
            with mock.patch.object(session, "STATE", str(state_path)), \
                    mock.patch.object(session.subprocess, "run", return_value=failed), \
                    self.assertRaisesRegex(RuntimeError, "upload error"):
                session.save({"corpus": 0, "shards": []})


class RetryGapTests(unittest.TestCase):
    NO_MATCH = RuntimeError(
        "gcloud storage ls failed: ERROR: (gcloud.storage.ls) "
        "One or more URLs matched no objects.")
    COST = {"tokens_in": 0, "tokens_out": 0, "usd": 0.0, "thb": 0.0}

    def _write_index(self, directory, shard, attempt):
        index_dir = Path(directory) / "out" / "batch_in"
        index_dir.mkdir(parents=True)
        (index_dir / f"{shard}.{attempt}.index.json").write_text(json.dumps({
            "shard": shard, "model": "gemini-2.5-pro", "attempt_id": attempt,
            "rows": [{"cve": "CVE-2099-5001"}],
        }), encoding="utf-8")

    def _shard(self, shard_id, stage, **extra):
        return {"id": shard_id, "stage": stage, "status": "submitted", "job": "jobs/x",
                "model": "gemini-2.5-pro", "thinking": 1024, "attempt_id": "6" * 32,
                **extra}

    def test_salvage_treats_absent_output_as_zero_rows(self):
        attempt = "6" * 32
        with tempfile.TemporaryDirectory() as directory:
            self._write_index(directory, "a01", attempt)
            with mock.patch.object(batch, "R", directory), \
                    mock.patch.object(batch, "gs", side_effect=self.NO_MATCH):
                recs, errs, cost = batch.harvest(
                    "a01", "gemini-2.5-pro", attempt, allow_partial=True)
                self.assertEqual((recs, errs, cost["thb"]), ([], [], 0))
                # A job reported as succeeded must still have output.
                with self.assertRaisesRegex(RuntimeError, "matched no objects"):
                    batch.harvest("a01", "gemini-2.5-pro", attempt)

    def test_salvage_does_not_hide_other_listing_errors(self):
        attempt = "6" * 32
        with tempfile.TemporaryDirectory() as directory:
            self._write_index(directory, "a01", attempt)
            with mock.patch.object(batch, "R", directory), \
                    mock.patch.object(batch, "gs", side_effect=RuntimeError("403 denied")), \
                    self.assertRaisesRegex(RuntimeError, "403 denied"):
                batch.harvest("a01", "gemini-2.5-pro", attempt, allow_partial=True)

    def _drive_session(self, state, job_state, harvested, cycles):
        with mock.patch.object(session, "load", return_value=state), \
                mock.patch.object(session, "save"), \
                mock.patch.object(session.ledger, "sync"), \
                mock.patch.object(session.ledger, "append"), \
                mock.patch.object(session, "bq_load"), \
                mock.patch.object(session, "rows_for", return_value=[{"cve": "CVE-2099-5001"}]), \
                mock.patch.object(session.batch, "get_job", return_value={"state": job_state}), \
                mock.patch.object(session.batch, "harvest", return_value=harvested), \
                mock.patch("builtins.print"):
            for cycle in range(cycles):
                session.cmd_harvest()
                for shard in state["shards"]:
                    if shard["status"] == "pending":
                        shard.update(status="submitted", job="jobs/x",
                                     attempt_id=f"{cycle:032x}")

    def test_session_retries_stop_at_the_limit(self):
        cases = {
            "row error": ("JOB_STATE_SUCCEEDED",
                          ([], [{"cve": "CVE-2099-5001"}], self.COST)),
            "no output": ("JOB_STATE_FAILED", ([], [], self.COST)),
        }
        for name, (job_state, harvested) in cases.items():
            with self.subTest(name), mock.patch.object(session, "MAX_RETRIES", 2):
                state = {"corpus": 1, "shards": [self._shard("b01", "pass_b")]}
                self._drive_session(state, job_state, harvested, cycles=6)
                self.assertEqual([s["id"] for s in state["shards"]],
                                 ["b01", "b01_r1", "b01_r2"])
                self.assertEqual(state["shards"][-1]["retry_exhausted_cves"],
                                 ["CVE-2099-5001"])
                self.assertNotIn("retry_exhausted_cves", state["shards"][0])

    def test_retry_limit_zero_disables_retries(self):
        with mock.patch.object(session, "MAX_RETRIES", 0):
            state = {"corpus": 1, "shards": [self._shard("a01", "pass_a")]}
            self._drive_session(state, "JOB_STATE_FAILED", ([], [], self.COST), cycles=2)
        self.assertEqual(len(state["shards"]), 1)
        self.assertEqual(state["shards"][0]["retry_exhausted_cves"], ["CVE-2099-5001"])

    def test_pass_c_retries_stop_at_the_limit(self):
        state = {"total": 1, "shards": [
            self._shard("c01", "pass_c", cves=["CVE-2099-5001"])]}
        with mock.patch.object(session, "MAX_RETRIES", 2), mock.patch("builtins.print"):
            for _ in range(5):
                pass_c._enqueue_retry(state, state["shards"][-1], ["CVE-2099-5001"])
        self.assertEqual([s["id"] for s in state["shards"]], ["c01", "c01_r1", "c01_r2"])
        self.assertEqual(state["shards"][-1]["retry_exhausted_cves"], ["CVE-2099-5001"])

    def test_session_salvage_error_leaves_job_for_next_harvest(self):
        state = {"corpus": 1, "shards": [self._shard("a01", "pass_a")]}
        recs = [{"cve": "CVE-2099-5001", "analysis": {"analyzable": True}}]
        with mock.patch.object(session, "load", return_value=state), \
                mock.patch.object(session, "save"), \
                mock.patch.object(session.ledger, "sync"), \
                mock.patch.object(session.ledger, "append") as append, \
                mock.patch.object(session, "bq_load"), \
                mock.patch.object(session, "rows_for", return_value=[{"cve": "CVE-2099-5001"}]), \
                mock.patch.object(session.batch, "get_job", return_value={"state": "JOB_STATE_FAILED"}), \
                mock.patch.object(session.batch, "harvest", side_effect=[
                    RuntimeError("503 unavailable"), (recs, [], self.COST)]), \
                mock.patch("builtins.print"):
            session.cmd_harvest()
            self.assertEqual([s["status"] for s in state["shards"]], ["submitted"])
            append.assert_not_called()
            session.cmd_harvest()
        self.assertEqual([s["status"] for s in state["shards"]], ["failed"])
        self.assertEqual(state["shards"][0]["salvaged"], 1)
        append.assert_called_once()

    def test_pass_c_salvage_error_leaves_job_for_next_harvest(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "out").mkdir()
            (Path(directory) / "out" / "candidates.jsonl").write_text("", encoding="utf-8")
            state_path = Path(directory) / "pass_c.json"
            state_path.write_text(json.dumps({"total": 1, "shards": [
                self._shard("c01", "pass_c", cves=["CVE-2099-5001"])]}), encoding="utf-8")
            with mock.patch.object(pass_c, "R", directory), \
                    mock.patch.object(pass_c, "STATE", str(state_path)), \
                    mock.patch.object(pass_c, "load_analyses", return_value=({}, {})), \
                    mock.patch.object(pass_c.ledger, "sync"), \
                    mock.patch.object(pass_c.batch, "gs"), \
                    mock.patch.object(pass_c.batch, "submit") as submit, \
                    mock.patch.object(pass_c.batch, "get_job", return_value={"state": "JOB_STATE_FAILED"}), \
                    mock.patch.object(pass_c.batch, "harvest", side_effect=RuntimeError("503")), \
                    mock.patch("builtins.print"):
                state, _ = pass_c.run()
        self.assertEqual([s["status"] for s in state["shards"]], ["submitted"])
        submit.assert_not_called()

    def test_status_reports_exhausted_rows(self):
        state = {"corpus": 1, "shards": [
            self._shard("a01_r2", "pass_a", retry_exhausted_cves=["CVE-2099-5001"])]}
        with mock.patch.object(session, "load", return_value=state), \
                mock.patch("builtins.print") as out:
            session.cmd_status()
        self.assertIn("retry limit reached for 1 rows: a01_r2",
                      "\n".join(str(c.args[0]) for c in out.call_args_list if c.args))


class PassBAndPassCOrchestrationTests(unittest.TestCase):
    def test_make_shards_plans_both_pass_a_and_pass_b(self):
        rows = [
            {"cve": f"CVE-2099-300{i}", "ecosystem": "PyPI", "n_commits": 1}
            for i in range(5)
        ]
        state, assign, n_shards = make_shards.plan_shards(rows, shard_rows=3)
        self.assertEqual(n_shards, 2)
        self.assertEqual(state["corpus"], 5)
        self.assertEqual(
            [(s["id"], s["stage"], s["model"], s["rows"]) for s in state["shards"]],
            [
                ("a01", "pass_a", "gemini-2.5-pro", 3),
                ("a02", "pass_a", "gemini-2.5-pro", 2),
                ("b01", "pass_b", "gemini-2.5-flash", 3),
                ("b02", "pass_b", "gemini-2.5-flash", 2),
            ],
        )
        self.assertEqual(len(assign), 5)

    def test_pass_c_run_respects_governor_block_and_exits_3(self):
        with tempfile.TemporaryDirectory() as directory:
            out_dir = Path(directory) / "out"
            state_dir = Path(directory) / "state"
            out_dir.mkdir(); state_dir.mkdir()
            (out_dir / "candidates.jsonl").write_text(
                json.dumps({"cve": "CVE-2099-4001"}) + "\n", encoding="utf-8"
            )
            state_path = state_dir / "pass_c.json"
            state_path.write_text(json.dumps({
                "total": 1,
                "shards": [{
                    "id": "c01", "stage": "pass_c", "cves": ["CVE-2099-4001"],
                    "status": "pending", "job": None,
                    "model": "gemini-2.5-pro", "thinking": 1024,
                }],
            }), encoding="utf-8")
            with mock.patch.object(pass_c, "R", directory), \
                    mock.patch.object(pass_c, "STATE", str(state_path)), \
                    mock.patch.object(pass_c, "load_analyses", return_value=({}, {})), \
                    mock.patch.object(pass_c.governor, "project", return_value={"projected_total_thb": 12000}), \
                    mock.patch.object(pass_c.governor, "decide", return_value=("CUT", ["over target"])), \
                    mock.patch.object(pass_c, "build_shard") as build, \
                    mock.patch.object(pass_c.batch, "submit") as submit, \
                    mock.patch("builtins.print"):
                rc = pass_c.main(["pass_c.py", "run"])

        self.assertEqual(rc, 3)
        build.assert_not_called()
        submit.assert_not_called()

    def test_pass_c_cache_handles_null_entry_without_crashing(self):
        cve = "CVE-2099-4002"
        raw = b"patch"
        row = {"cve": cve, "n_commits": 1, "commits": [{"owner": "o", "repo": "r", "sha": "a"}]}
        patch_sha = hashlib.sha256(raw).hexdigest()
        cand_sha = batch.fetch_patches.candidate_fingerprint(row, patch_sha)
        pro_rec = {
            "cve": cve, "model": "gemini-2.5-pro", "shard": "a01",
            "attempt_id": "1" * 32, "patch_sha256": patch_sha,
            "candidate_fingerprint": cand_sha, "input_sha256": "1" * 64,
            "analysis": {"analyzable": True, "cwe_primary": "CWE-79"},
            "finish": "STOP", "parse_error": None,
        }
        pro_rec["record_sha256"] = batch.analysis_record_sha256(pro_rec)
        flash_rec = {**pro_rec, "model": "gemini-2.5-flash", "shard": "b01"}
        flash_rec["record_sha256"] = batch.analysis_record_sha256(flash_rec)
        pair_sha = batch.source_pair_sha256(
            cve, patch_sha, cand_sha, pro_rec["record_sha256"], flash_rec["record_sha256"]
        )
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "out"
            (out / "patches").mkdir(parents=True)
            (out / "patches" / f"{cve}.patch").write_bytes(raw)
            (out / "candidates.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
            (out / "adjudicate_cves.json").write_text(json.dumps([cve]), encoding="utf-8")
            (out / "fetch_status.jsonl").write_text(json.dumps({
                "cve": cve, "status": "ok", "patch_format": "github-commit-dot-patch-v1",
                "n_fetched": 1, "n_commits": 1, "patch_sha256": patch_sha,
                "patch_commits": [{**row["commits"][0], "included": True, "fetch_status": "ok"}],
            }) + "\n", encoding="utf-8")
            (out / "agreement.jsonl").write_text(json.dumps({
                "cve": cve, "label_source": "needs_adjudication", "crosscheck_usable": True,
                "analysis_patch_sha256": patch_sha, "analysis_candidate_fingerprint": cand_sha,
                "pass_pro_record_sha256": pro_rec["record_sha256"],
                "pass_flash_record_sha256": flash_rec["record_sha256"],
                "analysis_pair_sha256": pair_sha,
            }) + "\n", encoding="utf-8")
            cache_path = out / "pass_c_analyses.json"
            cache_path.write_text(json.dumps({
                "selection_sha256": "stale",
                "pro": {cve: None},
                "flash": {cve: None},
            }), encoding="utf-8")
            import score_agreement
            with mock.patch.object(pass_c, "R", directory), \
                    mock.patch.object(pass_c, "CACHE", str(cache_path)), \
                    mock.patch.object(score_agreement, "load_pass", side_effect=[{cve: pro_rec}, {cve: flash_rec}]), \
                    mock.patch("builtins.print"):
                pro_out, flash_out = pass_c.load_analyses()
        self.assertIn(cve, pro_out)
        self.assertIn(cve, flash_out)


if __name__ == "__main__":
    unittest.main()
