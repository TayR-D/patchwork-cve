import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))

import analyze
import batch
import governor
import make_datasheet
import pass_c
import score_agreement
import session


class PresubmitReservationTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            session,
            "INFLIGHT_BY_STAGE",
            {"pass_a": 4, "pass_b": 6, "pass_c": 4},
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_submit_persists_submitting_state_before_calling_vertex(self):
        attempt = "a" * 32
        state = {
            "corpus": 1,
            "shards": [{
                "id": "a01", "stage": "pass_a", "status": "pending",
                "model": "gemini-2.5-pro", "thinking": 1024,
            }],
        }
        events = []

        def fake_save(st):
            sh = st["shards"][0]
            events.append(("save", sh["status"], sh.get("attempt_id"), sh.get("job")))

        def fake_submit(shard_id, model, attempt_id):
            events.append(("submit", shard_id, attempt_id, None))
            return {"name": "projects/p/locations/r/batchPredictionJobs/123"}

        with mock.patch.object(session, "load", return_value=state), \
                mock.patch.object(session.governor, "project", return_value={"projected_total_thb": 9000}), \
                mock.patch.object(session.governor, "decide", return_value=("PROCEED", ["ok"])), \
                mock.patch.object(session, "rows_for", return_value=[{"cve": "CVE-2099-6001"}]), \
                mock.patch.object(session.batch, "build", return_value=("in.jsonl", 1, 0, attempt)), \
                mock.patch.object(session.batch, "submit", side_effect=fake_submit), \
                mock.patch.object(session, "save", side_effect=fake_save), \
                mock.patch("builtins.print"):
            self.assertTrue(session.cmd_submit(1))

        self.assertEqual(events, [
            ("save", "submitting", attempt, None),
            ("submit", "a01", attempt, None),
            ("save", "submitted", attempt, "projects/p/locations/r/batchPredictionJobs/123"),
        ])

    def test_reconcile_recovers_accepted_vertex_job_without_duplicate_submit(self):
        attempt = "b" * 32
        state = {
            "corpus": 1,
            "shards": [{
                "id": "a01", "stage": "pass_a", "status": "submitting",
                "attempt_id": attempt, "built": 10, "missing": 0,
                "model": "gemini-2.5-pro", "thinking": 1024,
            }],
        }
        existing_job = {
            "name": "projects/p/locations/r/batchPredictionJobs/999",
            "displayName": batch.display_name("a01", attempt),
            "createTime": "2026-12-26T00:00:00Z",
        }
        with mock.patch.object(session, "load", return_value=state), \
                mock.patch.object(session, "save") as save, \
                mock.patch.object(session.batch, "find_job", return_value=existing_job) as find_job, \
                mock.patch.object(session.batch, "build") as build, \
                mock.patch.object(session.batch, "submit") as submit, \
                mock.patch.object(session.governor, "project", return_value={"projected_total_thb": 9000}), \
                mock.patch.object(session.governor, "decide", return_value=("PROCEED", ["ok"])), \
                mock.patch("builtins.print"):
            self.assertTrue(session.cmd_submit(1))

        find_job.assert_called_once_with(batch.display_name("a01", attempt))
        build.assert_not_called()
        submit.assert_not_called()
        save.assert_called_once()
        self.assertEqual(state["shards"][0]["status"], "submitted")
        self.assertEqual(state["shards"][0]["job"], existing_job["name"])

    def test_reconcile_reverts_to_pending_when_vertex_never_received_job(self):
        attempt = "c" * 32
        state = {
            "corpus": 1,
            "shards": [{
                "id": "a01", "stage": "pass_a", "status": "submitting",
                "attempt_id": attempt, "built": 10, "missing": 0,
                "model": "gemini-2.5-pro", "thinking": 1024,
            }],
        }
        with mock.patch.object(session, "save") as save, \
                mock.patch.object(session.batch, "find_job", return_value=None), \
                mock.patch("builtins.print"):
            changed = session.reconcile_submitting(state)

        self.assertTrue(changed)
        save.assert_called_once()
        self.assertEqual(state["shards"][0]["status"], "pending")
        self.assertNotIn("attempt_id", state["shards"][0])

    def test_reconcile_lookup_failure_fails_closed_and_consumes_inflight_slot(self):
        attempt = "d" * 32
        state = {
            "corpus": 2,
            "shards": [
                {
                    "id": "a01", "stage": "pass_a", "status": "submitting",
                    "attempt_id": attempt, "built": 1, "missing": 0,
                    "model": "gemini-2.5-pro", "thinking": 1024,
                },
                {
                    "id": "a02", "stage": "pass_a", "status": "pending",
                    "model": "gemini-2.5-pro", "thinking": 1024,
                },
            ],
        }
        with mock.patch.object(session, "INFLIGHT_BY_STAGE", {"pass_a": 1, "pass_b": 1, "pass_c": 1}), \
                mock.patch.object(session, "load", return_value=state), \
                mock.patch.object(session.batch, "find_job", side_effect=RuntimeError("503")), \
                mock.patch.object(session.batch, "build") as build, \
                mock.patch.object(session.batch, "submit") as submit, \
                mock.patch.object(session.governor, "project", return_value={"projected_total_thb": 9000}), \
                mock.patch.object(session.governor, "decide", return_value=("PROCEED", ["ok"])), \
                mock.patch("builtins.print"):
            self.assertTrue(session.cmd_submit(1))

        # a01 stayed submitting and filled the single pass_a slot; a02 must not submit.
        self.assertEqual(state["shards"][0]["status"], "submitting")
        build.assert_not_called()
        submit.assert_not_called()

    def test_pass_c_reconciles_submitting_shard_and_reserves_before_submit(self):
        attempt = "e" * 32
        with tempfile.TemporaryDirectory() as directory:
            out_dir = Path(directory) / "out"
            state_dir = Path(directory) / "state"
            out_dir.mkdir(); state_dir.mkdir()
            (out_dir / "candidates.jsonl").write_text("", encoding="utf-8")
            state_path = state_dir / "pass_c.json"
            state_path.write_text(json.dumps({
                "total": 1,
                "shards": [{
                    "id": "c01", "stage": "pass_c", "cves": ["CVE-2099-6002"],
                    "status": "submitting", "attempt_id": attempt, "built": 1,
                    "model": "gemini-2.5-pro", "thinking": 1024,
                }],
            }), encoding="utf-8")
            existing = {"name": "projects/p/locations/r/batchPredictionJobs/555"}
            with mock.patch.object(pass_c, "R", directory), \
                    mock.patch.object(pass_c, "STATE", str(state_path)), \
                    mock.patch.object(pass_c, "load_analyses", return_value=({}, {})), \
                    mock.patch.object(pass_c.batch, "gs"), \
                    mock.patch.object(pass_c.batch, "find_job", return_value=existing), \
                    mock.patch.object(pass_c.batch, "get_job", return_value={"state": "JOB_STATE_RUNNING"}), \
                    mock.patch.object(pass_c.batch, "submit") as submit, \
                    mock.patch("builtins.print"):
                st, allowed = pass_c.run()

        self.assertTrue(allowed)
        submit.assert_not_called()
        self.assertEqual(st["shards"][0]["status"], "submitted")
        self.assertEqual(st["shards"][0]["job"], existing["name"])


class BatchAndGovernorGuardTests(unittest.TestCase):
    def test_find_job_paginates_and_matches_exact_display_name(self):
        pages = [
            {"batchPredictionJobs": [{"displayName": "pw-other-000", "name": "jobs/1"}],
             "nextPageToken": "tok2"},
            {"batchPredictionJobs": [{"displayName": "pw-a01-111111111111", "name": "jobs/2"}]},
        ]
        with mock.patch.object(batch, "api", side_effect=pages) as api:
            found = batch.find_job("pw-a01-111111111111")
        self.assertEqual(found["name"], "jobs/2")
        self.assertEqual(api.call_count, 2)
        self.assertIn("pageToken=tok2", api.call_args_list[1].args[1])

    def test_token_raises_on_nonzero_exit_or_empty_output(self):
        for module in (batch, analyze):
            with self.subTest(module=module.__name__):
                bad = mock.Mock(returncode=1, stdout="", stderr="not logged in")
                with mock.patch.object(module.subprocess, "run", return_value=bad), \
                        self.assertRaisesRegex(RuntimeError, "not logged in"):
                    module.token()

    def test_project_id_validation_enforced_across_cloud_entrypoints(self):
        bad = "bad; DROP TABLE x"
        with mock.patch.object(batch, "PROJECT", bad):
            with self.assertRaises(ValueError):
                batch.api("GET", "https://example.invalid")
            with self.assertRaises(ValueError):
                session.bq_load("pass_a", [{"cve": "CVE-2099-6003"}])
            with self.assertRaises(ValueError):
                score_agreement.load_pass("pass_a")
        with mock.patch.object(make_datasheet, "P", bad):
            with self.assertRaises(ValueError):
                make_datasheet.q("SELECT 1")

    def test_governor_counts_retry_exhausted_cves_as_no_longer_future_spend(self):
        state = {
            "measured": {"pass_a": 1.0, "pass_b": 1.0, "pass_c": 1.0},
            "shards": [
                {
                    "id": "a01", "stage": "pass_a", "status": "harvested",
                    "harvested": 90, "retry_exhausted_cves": [f"CVE-2099-{i}" for i in range(10)],
                },
            ],
        }
        with mock.patch.object(governor.ledger, "totals", return_value={"thb": 90.0}), \
                mock.patch.object(governor.ledger, "recorded_rows", return_value={"by_attempt": {}, "by_shard": {}}):
            projected = governor.project(state, 100, conflict_rate=0)
        self.assertEqual(projected["remaining"]["pass_a"], 0)
        self.assertEqual(projected["future_thb"], 100.0)


if __name__ == "__main__":
    unittest.main()
