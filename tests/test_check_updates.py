import datetime as dt
import importlib.util
from pathlib import Path
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def _load_check_updates():
    path = ROOT / ".claude" / "skills" / "checking-repo-updates" / "check_updates.py"
    spec = importlib.util.spec_from_file_location("check_updates", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_updates = _load_check_updates()


class CheckUpdatesSlotTests(unittest.TestCase):
    def test_previous_slot_resolves_across_midnight_and_deduplicates_times(self):
        # 2026-12-26 06:00 Asia/Bangkok == 2026-12-25 23:00 UTC
        now = dt.datetime(2026, 12, 25, 23, 0, tzinfo=dt.timezone.utc)
        got = check_updates.previous_slot(now, "05:45,12:45", "Asia/Bangkok")
        # Current slot is 2026-12-26 05:45+07; previous is 2026-12-25 12:45+07 == 05:45Z
        self.assertEqual(got, dt.datetime(2026, 12, 25, 5, 45, tzinfo=dt.timezone.utc))

        # Duplicate slot entries must not collapse previous slot onto current slot.
        dup = check_updates.previous_slot(now, "05:45,05:45,12:45", "Asia/Bangkok")
        self.assertEqual(dup, got)

    def test_previous_slot_rejects_empty_slots(self):
        now = dt.datetime(2026, 12, 26, 0, 0, tzinfo=dt.timezone.utc)
        with self.assertRaises(ValueError):
            check_updates.previous_slot(now, " , ", "UTC")


class CheckUpdatesCiTests(unittest.TestCase):
    def test_passing_rerun_supersedes_older_failed_check_run(self):
        resp = {
            "total_count": 2,
            "check_runs": [
                {"id": 100, "name": "unittest (3.12)", "status": "completed", "conclusion": "failure"},
                {"id": 200, "name": "unittest (3.12)", "status": "completed", "conclusion": "success"},
            ],
        }
        with mock.patch.object(check_updates, "api", return_value=resp) as api:
            state = check_updates.ci("TayR-D/patchwork-cve", "abc123")
        self.assertEqual(state, {"state": "passing"})
        self.assertIn("filter=latest", api.call_args.args[0])

    def test_ci_paginates_across_multiple_check_run_pages(self):
        page1 = {
            "total_count": 101,
            "check_runs": [
                {"id": i, "name": f"job-{i}", "status": "completed", "conclusion": "success"}
                for i in range(100)
            ],
        }
        page2 = {
            "total_count": 101,
            "check_runs": [
                {"id": 100, "name": "job-fail", "status": "completed", "conclusion": "failure"}
            ],
        }
        with mock.patch.object(check_updates, "api", side_effect=[page1, page2]) as api:
            state = check_updates.ci("TayR-D/patchwork-cve", "abc123")
        self.assertEqual(api.call_count, 2)
        self.assertEqual(state, {"state": "failing", "failed": ["job-fail"]})


class CheckUpdatesCollectAndCliTests(unittest.TestCase):
    def test_collect_handles_deleted_users_and_encodes_branch_names(self):
        since = dt.datetime(2026, 12, 25, 0, 0, tzinfo=dt.timezone.utc)
        seen_paths = []

        def fake_api(path):
            seen_paths.append(path)
            if path == "repos/o/r":
                return {"default_branch": "release/v1"}
            if path == "repos/o/r/commits/release%2Fv1":
                return {"sha": "deadbeef"}
            if path.startswith("repos/o/r/commits?sha=release%2Fv1"):
                return [{"sha": "deadbeef", "commit": {"author": None, "message": "init\nbody"}}]
            if path.startswith("repos/o/r/pulls?state=open"):
                return [{"number": 1}]
            if path.startswith("repos/o/r/issues?state=all"):
                return [{"number": 2, "title": "bug", "user": None, "state": "open",
                         "created_at": "2026-12-25T12:00:00Z", "html_url": "https://gh/i/2"}]
            if path.startswith("repos/o/r/issues/comments"):
                return [{"issue_url": "https://api/issues/2", "user": None,
                         "updated_at": "2026-12-25T13:00:00Z", "body": "hi", "html_url": "https://gh/c/1"}]
            if path.startswith("repos/o/r/pulls/comments"):
                return []
            if path == "repos/o/r/pulls/1":
                return {
                    "number": 1, "title": "fix", "user": None, "html_url": "https://gh/p/1",
                    "state": "open", "merged_at": None, "draft": False,
                    "created_at": "2026-12-25T10:00:00Z", "closed_at": None,
                    "updated_at": "2026-12-25T11:00:00Z",
                    "head": {"sha": "beefcafe", "repo": None},
                    "base": {"repo": {"full_name": "o/r"}},
                    "changed_files": 1, "additions": 2, "deletions": 1,
                    "mergeable": True, "body": None,
                }
            if path.startswith("repos/o/r/pulls/1/reviews"):
                return [{"state": "COMMENTED", "user": None,
                         "submitted_at": "2026-12-25T14:00:00Z", "body": "ok", "html_url": "https://gh/r/1"}]
            if path.startswith("repos/o/r/pulls/1/commits"):
                return [{"commit": {"committer": None}}]
            if "check-runs" in path:
                return {"total_count": 0, "check_runs": []}
            if path.startswith("repos/o/r/releases"):
                return []
            raise AssertionError(f"unexpected api call: {path}")

        with mock.patch.object(check_updates, "api", side_effect=fake_api):
            result = check_updates.collect("o/r", since)

        self.assertEqual(result["issues"][0]["author"], "ghost")
        self.assertEqual(result["pulls"][0]["author"], "ghost")
        self.assertEqual(result["pulls"][0]["commits_since"], 0)
        self.assertEqual(result["commits"][0]["author"], "unknown")
        self.assertEqual([t["author"] for t in result["comments_and_reviews"]], ["ghost", "ghost"])
        self.assertTrue(any("release%2Fv1" in p for p in seen_paths))

    def test_cli_validates_repo_since_tz_and_accepts_lowercase_z(self):
        with mock.patch("sys.stderr"):
            for bad_argv in (
                ["--repo", "not-a-repo"],
                ["--since", "not-a-date"],
                ["--since", "2026-12-22T06:00:00"],
                ["--slots", "05:45", "--tz", "No/Such_Zone"],
            ):
                with self.subTest(argv=bad_argv), self.assertRaises(SystemExit) as cm:
                    check_updates.main(bad_argv)
                self.assertEqual(cm.exception.code, 2)

        with mock.patch.object(check_updates, "collect", return_value={"ok": True}) as collect, \
                mock.patch("builtins.print"):
            rc = check_updates.main(["--since", "2026-12-22T06:00:00z"])
        self.assertEqual(rc, 0)
        self.assertEqual(
            collect.call_args.args[1],
            dt.datetime(2026, 12, 22, 6, 0, tzinfo=dt.timezone.utc),
        )


if __name__ == "__main__":
    unittest.main()
