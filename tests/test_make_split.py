from collections import Counter
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))

import make_split


class LineageSplitTests(unittest.TestCase):
    def _row(self, cve, *, patch_sha, owner="org", repo="repo", fix_sha="aaa",
             patch_commits=None, osv_id=None, all_cves=None, ecosystem="PyPI",
             packages=None, published="2024-01-01"):
        return {
            "cve": cve,
            "osv_id": osv_id or f"GHSA-{cve}",
            "ecosystem": ecosystem,
            "packages": packages if packages is not None else [repo],
            "published": published,
            "repo_owner": owner,
            "repo_name": repo,
            "fix_sha": fix_sha,
            "patch_sha256": patch_sha,
            "patch_commits": patch_commits or [{"owner": owner, "repo": repo, "sha": fix_sha}],
            "all_cves": all_cves or [cve],
        }

    def test_overlapping_multi_commit_rows_land_in_same_split(self):
        # Different aggregate patch_sha256 ([A] vs [A, B]) must still stay together.
        rows = [
            self._row("CVE-2024-0001", patch_sha="h1", fix_sha="aaa",
                      patch_commits=[{"owner": "Org", "repo": "App", "sha": "AAA"}]),
            self._row("CVE-2024-0002", patch_sha="h2", fix_sha="bbb",
                      patch_commits=[
                          {"owner": "org", "repo": "app", "sha": "aaa"},
                          {"owner": "org", "repo": "app", "sha": "bbb"},
                      ]),
            self._row("CVE-2024-0003", patch_sha="h3", fix_sha="ccc",
                      patch_commits=[{"owner": "org", "repo": "app", "sha": "bbb"}]),
        ]
        assignments = make_split.assign_splits(rows, eval_pct=50)
        by_cve = {a["cve"]: a for a in assignments}
        self.assertEqual(
            {by_cve[c]["split"] for c in ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003")},
            {by_cve["CVE-2024-0001"]["split"]},
        )
        self.assertEqual(by_cve["CVE-2024-0001"]["lineage_group_size"], 3)
        make_split.verify_no_leakage(assignments, rows)

    def test_shared_alias_or_osv_id_lands_in_same_split(self):
        rows = [
            self._row("CVE-2024-0010", patch_sha="p1", fix_sha="111",
                      osv_id="GHSA-shared", all_cves=["CVE-2024-0010", "CVE-2024-0011"]),
            self._row("CVE-2024-0011", patch_sha="p2", fix_sha="222",
                      osv_id="GHSA-other", all_cves=["CVE-2024-0011"]),
        ]
        assignments = make_split.assign_splits(rows, eval_pct=50)
        self.assertEqual(assignments[0]["split"], assignments[1]["split"])
        make_split.verify_no_leakage(assignments, rows)

    def test_project_split_prevents_repo_and_package_overlap(self):
        rows = [
            self._row("CVE-2024-0100", patch_sha="pa", owner="Acme", repo="Core",
                      fix_sha="111", packages=["acme-core"]),
            self._row("CVE-2024-0101", patch_sha="pb", owner="acme", repo="core",
                      fix_sha="222", packages=["acme-extra"]),
            self._row("CVE-2024-0102", patch_sha="pc", owner="mirror", repo="fork",
                      fix_sha="333", packages=["acme-extra"]),
            self._row("CVE-2024-0103", patch_sha="pd", owner="other", repo="lib",
                      fix_sha="444", packages=["other-lib"]),
        ]
        assignments = make_split.assign_splits(rows, eval_pct=50)
        by_cve = {a["cve"]: a for a in assignments}
        self.assertEqual(
            {by_cve[c]["split_project"] for c in ("CVE-2024-0100", "CVE-2024-0101", "CVE-2024-0102")},
            {by_cve["CVE-2024-0100"]["split_project"]},
        )
        make_split.verify_no_leakage(assignments, rows)

    def test_temporal_split_keeps_shared_commit_components_together(self):
        rows = [
            self._row("CVE-2023-0200", patch_sha="t1", fix_sha="abc", published="2023-05-01"),
            self._row("CVE-2026-0201", patch_sha="t2", fix_sha="abc", published="2026-02-01"),
            self._row("CVE-2022-0202", patch_sha="t3", fix_sha="def", published="2022-01-01"),
        ]
        assignments = make_split.assign_splits(rows, temporal_eval_year=2026)
        by_cve = {a["cve"]: a for a in assignments}
        self.assertEqual(by_cve["CVE-2023-0200"]["split_temporal"], "eval")
        self.assertEqual(by_cve["CVE-2026-0201"]["split_temporal"], "eval")
        self.assertEqual(by_cve["CVE-2022-0202"]["split_temporal"], "train")
        make_split.verify_no_leakage(assignments, rows)

    def test_verify_no_leakage_raises_on_cross_split_commit(self):
        rows = [
            self._row("CVE-2024-0300", patch_sha="x1", fix_sha="same"),
            self._row("CVE-2024-0301", patch_sha="x2", fix_sha="same"),
        ]
        bad_assignments = [
            {"cve": "CVE-2024-0300", "split": "train", "split_project": "train", "split_temporal": "train"},
            {"cve": "CVE-2024-0301", "split": "eval", "split_project": "train", "split_temporal": "train"},
        ]
        with self.assertRaisesRegex(RuntimeError, "split leakage check failed"):
            make_split.verify_no_leakage(bad_assignments, rows)

    def test_build_join_sql_is_idempotent_with_existing_split_columns(self):
        first = make_split.build_join_sql("my-project-123", ["cve", "patch_sha256"])
        self.assertNotIn("EXCEPT", first)
        rerun = make_split.build_join_sql(
            "my-project-123", ["cve", "patch_sha256", "dup_group_size", "split"]
        )
        self.assertIn("b.* EXCEPT (dup_group_size, split)", rerun)

    def test_pinned_rows_keep_their_released_side(self):
        rows = [self._row(f"CVE-2024-{i:04d}", patch_sha=f"p{i}", fix_sha=f"s{i}")
                for i in range(1, 41)]
        pins = {row["cve"]: ("eval" if i % 2 else "train") for i, row in enumerate(rows)}
        for eval_pct in (0, 100):
            got = make_split.assign_splits(rows, eval_pct=eval_pct, pins=pins)
            self.assertEqual({a["cve"]: a["split"] for a in got}, pins)

    def test_new_row_inherits_side_of_pinned_component(self):
        rows = [
            self._row("CVE-2024-0001", patch_sha="h1", fix_sha="aaa"),
            self._row("CVE-2023-0001", patch_sha="h2", fix_sha="aaa"),
        ]
        for side, eval_pct in (("train", 100), ("eval", 0)):
            got = make_split.assign_splits(
                rows, eval_pct=eval_pct, pins={"CVE-2024-0001": side})
            self.assertEqual({a["split"] for a in got}, {side})

    def test_component_with_conflicting_pins_goes_to_train(self):
        rows = [
            self._row("CVE-2024-0001", patch_sha="h1", fix_sha="aaa"),
            self._row("CVE-2024-0002", patch_sha="h2", fix_sha="aaa"),
        ]
        got = make_split.assign_splits(
            rows, eval_pct=100, pins={"CVE-2024-0001": "train", "CVE-2024-0002": "eval"})
        self.assertEqual({a["split"] for a in got}, {"train"})
        make_split.verify_no_leakage(got, rows)

    def test_pin_is_found_through_alias_when_primary_cve_changes(self):
        rows = [self._row("CVE-2023-0001", patch_sha="h1",
                          all_cves=["CVE-2023-0001", "CVE-2024-0002"])]
        got = make_split.assign_splits(rows, eval_pct=100, pins={"CVE-2024-0002": "train"})
        self.assertEqual(got[0]["split"], "train")

    def test_unpinned_components_still_use_the_hash(self):
        rows = [self._row("CVE-2025-0001", patch_sha="h1")]
        for side, eval_pct in (("train", 0), ("eval", 100)):
            got = make_split.assign_splits(
                rows, eval_pct=eval_pct, pins={"CVE-2024-9999": "train"})
            self.assertEqual(got[0]["split"], side)

    def test_v1_pins_file_matches_released_counts(self):
        pins = make_split.load_pins(ROOT / "splits" / "v1.0.csv")
        self.assertEqual(Counter(pins.values()), {"train": 15107, "eval": 1490})

    def test_load_pins_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pins.csv"
            with self.assertRaises(FileNotFoundError):
                make_split.load_pins(path)
            for body in ("cve,split\n", "cve,side\nCVE-2024-0001,eval\n",
                         "cve,split\nCVE-2024-0001,test\n",
                         "cve,split\nnot-a-cve,eval\n",
                         "cve,split\nCVE-2024-0001,eval\nCVE-2024-0001,train\n"):
                path.write_text(body, encoding="utf-8")
                with self.subTest(body=body), self.assertRaises(ValueError):
                    make_split.load_pins(path)

    def test_next_pins_carry_forward_absent_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pins.csv"
            old = {"CVE-2024-0001": "eval", "CVE-2024-0002": "eval"}
            assignments = [{"cve": "CVE-2024-0002", "split": "train"},
                           {"cve": "CVE-2024-0003", "split": "eval"}]
            make_split.write_pins(path, old, assignments)
            self.assertEqual(make_split.load_pins(path), {
                "CVE-2024-0001": "eval", "CVE-2024-0002": "train", "CVE-2024-0003": "eval"})


if __name__ == "__main__":
    unittest.main()
