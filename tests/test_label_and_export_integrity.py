import concurrent.futures as cf
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))

import adjudicate
import analyze
import build_corpus
import cwe_rel
import export
import fetch_patches


def _load_fetch_full():
    spec = importlib.util.spec_from_file_location("fetch_full_pr5", ROOT / "fetch_full.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetch_full = _load_fetch_full()


class CweNormalizationAndAdjudicationBindingTests(unittest.TestCase):
    def test_cwe_norm_strips_leading_zeros_and_rejects_zero_or_text(self):
        self.assertEqual(cwe_rel.norm("CWE-089"), "CWE-89")
        self.assertEqual(cwe_rel.norm("089"), "CWE-89")
        self.assertEqual(cwe_rel.relation("CWE-89", "CWE-089"), "exact")
        self.assertIsNone(cwe_rel.norm("CWE-0"))
        self.assertIsNone(cwe_rel.norm("0"))
        self.assertIsNone(cwe_rel.norm("CWE-no-vulnerability"))

    def test_sql_cwe_normalization_strips_leading_zeros(self):
        sql = export.normalized_json_cwe_sql("p", "cwe_primary")
        self.assertIn("REGEXP_EXTRACT", sql)
        self.assertIn("(?:CWE-)?0*([1-9][0-9]*)", sql)

    def test_final_sql_binds_adj_chose_to_deterministic_md5_slot(self):
        self.assertIn("TO_HEX(MD5(c.cve))", export.FINAL_SQL)
        self.assertIn("adj.adj_chose = 'analysis_1'", export.FINAL_SQL)
        self.assertIn("adj.adj_chose = 'analysis_2'", export.FINAL_SQL)
        self.assertIn("adj.adj_chose = 'neither'", export.FINAL_SQL)

    def test_md5_last_hex_digit_parity_matches_adjudicate_flip(self):
        for i in range(100):
            cve = f"CVE-2026-{1000 + i}"
            digest = hashlib.md5(cve.encode()).hexdigest()
            py_flip = int(digest, 16) % 2 == 1
            sql_equiv_flip = int(digest[31], 16) % 2 == 1
            self.assertEqual(py_flip, sql_equiv_flip)


class ExportValidationAndHardeningTests(unittest.TestCase):
    def _base(self, raw=b"patch"):
        cand = {
            "cve": "CVE-2099-5001", "n_commits": 1,
            "commits": [{"owner": "org", "repo": "repo", "sha": "abc"}],
        }
        status = {
            "cve": "CVE-2099-5001", "status": "ok",
            "n_fetched": 1, "n_commits": 1,
            "patch_format": "github-commit-dot-patch-v1",
            "patch_representation": "github_commit_patch",
            "patch_joiner": "LF",
            "patch_max_bytes_per_commit": 512_000,
            "patch_sha256": hashlib.sha256(raw).hexdigest(),
            "patch_truncated": False, "patch_partial_fetch": False, "patch_complete": True,
            "patch_commits": [{
                "position": 0, "owner": "org", "repo": "repo", "sha": "abc",
                "included": True, "fetch_status": "ok",
                "bytes_kept": len(raw),
                "collected_sha256": hashlib.sha256(raw).hexdigest(),
            }],
        }
        return cand, status, raw

    def test_release_metadata_rejects_inconsistent_position_bytes_or_part_hash(self):
        cand, status, raw = self._base()
        self.assertIsNotNone(export.release_patch_metadata(cand, status, raw))

        bad_pos = json.loads(json.dumps(status))
        bad_pos["patch_commits"][0]["position"] = 42
        self.assertIsNone(export.release_patch_metadata(cand, bad_pos, raw))

        bad_bool = json.loads(json.dumps(status))
        bad_bool["patch_commits"][0]["position"] = False
        self.assertIsNone(export.release_patch_metadata(cand, bad_bool, raw))

        bad_bytes = json.loads(json.dumps(status))
        bad_bytes["patch_commits"][0]["bytes_kept"] = 999
        self.assertIsNone(export.release_patch_metadata(cand, bad_bytes, raw))

        bad_hash = json.loads(json.dumps(status))
        bad_hash["patch_commits"][0]["collected_sha256"] = "0" * 64
        self.assertIsNone(export.release_patch_metadata(cand, bad_hash, raw))

    def test_export_raises_when_gcloud_copy_fails(self):
        failed = mock.Mock(returncode=1, stderr="copy failed")
        ok = mock.Mock(returncode=0, stderr="")
        with mock.patch.object(export, "bq"), \
                mock.patch.object(export.subprocess, "run", side_effect=[ok, failed]), \
                self.assertRaisesRegex(RuntimeError, "copy failed"):
            export.export("dataset_final", "patchwork-cve")

    def test_bq_rejects_invalid_project_id(self):
        with mock.patch.object(export, "P", "bad; DROP TABLE x;"), \
                self.assertRaises(ValueError):
            export.bq("query", "SELECT 1")


class PatchTrimmingPromptAndUrlSafetyTests(unittest.TestCase):
    def test_trim_patch_drops_top_level_vendor_and_measures_utf8_bytes(self):
        patch = (
            "diff --git a/vendor/lib.go b/vendor/lib.go\n+x\n"
            "diff --git a/node_modules/pkg/index.js b/node_modules/pkg/index.js\n+y\n"
            "diff --git a/app.py b/app.py\n+αβγδ\n"
        )
        trimmed, dropped, _ = analyze.trim_patch(patch, budget=1000)
        self.assertEqual(dropped, 2)
        self.assertNotIn("vendor/lib.go", trimmed)
        self.assertNotIn("node_modules/", trimmed)
        self.assertIn("app.py", trimmed)

    def test_multi_commit_headers_list_all_commits(self):
        row = {
            "cve": "CVE-2099-5002", "ecosystem": "PyPI", "packages": ["demo"],
            "commits": [
                {"owner": "org", "repo": "r1", "sha": "aaaaaaaaaaaa1111"},
                {"owner": "org", "repo": "r2", "sha": "bbbbbbbbbbbb2222"},
            ],
        }
        prompt, meta = analyze.build_prompt(row, "diff --git a/a b/a\n+x\n")
        self.assertIn("FIX COMMITS (2): org/r1@aaaaaaaaaaaa, org/r2@bbbbbbbbbbbb", prompt)
        self.assertEqual(meta["patch_bytes"], len("diff --git a/a b/a\n+x\n".encode("utf-8")))

        body, _ = adjudicate.build_adj_request(
            row, {"cwe_primary": "CWE-79"}, {"cwe_primary": "CWE-89"}, "diff --git a/a b/a\n+x\n"
        )
        self.assertIn("FIX COMMITS (2): org/r1@aaaaaaaaaaaa, org/r2@bbbbbbbbbbbb",
                      body["contents"][0]["parts"][0]["text"])

    def test_fetch_full_rejects_url_injection_and_boolean_positions(self):
        with self.assertRaises(ValueError):
            fetch_full.patch_url("evil.com@", "repo", "abcdef")
        with self.assertRaises(ValueError):
            fetch_full.patch_url("..", "repo", "abcdef")
        with self.assertRaises(ValueError):
            fetch_full.patch_url("org", "repo", "abc?foo=1")

        bad_row = {
            "cve": "CVE-2099-5003",
            "patch_format": fetch_full.PATCH_FORMAT,
            "patch_commits": [{
                "position": True, "owner": "org", "repo": "repo", "sha": "abc",
            }],
        }
        body, status = fetch_full.reconstruct(bad_row)
        self.assertIsNone(body)
        self.assertEqual(status, "invalid_provenance")

    def test_fetch_patches_records_invalid_commit_without_aborting_batch(self):
        bad_row = {
            "cve": "CVE-2099-5004",
            "n_commits": 1,
            "commits": [{"owner": "org", "repo": "r?x", "sha": "abcdef"}],
        }
        good_row = {
            "cve": "CVE-2099-5005",
            "n_commits": 1,
            "commits": [{"owner": "org", "repo": "repo", "sha": "abcdef"}],
        }
        fetched_urls = []

        def fake_fetch(url, timeout=45, tries=3, token=None):
            fetched_urls.append(url)
            return b"diff --git a/a b/a\n+ok\n", None

        with tempfile.TemporaryDirectory() as patch_dir, \
                mock.patch.object(fetch_patches, "PATCH_DIR", patch_dir), \
                mock.patch.object(fetch_patches, "fetch_one", side_effect=fake_fetch), \
                cf.ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(fetch_patches.process, [bad_row, good_row]))
            good_patch = Path(patch_dir, "CVE-2099-5005.patch").read_bytes()
            bad_exists = Path(patch_dir, "CVE-2099-5004.patch").exists()

        self.assertEqual(fetched_urls, ["https://github.com/org/repo/commit/abcdef.patch"])
        self.assertFalse(bad_exists)
        self.assertEqual(good_patch, b"diff --git a/a b/a\n+ok\n")
        self.assertEqual(results[0]["status"], "failed")
        self.assertEqual(results[0]["errors"], ["invalid_commit_url"])
        self.assertEqual(results[0]["patch_commits"][0]["fetch_error"], "invalid_commit_url")
        self.assertFalse(results[0]["patch_commits"][0]["included"])
        self.assertEqual(results[1]["status"], "ok")

    def test_corpus_cache_defaults_inside_repo_out_dir(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(build_corpus, "R", directory), \
                    mock.patch.dict(build_corpus.os.environ, {}, clear=True):
                cache = build_corpus.cache_dir()
        self.assertEqual(cache, str(Path(directory) / "out" / "osv_cache"))


if __name__ == "__main__":
    unittest.main()
