# Patchwork — reliability audit

100 rows were drawn stratified across every `label_source` and spread over ecosystems, plus
automated checks run over all 16,597 rows. The exact 100-row sample behind the v1.0 figures is now
published at [`audit/v1.0_audit_sample.json`](audit/v1.0_audit_sample.json) (see
[`audit/README.md`](audit/README.md)). Its draw is still not reproducible because selection depended
on unpinned BigQuery row ordering, and 5 of the 100 rows reflect pre-adjudication state relative to
the final v1.0 release. Treat the manual checks below as a disclosed spot check, not a precision
estimate.

For future audits, `pipeline/make_audit_sample.py` defines a deterministic method and records the
source file hash, seed, and selected records:

```bash
python3 pipeline/make_audit_sample.py patchwork-cve.jsonl.gz \
  --output out/audit_sample.json --size 100
```

This creates a new sample; it does not recreate or substantiate the unpublished v1.0 sample.

## Manual review

Six adjudicated rows — the hardest cases, where the two models genuinely disagreed — were read
line-by-line against their actual diffs:

| CVE | Final | Verdict |
|---|---|---|
| CVE-2021-4146 | CWE-1284 | Correct. Chosen over Pro's vague CWE-840; the patch validates a quantity. |
| CVE-2025-58769 | CWE-22 | Defensible, arguable. CWE-73 is arguably more precise for PHP stream-wrapper abuse; CWE-22 matches the advisory. |
| CVE-2022-46164 | CWE-1321 | Correct, and notable: Pro assigned CWE-1336 (template engines) to plain prototype pollution. The blind adjudicator overrode it in favour of Flash. |
| CVE-2022-24278 | CWE-159 | Sound. The advisory's CWE-22 looks wrong for a sanitisation-bypass. |
| CVE-2020-15157 | CWE-522 | Correct. More specific than Pro's CWE-200, and matches the advisory. |
| CVE-2026-22175 | CWE-184 | Correct for an allowlist bypass via shell multiplexers. |

5 of 6 clearly correct, 1 defensible. Small sample — treat as a spot check, not a precision estimate.

## Automated checks (all 16,597 rows)

| check | count | rate | disposition |
|---|---:|---:|---|
| Pro refused (`analyzable=false`) | 693 | 4.2% | expected — honest refusals are kept, not dropped |
| **Pro refused with non-empty `cwe_final`** | **693** | **4.2%** | **schema defect (692 `CWE-\d+` incl. 30 `CWE-0`, plus 1 `CWE-no-vulnerability`)** |
| Flash refused while Pro accepted | 88 | 0.5% | 781 total rows (4.7%) have at least one model refusal |
| adjudicated rows with contradictory `adj_chose` vs CWE | 73 (72 norm.) | 2.1% of adj | raw string compare (`72` after `CWE-089`→`CWE-89`); 236 adj rows also had a refusal input |
| `cwe_final` absent from MITRE CWE 4.20 View 1000 | 45 | 0.3% | 30 `CWE-0`, 1 `CWE-no-vulnerability`, plus CWE Categories (e.g. `CWE-840`) |
| empty detection heuristic | 248 | 1.5% | disclosed limitation |
| no Pass B cross-check | 22 | 0.13% | labelled `single_model_unverified` |
| rows with no final label | 0 | 0% | resolved |

### The refusal defect — read this before using `cwe_final`

`cwe_primary` was a **required** field in the analysis schema. When the model set
`analyzable=false` — declining to analyse a diff it could not interpret — the schema still forced it
to emit a CWE. All 693 Pro-refused rows carry a non-empty `cwe_final` (692 numeric `CWE-*` IDs plus
`CVE-2013-1756` carrying `CWE-no-vulnerability`), and 88 additional rows carry a Flash refusal while
top-level `analyzable` (Pro) is `true`.

`analyzable` is surfaced as a top-level column for exactly this reason.
**Filter `WHERE analyzable` before trusting `cwe_final`.** The labels are retained rather than nulled
because they may still carry signal, but they are not cross-check-backed and should not be treated as
ground truth. The current pipeline makes `cwe_primary` optional on refusal and prevents refused,
malformed, incomplete, or unknown-CWE responses from contributing a final label. This corrects
future builds; it does not retroactively change the v1.0 files described above.

## Agreement with published advisory CWEs (audited sample)

exact 46%, sibling 16%, more_specific 10%, more_general 2%, conflict 19%, missing 7%.

Divergence from the advisory is **not** an error rate. Advisory CWEs are frequently coarse or
reporter-assigned, and the manual review above found at least one case (CVE-2022-24278) where the
model's label is better than the advisory's. This is reported as disagreement, not accuracy.

Conversely, because advisory CWEs and summaries are included in the analysis prompts, Pro–Flash
agreement may be partially anchored on the advisory: among `analyzable=true` rows in v1.0, exact
Pro–Flash match is 70.3% (80.0% compatible) when `advisory_cwe` is present (n=14,866) vs 55.8%
(70.2% compatible) when absent (n=1,038). This observational gap motivates a blind-from-advisory
ablation before treating inter-model agreement as independent accuracy.

## Leakage control

662 patch hashes are shared by more than one CVE (one commit often fixes several advisories). Those
rows are real and are kept, and the v1.0 train/eval split is **group-aware over `patch_sha256`**:
**0 exact patch hashes span both splits.** However, aggregate patch hashes differ when one row has
commits `[A]` and another has `[A, B]`, leaving **17 shared first-fix commits** across splits (63
total rows, 19 in `eval`), along with **79.2% repository overlap** (1,180/1,490) and **74.2%
package overlap** (1,105/1,490) in `eval`. Downstream benchmarks measuring zero-shot project
generalization should regroup by commit lineage and repository/package.
