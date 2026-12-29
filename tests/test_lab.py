"""End-to-end tests: the scenario, the reference solution and the acceptance checks.

Run with:  python -m unittest discover -s tests -v
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from checks import verify as checker  # noqa: E402
from lab import build_scenario  # noqa: E402
from solution import analyze as solution  # noqa: E402
from tests import bad_submissions  # noqa: E402


def digest_tree(path: Path) -> str:
    """One hash over every file name and every byte under `path`."""
    total = hashlib.sha256()
    for item in sorted(p for p in path.rglob("*") if p.is_file()):
        total.update(str(item.relative_to(path)).replace(os.sep, "/").encode("utf-8"))
        total.update(b"\0")
        total.update(item.read_bytes())
    return total.hexdigest()


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_DIR"] = str(repo)
    return subprocess.run(["git", *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def run_reference(out: Path) -> dict:
    manifest = json.loads((out / "evidence_manifest.json").read_text(encoding="utf-8"))
    return solution.analyze(out / "evidence.git", out / "push_log.jsonl", manifest["ioc"], manifest["default_branch"],
                            manifest["forge_committer_email"], 900, out / "evidence_manifest.json")


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="lab-test-"))
        cls.out = cls.tmp / "first"
        build_scenario.build(cls.out)
        cls.repo = cls.out / "evidence.git"
        cls.truth = json.loads((cls.out / "ground_truth.json").read_text(encoding="utf-8"))
        cls.digest_before = digest_tree(cls.repo)
        cls.findings = run_reference(cls.out)
        cls.digest_after = digest_tree(cls.repo)

    @classmethod
    def tearDownClass(cls):
        build_scenario.remove_tree(cls.tmp)

    def failed(self, findings: dict) -> set:
        results = checker.verify(findings, self.truth, self.repo, self.out / "push_log.jsonl")
        return {r["id"] for r in results if not r["passed"]}

    # -- the scenario -------------------------------------------------------
    def test_scenario_is_deterministic(self):
        second = self.tmp / "second"
        build_scenario.build(second)
        for name in ("ground_truth.json", "push_log.jsonl", "evidence_manifest.json"):
            self.assertEqual((self.out / name).read_bytes(), (second / name).read_bytes(), name)

    def test_build_ignores_the_users_git_configuration(self):
        hostile = self.tmp / "hostile.gitconfig"
        hostile.write_text("[user]\n\tname = Someone Else\n\temail = else@example.test\n[core]\n\tautocrlf = true\n"
                           "[init]\n\tdefaultBranch = trunk\n[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n", encoding="utf-8")
        overrides = {"GIT_CONFIG_GLOBAL": str(hostile), "GIT_AUTHOR_NAME": "Someone Else",
                     "GIT_COMMITTER_DATE": "2001-01-01T00:00:00Z", "GIT_AUTHOR_DATE": "2001-01-01T00:00:00Z"}
        saved = {k: os.environ.get(k) for k in overrides}
        os.environ.update(overrides)
        try:
            third = self.tmp / "third"
            build_scenario.build(third)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.assertEqual((self.out / "ground_truth.json").read_bytes(), (third / "ground_truth.json").read_bytes())

    def test_evidence_holds_no_unreachable_objects(self):
        proc = git(self.repo, "fsck", "--unreachable", "--no-reflogs")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertNotIn("unreachable", proc.stdout.decode())

    def test_ground_truth_agrees_with_repository_content(self):
        ioc = self.truth["ioc"]
        has = lambda sha: git(self.repo, "grep", "-q", "-F", "-e", ioc, sha).returncode == 0
        for sha in self.truth["attacker_commits"]:
            self.assertTrue(has(sha), "attacker commit without the indicator: " + sha)
        for sha in list(self.truth["benign_rewrites"]) + self.truth["genuine_cleanups"]:
            self.assertFalse(has(sha), "clean commit with the indicator: " + sha)
        for sha in self.truth["contaminated_legit_commits"]:
            self.assertTrue(has(sha))

    # -- the reference solution -----------------------------------------------
    def test_reference_solution_passes_every_check(self):
        self.assertEqual(self.failed(self.findings), set())

    def test_analysis_leaves_the_evidence_untouched(self):
        self.assertEqual(self.digest_before, self.digest_after)

    def test_legitimate_rewrites_are_explained_and_never_flagged(self):
        flagged = {a["sha"] for a in self.findings["attacker_commits"]}
        explained = {b["sha"]: b["kind"] for b in self.findings["benign_rewrites"]}
        for sha, kind in self.truth["benign_rewrites"].items():
            self.assertNotIn(sha, flagged, kind)
            self.assertIn(sha, explained, kind)
            self.assertNotEqual(explained[sha], "unexplained", kind)

    def test_timeline_does_not_fall_for_author_dates(self):
        self.assertEqual(self.findings["first_malicious_activity"]["time"], self.truth["first_malicious_activity"])
        self.assertEqual(self.findings["naive_timeline"]["time"], self.truth["naive_author_date_trap"])
        self.assertLess(self.truth["naive_author_date_trap"], self.truth["first_malicious_activity"])

    def test_committer_dates_are_corroborated_by_the_push_log(self):
        pushes = self.findings["push_log"]["attacker_pushes"]
        self.assertTrue(pushes)
        for push in pushes:
            self.assertTrue(0 <= push["seconds_after_committer_date"] <= 60, push)

    def test_without_the_push_log_the_solution_declines_to_guess(self):
        manifest = json.loads((self.out / "evidence_manifest.json").read_text(encoding="utf-8"))
        findings = solution.analyze(self.repo, None, manifest["ioc"], manifest["default_branch"], None, 900, None)
        self.assertEqual(self.failed(findings), {"C2", "C10"})
        self.assertEqual(sum(a["kind"] == "undetermined" for a in findings["attacker_commits"]), 6)
        self.assertEqual(findings["attribution"]["accounts"], [])

    def test_committed_reference_report_is_current(self):
        evidence = solution.Evidence(self.repo)
        try:
            too_old = evidence.version() < (2, 38)
        finally:
            evidence.close()
        if too_old:
            self.skipTest("merge simulation needs git 2.38 or newer")
        committed = (ROOT / "docs" / "reference_report.md").read_text(encoding="utf-8")
        self.assertEqual(solution.render_report(self.findings), committed)

    # -- the acceptance checks --------------------------------------------------
    def test_known_wrong_answers_are_rejected_for_the_right_reason(self):
        for name, (findings, expected) in bad_submissions.all_cases(self.repo, self.findings):
            with self.subTest(answer=name):
                self.assertEqual(self.failed(findings), expected)

    def test_malformed_submission_fails_without_crashing(self):
        results = checker.verify({"attacker_commits": "not a list"}, self.truth, self.repo, self.out / "push_log.jsonl")
        self.assertTrue(all(not r["passed"] for r in results))


if __name__ == "__main__":
    unittest.main(verbosity=2)
