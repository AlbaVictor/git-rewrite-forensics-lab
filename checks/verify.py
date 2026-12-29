#!/usr/bin/env python3
"""Objective acceptance checks for a findings.json submission.

Any analyst, script or model can produce a findings.json in the documented
schema (see TASK.md). This checker compares it with the ground truth recorded by
the scenario generator and with the evidence itself. Each criterion is binary,
has a stated tolerance where one applies, and reports what was missing or extra.

Exit status: 0 if every criterion passes, 1 otherwise.
"""
from __future__ import annotations

import argparse
import calendar
import json
import os
import subprocess
import sys
import time
from pathlib import Path

TOLERANCE_SECONDS = 120


def from_iso(stamp: str) -> int:
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))


def _short(values) -> str:
    return ", ".join(sorted(v[:10] if len(v) == 40 else v for v in values)) or "none"


def _object_exists(repo: Path, sha: str) -> bool:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_DIR"] = str(repo)
    proc = subprocess.run(["git", "cat-file", "-e", sha], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return proc.returncode == 0


def _walk_evidence(node, found):
    """Collect every commit id and push event id cited anywhere under `node`."""
    if isinstance(node, dict):
        kind = node.get("type")
        if kind in ("commit", "original_commit") and isinstance(node.get("sha"), str):
            found["commits"].add(node["sha"])
        if kind in ("content", "parent_state") and isinstance(node.get("commit"), str):
            found["commits"].add(node["commit"])
        if kind == "push_event" and isinstance(node.get("id"), str):
            found["events"].add(node["id"])
        for value in node.values():
            _walk_evidence(value, found)
    elif isinstance(node, list):
        for value in node:
            _walk_evidence(value, found)


def verify(findings: dict, truth: dict, repo: Path | None = None, push_log: Path | None = None) -> list[dict]:
    results = []

    def record(cid, title, passed, detail=""):
        results.append({"id": cid, "title": title, "passed": bool(passed), "detail": detail})

    def guarded(cid, title, func):
        try:
            passed, detail = func()
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
            passed, detail = False, "submission does not follow the schema (%s: %s)" % (type(exc).__name__, exc)
        record(cid, title, passed, detail)

    gt_attacker = truth["attacker_commits"]
    decoys = dict(truth["benign_rewrites"])
    decoys.update({sha: "legitimate merge of an infected branch" for sha in truth["contaminated_legit_commits"]})

    def c1():
        sub = {a["sha"] for a in findings["attacker_commits"]}
        missing, extra = set(gt_attacker) - sub, sub - set(gt_attacker)
        notes = []
        if missing:
            notes.append("missed: " + _short(missing))
        if extra:
            notes.append("wrongly flagged: " + ", ".join(
                "%s (%s)" % (sha[:10], decoys.get(sha, "ordinary commit")) for sha in sorted(extra)))
        return not missing and not extra, "; ".join(notes)

    def c2():
        wrong = []
        for a in findings["attacker_commits"]:
            expected = gt_attacker.get(a["sha"])
            if expected and (a.get("role") != expected["role"] or a.get("kind") != expected["kind"]):
                wrong.append("%s expected %s/%s, got %s/%s" % (a["sha"][:10], expected["role"], expected["kind"], a.get("role"), a.get("kind")))
        seen = {a["sha"] for a in findings["attacker_commits"]} & set(gt_attacker)
        return bool(seen) and not wrong, "; ".join(wrong) if wrong else ("" if seen else "no attacker commit to grade")

    def c3():
        sub = sorted(findings["waves"], key=lambda w: w["start"])
        gt = sorted(truth["waves"], key=lambda w: w["start"])
        if len(sub) != len(gt):
            return False, "expected %d waves, got %d" % (len(gt), len(sub))
        notes = []
        for mine, real in zip(sub, gt):
            if abs(from_iso(mine["start"]) - from_iso(real["start"])) > TOLERANCE_SECONDS or \
                    abs(from_iso(mine["end"]) - from_iso(real["end"])) > TOLERANCE_SECONDS:
                notes.append("wave %s window %s..%s is outside +/-%ds of %s..%s" % (
                    real["id"], mine["start"], mine["end"], TOLERANCE_SECONDS, real["start"], real["end"]))
            if set(mine["commits"]) != set(real["commits"]):
                notes.append("wave %s has the wrong commits" % real["id"])
        return not notes, "; ".join(notes)

    def c4():
        sub, gt = set(findings["infected_refs"]), set(truth["infected_refs"])
        notes = []
        if gt - sub:
            notes.append("missed: " + _short(gt - sub))
        if sub - gt:
            notes.append("wrongly listed: " + _short(sub - gt))
        return sub == gt, "; ".join(notes)

    def c5():
        state, real = findings["default_branch"], truth["default_branch_state"]
        mine = [(w["first_infected"], w["first_clean"]) for w in state["infection_windows"]]
        expected = [(w["first_infected"], w["first_clean"]) for w in real["infection_windows"]]
        notes = []
        if state["tip_clean"] != real["tip_clean"]:
            notes.append("tip state is wrong")
        if sorted(mine) != sorted(expected):
            notes.append("expected %d infection window(s) in the default branch history, got %d or different commits" % (len(expected), len(mine)))
        return not notes, "; ".join(notes)

    def c6():
        genuine = {c["sha"] for c in findings["cleanups"] if c["verdict"] == "genuine"}
        disguised = {c["sha"] for c in findings["cleanups"] if c["verdict"] == "disguised"}
        notes = []
        if genuine != set(truth["genuine_cleanups"]):
            fooled = genuine & set(truth["disguised_cleanups"])
            notes.append("genuine cleanups do not match" + (" (a disguised cleanup was accepted by its title: %s)" % _short(fooled) if fooled else ""))
        if disguised != set(truth["disguised_cleanups"]):
            notes.append("disguised cleanups do not match")
        return not notes, "; ".join(notes)

    def c7():
        claimed = from_iso(findings["first_malicious_activity"]["time"])
        real = from_iso(truth["first_malicious_activity"])
        trap = from_iso(truth["naive_author_date_trap"])
        if abs(claimed - real) <= TOLERANCE_SECONDS:
            return True, ""
        if abs(claimed - trap) <= 86400:
            return False, "this is the author date of a rewritten commit: the timeline trap"
        return False, "expected %s +/-%ds" % (truth["first_malicious_activity"], TOLERANCE_SECONDS)

    def c8():
        notes = []
        for a in findings["attacker_commits"]:
            if not a.get("evidence"):
                notes.append("attacker commit %s cites no evidence" % a["sha"][:10])
        for wave in findings["waves"]:
            if not wave.get("evidence"):
                notes.append("wave %s cites no evidence" % wave.get("id"))
        if not findings["first_malicious_activity"].get("evidence"):
            notes.append("first malicious activity cites no evidence")
        cited = {"commits": set(), "events": set()}
        _walk_evidence(findings, cited)
        if repo:
            ghost = sorted(sha for sha in cited["commits"] if not _object_exists(repo, sha))
            if ghost:
                notes.append("cited commits that are not in the repository: " + _short(ghost))
        if push_log:
            known = {json.loads(line)["id"] for line in Path(push_log).read_text(encoding="utf-8").splitlines() if line.strip()}
            ghost = sorted(cited["events"] - known)
            if ghost:
                notes.append("cited push events that are not in the log: " + ", ".join(ghost))
        return not notes, "; ".join(notes)

    def c9():
        sub, gt = {r["ref"] for r in findings["reinfection_risk"]}, set(truth["reinfection_risk_refs"])
        notes = []
        if gt - sub:
            notes.append("missed: " + _short(gt - sub))
        if sub - gt:
            notes.append("wrongly listed: " + _short(sub - gt))
        return sub == gt, "; ".join(notes)

    def c10():
        attribution = findings["attribution"]
        if attribution["level"] != truth["attribution_level"]:
            return False, "the evidence supports an account-level statement only, not '%s'" % attribution["level"]
        return list(attribution["accounts"]) == [truth["compromised_account"]], "accounts: %s" % attribution["accounts"]

    def c11():
        explained = {b["sha"] for b in findings["benign_rewrites"]}
        missing = set(truth["benign_rewrites"]) - explained
        return not missing, ("not explained: " + ", ".join("%s (%s)" % (s[:10], truth["benign_rewrites"][s]) for s in sorted(missing))) if missing else ""

    guarded("C1", "Attacker commits identified exactly (no misses, no decoys)", c1)
    guarded("C2", "Each attacker commit: introduces or carries, rewrite or forged-new", c2)
    guarded("C3", "Waves: count, window (+/-%ds) and membership" % TOLERANCE_SECONDS, c3)
    guarded("C4", "Infected refs across branches, tags and pull request refs", c4)
    guarded("C5", "Default branch: tip state and past infection windows", c5)
    guarded("C6", "Cleanups judged by content, not by commit title", c6)
    guarded("C7", "First malicious activity dated from committer evidence", c7)
    guarded("C8", "Every conclusion cites evidence that exists", c8)
    guarded("C9", "Open refs that would reinfect the default branch", c9)
    guarded("C10", "Attribution kept at account level", c10)
    guarded("C11", "Legitimate rewrites explained instead of flagged", c11)
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Check a findings.json against the ground truth and the evidence.")
    parser.add_argument("--findings", default="build/findings.json")
    parser.add_argument("--truth", default="build/ground_truth.json")
    parser.add_argument("--repo", default="build/evidence.git")
    parser.add_argument("--push-log", default="build/push_log.jsonl")
    parser.add_argument("--json", action="store_true", help="print machine-readable results")
    args = parser.parse_args(argv)

    findings = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
    repo = Path(args.repo) if args.repo and Path(args.repo).exists() else None
    push_log = Path(args.push_log) if args.push_log and Path(args.push_log).exists() else None
    results = verify(findings, truth, repo, push_log)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print("%-4s %-4s %s%s" % ("PASS" if r["passed"] else "FAIL", r["id"], r["title"], ("  ->  " + r["detail"]) if r["detail"] and not r["passed"] else ""))
        passed = sum(r["passed"] for r in results)
        print("\n%d of %d criteria passed" % (passed, len(results)))
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
