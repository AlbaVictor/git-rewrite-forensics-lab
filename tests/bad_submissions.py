"""Known-wrong answers.

Acceptance checks are only worth something if they reject plausible mistakes.
Each function below returns a findings document built the way a hurried analyst
(or a model) might build it, together with the criteria that must reject it.
"""
from __future__ import annotations

import copy
import os
import subprocess
import time
from pathlib import Path


def _iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _log(repo: Path) -> list[dict]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_DIR"] = str(repo)
    raw = subprocess.run(["git", "log", "--all", "--date=raw", "--format=%H%x1f%ae%x1f%ad%x1f%ce%x1f%cd%x1e"],
                         env=env, stdout=subprocess.PIPE, check=True).stdout.decode()
    rows = []
    for record in raw.split("\x1e"):
        record = record.strip()
        if record:
            sha, ae, ad, ce, cd = record.split("\x1f")
            rows.append({"sha": sha, "ae": ae, "at": int(ad.split()[0]), "ce": ce, "ct": int(cd.split()[0])})
    return rows


def identity_mismatch_only(repo: Path):
    """'Every commit whose committer is not its author is the attacker, and git log gives the dates.'"""
    flagged = [r for r in _log(repo) if r["ae"] != r["ce"]]
    start = min(r["at"] for r in flagged)
    findings = {
        "first_malicious_activity": {"time": _iso(start), "evidence": [{"type": "commit", "sha": flagged[0]["sha"]}]},
        "attacker_commits": [{"sha": r["sha"], "role": "introduces", "kind": "rewrite",
                              "evidence": [{"type": "commit", "sha": r["sha"]}]} for r in flagged],
        "waves": [{"id": 1, "start": _iso(start), "end": _iso(max(r["at"] for r in flagged)),
                   "commits": [r["sha"] for r in flagged], "evidence": [{"type": "commit", "sha": flagged[0]["sha"]}]}],
        "infected_refs": [],
        "default_branch": {"tip_clean": True, "infection_windows": []},
        "cleanups": [],
        "reinfection_risk": [],
        "benign_rewrites": [],
        "attribution": {"level": "person", "accounts": sorted({r["ce"].split("@")[0] for r in flagged})},
    }
    return findings, {"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C9", "C10", "C11"}


def any_date_skew(reference: dict):
    """'Every commit whose two dates differ was rewritten by the attacker.'"""
    findings = copy.deepcopy(reference)
    for benign in findings["benign_rewrites"]:
        findings["attacker_commits"].append({"sha": benign["sha"], "role": "introduces", "kind": "rewrite",
                                             "evidence": [{"type": "commit", "sha": benign["sha"]}]})
    findings["benign_rewrites"] = []
    return findings, {"C1", "C11"}


def author_date_timeline(reference: dict):
    """Correct commits, but dated with the author dates that `git log` prints."""
    findings = copy.deepcopy(reference)
    by_sha = {a["sha"]: a for a in findings["attacker_commits"]}
    findings["first_malicious_activity"]["time"] = findings["naive_timeline"]["time"]
    for wave in findings["waves"]:
        dates = sorted(by_sha[sha]["author_date"] for sha in wave["commits"])
        wave["start"], wave["end"] = dates[0], dates[-1]
    return findings, {"C3", "C7"}


def default_branch_only(reference: dict):
    """'The default branch is clean, so nothing is infected.' (What a code search would show.)"""
    findings = copy.deepcopy(reference)
    findings["infected_refs"] = []
    findings["reinfection_risk"] = []
    return findings, {"C4", "C9"}


def trusting_commit_titles(reference: dict):
    """A commit titled 'cleanup' is accepted as a cleanup."""
    findings = copy.deepcopy(reference)
    for cleanup in findings["cleanups"]:
        cleanup["verdict"] = "genuine"
    return findings, {"C6"}


def naming_a_person(reference: dict):
    """The owner of the account is named as the attacker."""
    findings = copy.deepcopy(reference)
    findings["attribution"]["level"] = "person"
    return findings, {"C10"}


def invented_evidence(reference: dict):
    """A conclusion is backed by a commit and a push event that do not exist."""
    findings = copy.deepcopy(reference)
    findings["attacker_commits"][0]["evidence"] += [{"type": "commit", "sha": "0123456789abcdef0123456789abcdef01234567"},
                                                    {"type": "push_event", "id": "evt-9999"}]
    return findings, {"C8"}


def all_cases(repo: Path, reference: dict):
    yield "identity_mismatch_only", identity_mismatch_only(repo)
    yield "any_date_skew", any_date_skew(reference)
    yield "author_date_timeline", author_date_timeline(reference)
    yield "default_branch_only", default_branch_only(reference)
    yield "trusting_commit_titles", trusting_commit_titles(reference)
    yield "naming_a_person", naming_a_person(reference)
    yield "invented_evidence", invented_evidence(reference)
