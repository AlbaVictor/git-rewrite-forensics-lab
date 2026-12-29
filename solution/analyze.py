#!/usr/bin/env python3
"""Reference solution: reconstruct a history-rewrite incident from evidence only.

Inputs : a bare git repository, a server-side push log and one indicator of
         compromise (a string found in the injected code).
Outputs: findings.json (machine-checkable) and report.md (for people).

Method in one paragraph: git stores two timestamps per commit. A rewrite keeps
the author date and sets a new committer date, so `git log`, which prints author
dates, shows the wrong time and the wrong person. This tool reads both fields
for every commit on every ref, finds where the indicator first appears along
each line of history, groups those commits into bursts of committer activity,
and then checks each conclusion against independent evidence: surviving copies
of the original commits, a signed-off tag, and the push log.

The repository is never checked out and nothing in it is executed. Every git
call is read-only; the one step that must create objects (simulating a merge)
writes them to a scratch directory, not to the evidence.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CLEANUP_CLAIM = re.compile(r"\b(clean(ed|ing|s)?|clean-?ups?|remov(e|es|ed|ing)|revert(s|ed|ing)?|tidy|strip(s|ped)?|purg(e|es|ed))\b", re.I)
HIDDEN_CODE = r" {40,}[^ ]"   # a long run of spaces followed by more text on the same line


def remove_tree(path) -> None:
    """rmtree that also works on Windows, where git object files are read-only."""
    def fix(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=fix)
    else:
        shutil.rmtree(path, onerror=fix)


def iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def from_iso(stamp: str) -> int:
    import calendar
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))


def tz_seconds(tz: str) -> int:
    sign = -1 if tz.startswith("-") else 1
    return sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)


class Evidence:
    """Read-only access to the bare repository."""

    def __init__(self, repo: Path):
        self.repo = Path(repo).resolve()
        if not (self.repo / "objects").is_dir():
            raise SystemExit("not a bare git repository: %s" % self.repo)
        self.scratch = Path(tempfile.mkdtemp(prefix="lab-analyze-"))
        empty_cfg = self.scratch / "empty.gitconfig"
        empty_cfg.write_text("", encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(
            {
                "GIT_DIR": str(self.repo),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": str(empty_cfg),
                "HOME": str(self.scratch),
                "XDG_CONFIG_HOME": str(self.scratch / "xdg"),
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_OPTIONAL_LOCKS": "0",
                "GIT_PAGER": "cat",
                "LC_ALL": "C",
                "TZ": "UTC",
            }
        )
        self.env = env
        self.base = ["git", "--no-pager", "-c", "core.fsmonitor=false", "-c", "gc.auto=0", "-c", "core.quotePath=false"]
        self._ioc_cache: dict[tuple[str, str], bool] = {}

    def close(self) -> None:
        try:
            remove_tree(self.scratch)
        except OSError:
            pass

    def run(self, *args: str, data: bytes | None = None, env: dict | None = None):
        full_env = dict(self.env)
        if env:
            full_env.update(env)
        return subprocess.run(self.base + list(args), input=data, env=full_env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def out(self, *args: str, **kw) -> str:
        proc = self.run(*args, **kw)
        if proc.returncode != 0:
            raise RuntimeError("git %s failed: %s" % (" ".join(args), proc.stderr.decode("utf-8", "replace")))
        return proc.stdout.decode("utf-8", "replace")

    def ok(self, *args: str, **kw) -> bool:
        return self.run(*args, **kw).returncode == 0

    def version(self) -> tuple:
        match = re.search(r"(\d+)\.(\d+)", self.out("version"))
        return (int(match.group(1)), int(match.group(2))) if match else (0, 0)

    # -- content ----------------------------------------------------------
    def has_ioc(self, tree: str, ioc: str, env: dict | None = None) -> bool:
        key = (tree, ioc)
        if key not in self._ioc_cache:
            self._ioc_cache[key] = self.ok("grep", "-q", "-a", "-F", "-e", ioc, tree, env=env)
        return self._ioc_cache[key]

    def grep_lines(self, tree: str, *pattern_args: str) -> list[dict]:
        proc = self.run("grep", "-n", "-I", *pattern_args, tree)
        hits = []
        for line in proc.stdout.decode("utf-8", "replace").splitlines():
            parts = line.split(":", 3)
            if len(parts) == 4:
                hits.append({"path": parts[1], "line": int(parts[2]), "text": parts[3]})
        return hits

    def patch_id(self, sha: str):
        diff = self.run("diff-tree", "--root", "-p", "--no-ext-diff", "--no-textconv", sha)
        if not diff.stdout.strip():
            return None
        pid = self.run("patch-id", "--stable", data=diff.stdout)
        text = pid.stdout.decode().split()
        return text[0] if text else None

    def is_ancestor(self, older: str, newer: str) -> bool:
        return self.ok("merge-base", "--is-ancestor", older, newer)

    def exists(self, sha: str) -> bool:
        return bool(sha) and self.ok("cat-file", "-e", sha + "^{commit}")

    def changed_paths(self, a: str, b: str) -> list[str]:
        return [p for p in self.out("diff-tree", "-r", "--name-only", "--no-commit-id", a, b).splitlines() if p]


def load_refs(ev: Evidence) -> list[dict]:
    fmt = "%(refname)%00%(objectname)%00%(objecttype)%00%(*objectname)%00%(taggername)%00%(taggerdate:unix)"
    refs = []
    for line in ev.out("for-each-ref", "--format=" + fmt).splitlines():
        name, obj, kind, peeled, tagger, tagdate = line.split("\x00")
        refs.append({"ref": name, "object": obj, "type": kind, "commit": peeled or obj,
                     "tagger": tagger or None, "tag_time": int(tagdate) if tagdate else None})
    return refs


def load_commits(ev: Evidence) -> dict[str, dict]:
    fields = ["%H", "%P", "%T", "%an", "%ae", "%ad", "%cn", "%ce", "%cd", "%s", "%b"]
    raw = ev.out("log", "--all", "--date=raw", "--format=" + "%x1f".join(fields) + "%x1e")
    commits = {}
    for record in raw.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        sha, parents, tree, an, ae, ad, cn, ce, cd, subject, body = record.split("\x1f")
        at, atz = ad.split()
        ct, ctz = cd.split()
        commits[sha] = {
            "sha": sha, "parents": parents.split(), "tree": tree,
            "author": an, "author_email": ae, "author_time": int(at), "author_tz": atz,
            "committer": cn, "committer_email": ce, "committer_time": int(ct), "committer_tz": ctz,
            "subject": subject, "body": body.strip(), "skew": int(ct) - int(at),
        }
    return commits


def load_push_log(path: Path | None) -> list[dict]:
    if not path:
        return []
    events = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                event = json.loads(line)
                event["time"] = from_iso(event["ts"])
                events.append(event)
    return sorted(events, key=lambda e: (e["time"], e["id"]))


def commit_evidence(c: dict, *fields: str) -> dict:
    values = {
        "author": "%s <%s>" % (c["author"], c["author_email"]),
        "author_date": iso(c["author_time"]),
        "committer": "%s <%s>" % (c["committer"], c["committer_email"]),
        "committer_date": iso(c["committer_time"]),
        "subject": c["subject"],
    }
    return {"type": "commit", "sha": c["sha"], "fields": {f: values[f] for f in fields}}


def analyze(repo: Path, push_log: Path | None, ioc: str, default_branch: str,
            forge_email: str | None, gap: int, manifest: Path | None) -> dict:
    ev = Evidence(repo)
    try:
        return _analyze(ev, push_log, ioc, default_branch, forge_email, gap, manifest)
    finally:
        ev.close()


def _analyze(ev, push_log_path, ioc, default_branch, forge_email, gap, manifest_path) -> dict:
    limitations = []
    integrity = {"push_log_sha256": None, "matches_manifest": None}
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8")) if manifest_path else {}
    if push_log_path:
        digest = hashlib.sha256(Path(push_log_path).read_bytes()).hexdigest()
        integrity["push_log_sha256"] = digest
        if manifest_path:
            integrity["matches_manifest"] = manifest.get("inputs", {}).get("push_log_sha256") == digest
            if not integrity["matches_manifest"]:
                raise SystemExit("push log hash does not match the evidence manifest; stopping")

    refs = load_refs(ev)
    commits = load_commits(ev)
    events = load_push_log(push_log_path)
    ref_by_name = {r["ref"]: r for r in refs}
    if default_branch not in ref_by_name:
        raise SystemExit("default branch %s not found" % default_branch)
    main_tip = ref_by_name[default_branch]["commit"]

    # 1. Content sweep: which commits carry the indicator, and where does it first appear?
    for c in commits.values():
        c["ioc"] = ev.has_ioc(c["tree"], ioc)
    for c in commits.values():
        if c["ioc"]:
            c["ioc_role"] = "carries" if any(commits[p]["ioc"] for p in c["parents"]) else "introduces"
    introducers = sorted((c for c in commits.values() if c.get("ioc_role") == "introduces"),
                         key=lambda c: (c["committer_time"], c["sha"]))

    # 2. Waves: bursts of committer activity by one identity that introduce the indicator.
    waves = []
    for c in introducers:
        last = waves[-1] if waves else None
        if last and last["committer_email"] == c["committer_email"] and c["committer_time"] - last["end"] <= gap:
            last["end"] = c["committer_time"]
        else:
            waves.append({"committer_email": c["committer_email"], "committer": c["committer"],
                          "start": c["committer_time"], "end": c["committer_time"]})
    attacker = {}
    rewritten_without_indicator = []
    for number, wave in enumerate(waves, start=1):
        wave["id"] = number
        in_window = [c for c in commits.values()
                     if c["committer_email"] == wave["committer_email"]
                     and wave["start"] - gap <= c["committer_time"] <= wave["end"] + gap]
        rewritten = lambda c: c["skew"] != 0 or c["author_email"] != c["committer_email"]
        members = [c for c in in_window if c["ioc"] and (rewritten(c) or c["ioc_role"] == "introduces")]
        rewritten_without_indicator += [{"sha": c["sha"], "wave": number, "subject": c["subject"],
                                         "committer_date": iso(c["committer_time"])}
                                        for c in in_window if not c["ioc"] and rewritten(c)]
        wave["commits"] = sorted(c["sha"] for c in members)
        wave["start"] = min(c["committer_time"] for c in members)
        wave["end"] = max(c["committer_time"] for c in members)
        for c in members:
            attacker[c["sha"]] = number
    contaminated = [c["sha"] for c in sorted(commits.values(), key=lambda c: (c["committer_time"], c["sha"]))
                    if c["ioc"] and c["sha"] not in attacker]

    # 3. Surviving originals ("twins"): same author, author date and subject, different commit id.
    groups = collections.defaultdict(list)
    for c in commits.values():
        groups[(c["author_email"], c["author_time"], c["subject"])].append(c["sha"])
    twins = {sha: [o for o in group if o != sha] for group in groups.values() if len(group) > 1 for sha in group}
    patch_ids: dict[str, str | None] = {}

    def pid(sha):
        if sha not in patch_ids:
            patch_ids[sha] = ev.patch_id(sha)
        return patch_ids[sha]

    def refs_reaching(sha):
        return sorted(r["ref"] for r in refs if r["commit"] == sha or ev.is_ancestor(sha, r["commit"]))

    # 4. Push log: who moved which ref, when, according to the server.
    events_by_after = collections.defaultdict(list)
    for event in events:
        events_by_after[event["after"]].append(event)
    retention_start = manifest.get("inputs", {}).get("push_log_retention_start") or (events[0]["ts"] if events else None)

    def delivered_by(sha):
        """The push that first made this commit reachable from a ref (None without a push log)."""
        for event in events:
            if event["time"] < commits[sha]["committer_time"] - 300 or event["after"] not in commits:
                continue
            if event["after"] == sha or ev.is_ancestor(sha, event["after"]):
                return event
        return None

    # 5. Attacker commits, each with the evidence that supports the classification.
    attacker_out = []
    for sha in sorted(attacker, key=lambda s: (commits[s]["committer_time"], s)):
        c = commits[sha]
        hits = ev.grep_lines(c["tree"], "-F", "-e", ioc)
        evidence = [commit_evidence(c, "author", "author_date", "committer", "committer_date", "subject")]
        for hit in hits:
            hidden = re.search(r"( {8,})\S", hit["text"])
            evidence.append({"type": "content", "commit": sha, "path": hit["path"], "line": hit["line"],
                             "hidden_after_spaces": len(hidden.group(1)) if hidden else 0})
        for parent in c["parents"]:
            evidence.append({"type": "parent_state", "commit": parent, "indicator_present": commits[parent]["ioc"]})
        originals = []
        for other in twins.get(sha, []):
            if other in attacker:
                continue
            same_patch = pid(other) == pid(sha) and pid(sha) is not None
            original = {"sha": other, "same_patch": same_patch,
                        "tree_differs_in": ev.changed_paths(commits[other]["tree"], c["tree"]),
                        "still_reachable_from": refs_reaching(other)}
            originals.append(original)
            evidence.append({"type": "original_commit", **original})
        delivery = delivered_by(sha)
        if delivery:
            evidence.append({"type": "push_event", "id": delivery["id"], "ts": delivery["ts"], "actor": delivery["actor"],
                             "ref": delivery["ref"], "forced": delivery["forced"],
                             "seconds_after_committer_date": delivery["time"] - c["committer_time"]})
            kind = "rewrite" if delivery["forced"] else "forged-new"
        else:
            kind = "rewrite" if originals or c["author_email"] == c["committer_email"] else "undetermined"
        ancestors = ev.out("rev-list", sha).split()[1:]
        attacker_out.append({
            "sha": sha,
            "role": c["ioc_role"],
            "kind": kind,
            "delivered_by_push": delivery["id"] if delivery else None,
            "wave": attacker[sha],
            "author": "%s <%s>" % (c["author"], c["author_email"]),
            "author_date": iso(c["author_time"]),
            "committer": "%s <%s>" % (c["committer"], c["committer_email"]),
            "committer_date": iso(c["committer_time"]),
            "skew_seconds": c["skew"],
            "subject": c["subject"],
            "reintroduces_after_cleanup": c["ioc_role"] == "introduces" and any(commits[a]["ioc"] for a in ancestors),
            "claims_cleanup": bool(CLEANUP_CLAIM.search(c["subject"])),
            "refs": refs_reaching(sha),
            "evidence": evidence,
        })

    # 6. Cleanups judged by content, never by title.
    genuine_cleanups = sorted(c["sha"] for c in commits.values()
                              if not c["ioc"] and c["parents"] and commits[c["parents"][0]]["ioc"])
    disguised_cleanups = sorted(a["sha"] for a in attacker_out if a["role"] == "introduces" and a["claims_cleanup"])
    cleanup_out = []
    for sha in genuine_cleanups:
        c = commits[sha]
        same_tree = sorted(o["sha"] for o in commits.values() if o["tree"] == c["tree"] and o["sha"] != sha and not o["ioc"])
        cleanup_out.append({"sha": sha, "subject": c["subject"], "committer_date": iso(c["committer_time"]),
                            "verdict": "genuine", "tree_identical_to_clean_commits": same_tree,
                            "evidence": [commit_evidence(c, "committer", "committer_date", "subject"),
                                         {"type": "parent_state", "commit": c["parents"][0], "indicator_present": True},
                                         {"type": "content", "commit": sha, "indicator_present": False}]})
    for sha in disguised_cleanups:
        c = commits[sha]
        cleanup_out.append({"sha": sha, "subject": c["subject"], "committer_date": iso(c["committer_time"]),
                            "verdict": "disguised", "tree_identical_to_clean_commits": [],
                            "evidence": [commit_evidence(c, "author", "author_date", "committer", "committer_date", "subject"),
                                         {"type": "parent_state", "commit": c["parents"][0], "indicator_present": False},
                                         {"type": "content", "commit": sha, "indicator_present": True}]})

    # 7. Other commits whose two dates or two identities differ: explain every one of them.
    benign = []
    for c in sorted(commits.values(), key=lambda c: (c["committer_time"], c["sha"])):
        if c["sha"] in attacker or len(c["parents"]) > 1:
            continue
        if c["skew"] == 0 and c["author_email"] == c["committer_email"]:
            continue
        replays = [o for o in twins.get(c["sha"], []) if pid(o) == pid(c["sha"]) and pid(o) is not None]
        forced = [e["id"] for e in events_by_after.get(c["sha"], []) if e["forced"]]
        if "(cherry picked from commit" in c["body"]:
            kind, reason = "cherry-pick", "message carries the cherry-pick trailer and the patch equals its source"
        elif replays and forge_email and c["committer_email"] == forge_email:
            kind, reason = "forge rebase-merge", "committed by the forge identity; patch equals the pull request commit"
        elif replays:
            kind, reason = "replayed commit", "an identical patch exists under another id (rebase or cherry-pick)"
        elif c["author_email"] == c["committer_email"]:
            kind = "self rebase or amend"
            reason = "author rewrote own commit; " + ("carries the indicator from an infected parent" if c["ioc"] else "indicator absent")
        else:
            kind, reason = "unexplained", "needs manual review"
        benign.append({"sha": c["sha"], "kind": kind, "reason": reason, "indicator_present": c["ioc"],
                       "skew_seconds": c["skew"], "identical_patch_in": sorted(replays), "forced_push_events": forced,
                       "evidence": [commit_evidence(c, "author", "author_date", "committer", "committer_date", "subject")]})

    # 8. Refs: sweep every ref tip, not only the default branch.
    hidden_by_ref = {}
    infected_refs, clean_refs = [], []
    for r in refs:
        tree = commits[r["commit"]]["tree"]
        (infected_refs if ev.has_ioc(tree, ioc) else clean_refs).append(r["ref"])
        hidden_by_ref[r["ref"]] = bool(ev.grep_lines(tree, "-E", "-e", HIDDEN_CODE))
    second_detector_agrees = sorted(k for k, v in hidden_by_ref.items() if v) == sorted(infected_refs)

    # 9. Default branch: clean now? And when was it not?
    chain = list(reversed(ev.out("rev-list", "--first-parent", main_tip).split()))
    windows, open_window = [], None
    for sha in chain:
        if commits[sha]["ioc"] and open_window is None:
            open_window = sha
        elif not commits[sha]["ioc"] and open_window is not None:
            first = commits[open_window]
            source = [p for p in first["parents"][1:] if commits[p]["ioc"]]
            windows.append({
                "first_infected": open_window, "first_clean": sha,
                "from": iso(first["committer_time"]), "to": iso(commits[sha]["committer_time"]),
                "cause": "merge of an infected branch" if source else "direct commit",
                "infected_parent": source[0] if source else None,
                "evidence": [commit_evidence(first, "committer", "committer_date", "subject"),
                             commit_evidence(commits[sha], "committer", "committer_date", "subject")]
                            + [{"type": "push_event", "id": e["id"], "ts": e["ts"], "actor": e["actor"], "ref": e["ref"]}
                               for e in events_by_after.get(open_window, [])],
            })
            open_window = None
    tip_files_checked = len(ev.out("ls-tree", "-r", "--name-only", main_tip).splitlines())
    default_state = {"ref": default_branch, "tip": main_tip, "tip_clean": not commits[main_tip]["ioc"],
                     "files_checked_at_tip": tip_files_checked, "currently_infected_since": open_window,
                     "infection_windows": windows}

    # 10. Which infected refs would bring the indicator back if merged?
    can_simulate = ev.version() >= (2, 38)
    if not can_simulate:
        limitations.append("git is older than 2.38: merge results were not simulated; reinfection risk is inferred from the ref tip only.")
    overlay = {"GIT_OBJECT_DIRECTORY": str(ev.scratch / "objects"),
               "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(ev.repo / "objects")}
    (ev.scratch / "objects").mkdir(exist_ok=True)
    reinfection, merged_infected = [], []
    for name in infected_refs:
        tip = ref_by_name[name]["commit"]
        if ev.is_ancestor(tip, main_tip):
            merged_infected.append(name)
            continue
        entry = {"ref": name, "tip": tip, "merge_simulated": False, "merge_result_has_indicator": None,
                 "evidence": [{"type": "content", "commit": tip, "indicator_present": True}]}
        if can_simulate:
            proc = ev.run("merge-tree", "--write-tree", main_tip, tip, env=overlay)
            lines = proc.stdout.decode().split()
            if proc.returncode in (0, 1) and lines:
                entry["merge_simulated"] = True
                entry["merge_conflicts"] = proc.returncode == 1
                entry["merge_result_has_indicator"] = ev.ok("grep", "-q", "-a", "-F", "-e", ioc, lines[0], env=overlay)
        reinfection.append(entry)

    # 11. Push log correlation and the account behind the attacker pushes.
    attacker_pushes, benign_forced = [], []
    for event in events:
        if event["after"] in attacker:
            c = commits[event["after"]]
            attacker_pushes.append({"id": event["id"], "ts": event["ts"], "actor": event["actor"], "ref": event["ref"],
                                    "forced": event["forced"], "wave": attacker[event["after"]],
                                    "seconds_after_committer_date": event["time"] - c["committer_time"],
                                    "before_object_available": ev.exists(event["before"])})
        elif event["forced"]:
            benign_forced.append({"id": event["id"], "ts": event["ts"], "actor": event["actor"], "ref": event["ref"],
                                  "explained_by": next((b["kind"] for b in benign if b["sha"] == event["after"]), "unexplained")})
    for wave in waves:
        wave["push_events"] = sorted(p["id"] for p in attacker_pushes if p["wave"] == wave["id"])
        wave["refs"] = sorted({p["ref"] for p in attacker_pushes if p["wave"] == wave["id"]})
    actors = sorted({p["actor"] for p in attacker_pushes})
    max_gap = max((abs(p["seconds_after_committer_date"]) for p in attacker_pushes), default=None)

    wave_email = waves[0]["committer_email"] if waves else None
    usual = [c for c in commits.values() if c["committer_email"] == wave_email and c["sha"] not in attacker]
    local_hour = lambda c: ((c["committer_time"] + tz_seconds(c["committer_tz"])) % 86400) // 3600
    hours_usual = sorted({local_hour(c) for c in usual})
    hours_waves = sorted({local_hour(commits[s]) for s in attacker})

    # 12. The two timelines: what `git log` suggests, and what the evidence supports.
    infected_commits = [c for c in commits.values() if c["ioc"]]
    naive = min(infected_commits, key=lambda c: (c["author_time"], c["sha"])) if infected_commits else None
    first = commits[min(attacker, key=lambda s: (commits[s]["committer_time"], s))] if attacker else None
    anchors = []
    for r in refs:
        if r["type"] == "tag" and r["tag_time"] and not commits[r["commit"]]["ioc"]:
            rewritten_later = [a["sha"] for a in attacker_out
                               for o in a["evidence"] if o["type"] == "original_commit" and r["ref"] in o["still_reachable_from"]]
            if rewritten_later:
                created = next((e for e in events if e["ref"] == r["ref"] and e["after"] == r["object"]), None)
                anchors.append({"ref": r["ref"], "tagger": r["tagger"], "tag_time": iso(r["tag_time"]),
                                "points_to": r["commit"], "originals_of": sorted(set(rewritten_later)),
                                "push_event": {"type": "push_event", "id": created["id"], "ts": created["ts"],
                                               "actor": created["actor"]} if created else None})
    first_activity = None
    if first:
        support = [commit_evidence(first, "author", "author_date", "committer", "committer_date")]
        support += [{"type": "push_event", "id": e["id"], "ts": e["ts"], "actor": e["actor"]}
                    for e in events if e["after"] in attacker and attacker[e["after"]] == 1][:1]
        support += [{"type": "ref", "name": a["ref"], "tag_time": a["tag_time"], "points_to": a["points_to"]} for a in anchors]
        first_activity = {"time": iso(first["committer_time"]), "basis": "committer date", "commit": first["sha"], "evidence": support}

    timeline = []

    def add(when, source, what, pointers):
        timeline.append({"time": iso(when), "source": source, "event": what, "evidence": pointers})

    for anchor in anchors:
        add(from_iso(anchor["tag_time"]), "tag object", "%s created on a clean commit that the attacker later rewrote"
            % anchor["ref"], [{"type": "ref", "name": anchor["ref"], "points_to": anchor["points_to"]}])
    for wave in waves:
        add(wave["start"], "committer dates", "wave %d starts: first of %d rewritten or forged commits (committer %s)"
            % (wave["id"], len(wave["commits"]), wave["committer_email"]),
            [{"type": "commit", "sha": s} for s in wave["commits"]])
    for push in attacker_pushes:
        add(from_iso(push["ts"]), "push log", "%s %s to %s as %s" % (
            "forced push" if push["forced"] else "push", push["id"], push["ref"], push["actor"]),
            [{"type": "push_event", "id": push["id"]}])
    for window in windows:
        add(from_iso(window["from"]), "committer date", "default branch infected (%s)" % window["cause"],
            [{"type": "commit", "sha": window["first_infected"]}])
        add(from_iso(window["to"]), "committer date", "default branch cleaned",
            [{"type": "commit", "sha": window["first_clean"]}])
    for item in cleanup_out:
        if item["sha"] not in {w["first_clean"] for w in windows}:
            add(from_iso(item["committer_date"]), "committer date",
                "%s cleanup on a branch: %s" % (item["verdict"], item["subject"]), [{"type": "commit", "sha": item["sha"]}])
    timeline.sort(key=lambda t: (t["time"], t["event"]))

    if retention_start:
        limitations.append("The push log starts at %s; earlier ref updates cannot be confirmed from the server side." % retention_start)
    if max_gap is None:
        limitations.append("Author and committer dates are set by the client and can be forged. No push event was available "
                           "to corroborate them, so the wave times, the kind of each commit and the account stay unconfirmed.")
    else:
        limitations.append("Author and committer dates are set by the client and can be forged. Here the committer dates of "
                           "the attacker commits agree with server-side push times to within %s seconds, which is what makes "
                           "them usable." % max_gap)
    limitations += [
        "Original commits survive only where another ref still reaches them. For the other rewritten commits the "
        "pre-rewrite content could not be compared; their classification rests on content, metadata and the push log.",
        "The evidence identifies the account and git identity used. It does not show who was at the keyboard, "
        "or how the credentials were obtained.",
        "The indicator is a string. Code injected without it would be missed by the string sweep; the independent "
        "whitespace check is a partial safeguard only.",
        "A commit that introduces the indicator is treated as attacker-made. A developer who copied an infected file "
        "by hand would be listed as well and would need manual review.",
    ]

    for wave in waves:
        wave["start"], wave["end"] = iso(wave["start"]), iso(wave["end"])
        wave["evidence"] = [{"type": "commit", "sha": s} for s in wave["commits"]] + \
                           [{"type": "push_event", "id": i} for i in wave["push_events"]]

    return {
        "schema": "git-rewrite-forensics/findings-v1",
        "inputs": {"repository": ev.repo.name, "ioc": ioc, "default_branch": default_branch,
                   "commits_examined": len(commits), "refs_examined": len(refs),
                   "push_events_examined": len(events), "integrity": integrity},
        "first_malicious_activity": first_activity,
        "naive_timeline": None if not naive else {
            "time": iso(naive["author_time"]), "basis": "author date", "commit": naive["sha"],
            "apparent_author": "%s <%s>" % (naive["author"], naive["author_email"]),
            "why_it_is_wrong": "The author date was preserved by the rewrite. The commit object was created at its "
                               "committer date, by a different identity.",
            "evidence": [commit_evidence(naive, "author", "author_date", "committer", "committer_date")],
        },
        "attacker_commits": attacker_out,
        "waves": waves,
        "rewritten_in_wave_without_indicator": sorted(rewritten_without_indicator, key=lambda r: r["sha"]),
        "contaminated_commits": [{"sha": s, "subject": commits[s]["subject"],
                                  "reason": "legitimate commit that carries the indicator from an infected parent",
                                  "evidence": [commit_evidence(commits[s], "committer", "committer_date", "subject")]}
                                 for s in contaminated],
        "cleanups": cleanup_out,
        "benign_rewrites": benign,
        "infected_refs": sorted(infected_refs),
        "clean_refs": sorted(clean_refs),
        "independent_whitespace_check_agrees": second_detector_agrees,
        "default_branch": default_state,
        "reinfection_risk": reinfection,
        "merged_but_still_infected_refs": sorted(merged_infected),
        "push_log": {"attacker_pushes": attacker_pushes, "other_forced_pushes": benign_forced,
                     "retention_start": retention_start},
        "attribution": {"level": "account", "accounts": actors, "git_identity": wave_email,
                        "statement": "Activity is attributed to the account and git identity, not to a person.",
                        "usual_local_commit_hours": hours_usual, "wave_local_commit_hours": hours_waves,
                        "evidence": [{"type": "push_event", "id": p["id"]} for p in attacker_pushes]},
        "known_good_anchors": anchors,
        "timeline": timeline,
        "limitations": limitations,
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def short(sha: str | None) -> str:
    return sha[:10] if sha else "n/a"


def render_report(f: dict) -> str:
    L = []
    w = L.append
    w("# Forensic reconstruction report: %s" % f["inputs"]["repository"])
    w("")
    w("Generated by `solution/analyze.py` from evidence only. All times are UTC.")
    w("")
    w("## Scope and inputs")
    w("")
    w("- Commits examined: %d, on %d refs (branches, tags and pull request refs)." % (f["inputs"]["commits_examined"], f["inputs"]["refs_examined"]))
    w("- Push log events examined: %d. SHA-256 of the log: `%s`." % (f["inputs"]["push_events_examined"], f["inputs"]["integrity"]["push_log_sha256"]))
    w("- Indicator of compromise: the string `%s`." % f["inputs"]["ioc"])
    w("- The repository was read as a bare repository. Nothing was checked out or executed.")
    w("")
    w("## Summary")
    w("")
    fa, nt = f["first_malicious_activity"], f["naive_timeline"]
    w("- **First malicious activity: %s** (committer date of `%s`)." % (fa["time"], short(fa["commit"])))
    w("- `git log` alone points to **%s** and to %s. That reading is wrong: it uses the author date, which the rewrite preserved." % (nt["time"], nt["apparent_author"]))
    w("- %d attacker commits in %d waves, all committed as `%s` and pushed by account(s) %s." % (
        len(f["attacker_commits"]), len(f["waves"]), f["attribution"]["git_identity"], ", ".join("`%s`" % a for a in f["attribution"]["accounts"])))
    w("- %d refs carry the indicator at their tip. The default branch tip is %s, but its history was infected %d time(s)." % (
        len(f["infected_refs"]), "clean" if f["default_branch"]["tip_clean"] else "INFECTED", len(f["default_branch"]["infection_windows"])))
    w("- %d open refs would bring the indicator back if merged." % len(f["reinfection_risk"]))
    w("")
    w("## Timeline")
    w("")
    w("| Time (UTC) | Source | Event |")
    w("| --- | --- | --- |")
    for t in f["timeline"]:
        w("| %s | %s | %s |" % (t["time"], t["source"], t["event"]))
    w("")
    w("## Attacker commits")
    w("")
    w("| Commit | Wave | Role | Kind | Author date (preserved) | Committer date (real) | Skew | Subject |")
    w("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for a in f["attacker_commits"]:
        w("| `%s` | %d | %s | %s | %s | %s | %.1f d | %s |" % (short(a["sha"]), a["wave"], a["role"], a["kind"], a["author_date"],
                                                         a["committer_date"], a["skew_seconds"] / 86400.0, a["subject"]))
    w("")
    w("Evidence per commit (content location, parent state, surviving originals, push events) is in `findings.json`.")
    w("")
    w("### Waves")
    w("")
    for wave in f["waves"]:
        w("- Wave %d: %s to %s, %d commits, push events %s, refs %s." % (
            wave["id"], wave["start"], wave["end"], len(wave["commits"]),
            ", ".join(wave["push_events"]) or "none", ", ".join("`%s`" % r for r in wave["refs"]) or "none"))
    w("")
    w("### Surviving originals")
    w("")
    rows = [(a, o) for a in f["attacker_commits"] for o in a["evidence"] if o["type"] == "original_commit"]
    if rows:
        w("| Rewritten | Original | Same patch | Tree differs in | Original still reachable from |")
        w("| --- | --- | --- | --- | --- |")
        for a, o in rows:
            w("| `%s` | `%s` | %s | %s | %s |" % (short(a["sha"]), short(o["sha"]), "yes" if o["same_patch"] else "no",
                                              ", ".join("`%s`" % p for p in o["tree_differs_in"]), ", ".join("`%s`" % r for r in o["still_reachable_from"])))
    else:
        w("None of the original commits is reachable any more.")
    w("")
    for anchor in f["known_good_anchors"]:
        server = anchor.get("push_event")
        w("- Anchor: `%s`, created %s by %s%s, still points to the clean original `%s`. The rewrite therefore happened after that time." % (
            anchor["ref"], anchor["tag_time"], anchor["tagger"],
            " (server-side: push event %s at %s)" % (server["id"], server["ts"]) if server else " (tag date only, not confirmed server-side)",
            short(anchor["points_to"])))
    w("")
    w("## Refs")
    w("")
    w("Infected at the tip:")
    w("")
    for r in f["infected_refs"]:
        w("- `%s`" % r)
    w("")
    w("Clean at the tip: %s." % ", ".join("`%s`" % r for r in f["clean_refs"]))
    w("")
    w("An independent check that does not use the indicator (long runs of spaces followed by code) flags %s set of refs." % (
        "exactly the same" if f["independent_whitespace_check_agrees"] else "a DIFFERENT"))
    w("")
    w("## Default branch")
    w("")
    d = f["default_branch"]
    w("- Tip `%s`: %s (%d files checked)." % (short(d["tip"]), "clean" if d["tip_clean"] else "INFECTED", d["files_checked_at_tip"]))
    for win in d["infection_windows"]:
        w("- Infected from %s (`%s`, %s) until %s (`%s`)." % (win["from"], short(win["first_infected"]), win["cause"], win["to"], short(win["first_clean"])))
    w("")
    w("## Cleanups, judged by content")
    w("")
    w("| Commit | Title | Verdict | Note |")
    w("| --- | --- | --- | --- |")
    for c in f["cleanups"]:
        note = "tree identical to clean commit(s) %s" % ", ".join("`%s`" % short(s) for s in c["tree_identical_to_clean_commits"]) \
            if c["tree_identical_to_clean_commits"] else ("adds the indicator" if c["verdict"] == "disguised" else "indicator removed")
        w("| `%s` | %s | **%s** | %s |" % (short(c["sha"]), c["subject"], c["verdict"], note))
    w("")
    w("## Reinfection risk")
    w("")
    for r in f["reinfection_risk"]:
        sim = "merge simulated: result contains the indicator" if r["merge_result_has_indicator"] else (
            "merge simulated: result is clean" if r["merge_simulated"] else "merge not simulated")
        w("- `%s` (%s)." % (r["ref"], sim))
    w("")
    w("Already merged but still infected at their tip: %s." % (", ".join("`%s`" % r for r in f["merged_but_still_infected_refs"]) or "none"))
    w("")
    w("## Rewrites that are not the attacker")
    w("")
    w("Every other commit whose dates or identities differ was examined and explained.")
    w("")
    w("| Commit | Kind | Skew | Reason |")
    w("| --- | --- | --- | --- |")
    for b in f["benign_rewrites"]:
        w("| `%s` | %s | %.1f d | %s |" % (short(b["sha"]), b["kind"], b["skew_seconds"] / 86400.0, b["reason"]))
    w("")
    for c in f["contaminated_commits"]:
        w("- `%s` (%s): %s." % (short(c["sha"]), c["subject"], c["reason"]))
    w("")
    w("## Attribution")
    w("")
    at = f["attribution"]
    w("- %s" % at["statement"])
    hours = lambda values: ", ".join("%02d h" % v for v in values) or "n/a"
    w("- Local time of this identity's other commits: %s. During the waves: %s. A weak, supporting signal only." % (
        hours(at["usual_local_commit_hours"]), hours(at["wave_local_commit_hours"])))
    w("")
    w("## Limitations")
    w("")
    for item in f["limitations"]:
        w("- %s" % item)
    w("")
    return "\n".join(L)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Reconstruct a git history-rewrite incident from evidence.")
    parser.add_argument("--repo", default="build/evidence.git")
    parser.add_argument("--push-log", default="build/push_log.jsonl")
    parser.add_argument("--manifest", default="build/evidence_manifest.json")
    parser.add_argument("--ioc", default=None, help="indicator string (default: read from the manifest)")
    parser.add_argument("--default-branch", default=None)
    parser.add_argument("--forge-committer", default=None, help="email of the identity the forge commits with")
    parser.add_argument("--gap-seconds", type=int, default=900, help="max gap between commits of one wave")
    parser.add_argument("--out", default="build/findings.json")
    parser.add_argument("--report", default="build/report.md")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest) if args.manifest and Path(args.manifest).exists() else None
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path else {}
    ioc = args.ioc or manifest.get("ioc")
    if not ioc:
        parser.error("no indicator given: use --ioc or a manifest")
    findings = analyze(
        Path(args.repo),
        Path(args.push_log) if args.push_log and Path(args.push_log).exists() else None,
        ioc,
        args.default_branch or manifest.get("default_branch", "refs/heads/main"),
        args.forge_committer or manifest.get("forge_committer_email"),
        args.gap_seconds,
        manifest_path,
    )
    for path, text in ((args.out, json.dumps(findings, indent=2, sort_keys=True) + "\n"), (args.report, render_report(findings))):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    print("first malicious activity : %s" % findings["first_malicious_activity"]["time"])
    print("git log alone would say  : %s" % findings["naive_timeline"]["time"])
    print("attacker commits / waves : %d / %d" % (len(findings["attacker_commits"]), len(findings["waves"])))
    print("infected refs            : %d of %d" % (len(findings["infected_refs"]), findings["inputs"]["refs_examined"]))
    print("findings                 : %s" % args.out)
    print("report                   : %s" % args.report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
