#!/usr/bin/env python3
"""Build the synthetic incident repository used by this lab.

Everything in the scenario is invented: the project, the people, the dates and
the "payload", which is an inert marker string. No data from any real incident
is used.

The generator is deterministic. It talks to git through plumbing commands only
(hash-object, update-index, write-tree, commit-tree, update-ref), fixes every
identity and timestamp, and ignores the user's git configuration, so the same
commit ids come out on every run and on every machine.

Outputs (in the chosen directory):
  evidence.git/           bare repository, as an analyst would get it from a mirror clone
  push_log.jsonl          server-side push events (second, independent evidence source)
  evidence_manifest.json  what the analyst is given: paths, hashes, ref snapshot
  ground_truth.json       answer key recorded by the generator (not an analyst input)
"""
from __future__ import annotations

import argparse
import calendar
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCENARIO_ID = "acme-storefront-v1"
IOC = "__lab_inert_marker__"
# The "payload": one inert assignment pushed far to the right with spaces, so a
# casual look at the file (or a diff in a narrow window) does not show it.
PAYLOAD = " " * 240 + 'globalThis.__lab_inert_marker__ = "SYNTHETIC-NOT-MALWARE";'
CONFIG_PATH = "build.config.js"
DEFAULT_BRANCH = "refs/heads/main"
RETENTION_START = "2025-03-24T00:00:00Z"  # the push log does not go further back


class Person:
    def __init__(self, name: str, email: str, tz: str, login: str):
        self.name, self.email, self.tz, self.login = name, email, tz, login


ANA = Person("Ana Ruiz", "ana.ruiz@acme-shop.example", "-0500", "ana.ruiz")
BEN = Person("Ben Cho", "ben.cho@acme-shop.example", "+0100", "ben.cho")
DANA = Person("Dana Okafor", "dana.okafor@acme-shop.example", "+0100", "dana.okafor")
ELI = Person("Eli Stone", "eli.stone@acme-shop.example", "+0530", "eli.stone")
WEB = Person("forge-web", "noreply@forge.example", "+0000", "forge-web")


def utc(stamp: str) -> int:
    """'YYYY-MM-DD HH:MM:SS' (UTC) -> unix time."""
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%d %H:%M:%S"))


def iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


class Git:
    """Minimal deterministic wrapper around git plumbing for one bare repository."""

    def __init__(self, git_dir: Path, scratch: Path):
        self.git_dir = git_dir
        self.scratch = scratch
        empty_cfg = scratch / "empty.gitconfig"
        empty_cfg.write_text("", encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(
            {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": str(empty_cfg),
                "HOME": str(scratch),
                "XDG_CONFIG_HOME": str(scratch / "xdg"),
                "GIT_TERMINAL_PROMPT": "0",
                "LC_ALL": "C",
                "TZ": "UTC",
            }
        )
        self.env_no_dir = env
        self.env = dict(env, GIT_DIR=str(git_dir))
        self.index = scratch / "index"
        self._blobs: dict[bytes, str] = {}

    def init(self) -> None:
        subprocess.run(
            ["git", "init", "--bare", "--quiet", "--template=", str(self.git_dir)],
            env=self.env_no_dir,
            check=True,
        )
        self.run("symbolic-ref", "HEAD", DEFAULT_BRANCH)

    def run(self, *args: str, data: bytes | None = None, env: dict | None = None, check: bool = True) -> str:
        full_env = dict(self.env)
        if env:
            full_env.update(env)
        cmd = [
            "git",
            "-c", "gc.auto=0",
            "-c", "core.autocrlf=false",
            "-c", "commit.gpgsign=false",
            "-c", "tag.gpgsign=false",
            *args,
        ]
        proc = subprocess.run(cmd, input=data, env=full_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if check and proc.returncode != 0:
            raise RuntimeError("git %s failed: %s" % (" ".join(args), proc.stderr.decode("utf-8", "replace")))
        return proc.stdout.decode("utf-8")

    def ok(self, *args: str) -> bool:
        full_env = dict(self.env)
        proc = subprocess.run(["git", *args], env=full_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return proc.returncode == 0

    def blob(self, data: bytes) -> str:
        if data not in self._blobs:
            self._blobs[data] = self.run("hash-object", "-w", "--stdin", data=data).strip()
        return self._blobs[data]

    def tree(self, files: dict[str, bytes]) -> str:
        if self.index.exists():
            self.index.unlink()
        lines = "".join("100644 blob %s\t%s\n" % (self.blob(files[p]), p) for p in sorted(files))
        env = {"GIT_INDEX_FILE": str(self.index)}
        self.run("update-index", "--add", "--index-info", data=lines.encode("utf-8"), env=env)
        return self.run("write-tree", env=env).strip()

    def commit_tree(self, tree: str, parents: list[str], author: Person, adate: int,
                    committer: Person, cdate: int, message: str) -> str:
        env = {
            "GIT_AUTHOR_NAME": author.name,
            "GIT_AUTHOR_EMAIL": author.email,
            "GIT_AUTHOR_DATE": "%d %s" % (adate, author.tz),
            "GIT_COMMITTER_NAME": committer.name,
            "GIT_COMMITTER_EMAIL": committer.email,
            "GIT_COMMITTER_DATE": "%d %s" % (cdate, committer.tz),
        }
        args = ["commit-tree", tree]
        for parent in parents:
            args += ["-p", parent]
        return self.run(*args, data=(message.rstrip("\n") + "\n").encode("utf-8"), env=env).strip()


def remove_tree(path) -> None:
    """rmtree that also works on Windows, where git object files are read-only."""
    def fix(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=fix)
    else:
        shutil.rmtree(path, onerror=fix)


def write_text(path: Path, text: str) -> None:
    """Write UTF-8 with LF line endings on every platform."""
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def infect(files: dict[str, bytes]) -> dict[str, bytes]:
    out = dict(files)
    lines = out[CONFIG_PATH].decode("utf-8").split("\n")
    for i, line in enumerate(lines):
        if line.startswith("module.exports"):
            if IOC in line:
                return out
            lines[i] = line + PAYLOAD
            break
    else:
        raise RuntimeError("config file has no module.exports line")
    out[CONFIG_PATH] = "\n".join(lines).encode("utf-8")
    return out


def disinfect(files: dict[str, bytes]) -> dict[str, bytes]:
    out = dict(files)
    out[CONFIG_PATH] = out[CONFIG_PATH].decode("utf-8").replace(PAYLOAD, "").encode("utf-8")
    return out


def merge_files(base: dict, ours: dict, theirs: dict) -> dict:
    """Three-way merge on whole files. The scenario never produces a conflict."""
    out = {}
    for path in sorted(set(base) | set(ours) | set(theirs)):
        b, o, t = base.get(path), ours.get(path), theirs.get(path)
        if o == t:
            pick = o
        elif o == b:
            pick = t
        elif t == b:
            pick = o
        else:
            raise RuntimeError("scenario bug: merge conflict on " + path)
        if pick is not None:
            out[path] = pick
    return out


class Scenario:
    def __init__(self, git: Git):
        self.git = git
        self.c: dict[str, dict] = {}      # key -> commit record
        self.refs: dict[str, str] = {}    # ref -> object id
        self.events: list[dict] = []      # every ref update that a user pushed

    # -- commits ---------------------------------------------------------
    def _store(self, key, parents, files, delta, author, adate, committer, cdate, subject, body=""):
        message = subject if not body else subject + "\n\n" + body
        sha = self.git.commit_tree(
            self.git.tree(files), [self.c[p]["sha"] for p in parents], author, adate, committer, cdate, message
        )
        self.c[key] = {
            "sha": sha, "files": files, "delta": delta, "parents": list(parents),
            "author": author, "adate": adate, "committer": committer, "cdate": cdate,
            "subject": subject, "body": body,
        }
        return sha

    def commit(self, key, parent, delta, author, when, subject, committer=None, cwhen=None, body=""):
        """Ordinary commit: parent snapshot plus a delta of {path: text or None}."""
        files = dict(self.c[parent]["files"]) if parent else {}
        clean_delta = {}
        for path, text in delta.items():
            if text is None:
                files.pop(path, None)
                clean_delta[path] = None
            else:
                data = text if isinstance(text, bytes) else text.encode("utf-8")
                files[path] = data
                clean_delta[path] = data
        adate = utc(when)
        cdate = utc(cwhen) if cwhen else adate
        return self._store(key, [parent] if parent else [], files, clean_delta, author, adate,
                           committer or author, cdate, subject, body)

    def replay(self, key, source, new_parent, committer, cwhen, body=None):
        """Re-apply `source` on another parent (rebase / cherry-pick / forge rebase-merge)."""
        src = self.c[source]
        files = dict(self.c[new_parent]["files"])
        for path, data in src["delta"].items():
            if data is None:
                files.pop(path, None)
            else:
                files[path] = data
        return self._store(key, [new_parent], files, dict(src["delta"]), src["author"], src["adate"],
                           committer, utc(cwhen), src["subject"], src["body"] if body is None else body)

    def rewrite_with_payload(self, key, source, new_parent, committer, cwhen):
        """Attacker rewrite: same author, author date and message; the payload rides along."""
        src = self.c[source]
        files = infect(src["files"])
        return self._store(key, [new_parent], files, dict(src["delta"]), src["author"], src["adate"],
                           committer, utc(cwhen), src["subject"], src["body"])

    def snapshot_commit(self, key, parents, files, author, when, committer, cwhen, subject, body=""):
        return self._store(key, parents, files, {}, author, utc(when), committer, utc(cwhen), subject, body)

    def merge(self, key, ours, theirs, base, author, when, subject):
        files = merge_files(self.c[base]["files"], self.c[ours]["files"], self.c[theirs]["files"])
        return self.snapshot_commit(key, [ours, theirs], files, author, when, WEB, when, subject)

    # -- refs --------------------------------------------------------------
    def set_ref(self, ref: str, sha: str) -> None:
        self.git.run("update-ref", ref, sha)
        self.refs[ref] = sha

    def push(self, ref, target, actor: Person, when: str, via: str = "git") -> None:
        """A user-initiated ref update: move the ref and record the server-side event."""
        after = self.c[target]["sha"] if target in self.c else target
        before = self.refs.get(ref)
        forced = bool(before) and not self.git.ok("merge-base", "--is-ancestor", before, after)
        self.set_ref(ref, after)
        self.events.append({"ts": utc(when), "actor": actor.login, "via": via, "ref": ref,
                            "before": before, "after": after, "forced": forced})

    def forge_ref(self, ref, key) -> None:
        """A ref the forge maintains by itself (pull request heads). Not a push."""
        self.set_ref(ref, self.c[key]["sha"])


CONFIG_JS = """/** Storefront build configuration (synthetic). */
const buildConfig = {
  strictMode: true,
};

module.exports = buildConfig;
"""


def build(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    git_dir = out_dir / "evidence.git"
    if git_dir.exists():
        remove_tree(git_dir)
    scratch = Path(tempfile.mkdtemp(prefix="lab-build-"))
    try:
        git = Git(git_dir, scratch)
        git.init()
        s = Scenario(git)
        truth = _play(s)
        git.run("prune", "--expire=now")  # a mirror clone would not carry unreachable objects
        return _write_outputs(s, truth, out_dir)
    finally:
        remove_tree(scratch)


def _play(s: Scenario) -> dict:
    """The whole story, in chronological order (all times UTC)."""
    head = lambda name: "refs/heads/" + name

    # ---- ordinary development on main (before the push log retention starts) ----
    s.commit("M1", None, {
        "README.md": "# acme-storefront\n\nSynthetic repository for a git forensics lab. Nothing here is real.\n",
        "package.json": '{\n  "name": "acme-storefront",\n  "version": "0.1.0",\n  "private": true\n}\n',
        CONFIG_PATH: CONFIG_JS,
        "src/app.js": "export const app = 'storefront';\n",
    }, ANA, "2025-03-03 14:05:00", "chore: bootstrap storefront")
    s.set_ref(head("main"), s.c["M1"]["sha"])
    s.commit("M2", "M1", {"src/cart.js": "export function total(items) {\n  return items.reduce((sum, i) => sum + i.price, 0);\n}\n"},
             BEN, "2025-03-05 09:20:00", "feat: add cart module")

    # PR #3: one commit by Eli, merged with the forge's "rebase and merge" button.
    s.commit("E0", "M2", {"src/search.js": "export function search(products, term) {\n  return products.filter((p) => p.name.includes(term));\n}\n"},
             ELI, "2025-03-06 06:10:00", "feat: add product search")
    s.forge_ref("refs/pull/3/head", "E0")
    s.replay("M3", "E0", "M2", WEB, "2025-03-07 15:02:00")

    s.commit("M4", "M3", {"src/profile.js": "export const profile = { name: '' };\n"},
             DANA, "2025-03-11 10:30:00", "feat: add profile stub")

    # PR #6: one commit by Ben, also rebase-merged by the forge.
    s.commit("B0", "M4", {"src/cart.js": "export function total(items) {\n  if (items.length === 0) return 0;\n  return items.reduce((sum, i) => sum + i.price, 0);\n}\n"},
             BEN, "2025-03-13 15:40:00", "fix: cart total for zero items")
    s.forge_ref("refs/pull/6/head", "B0")
    s.replay("M5", "B0", "M4", WEB, "2025-03-14 14:15:00")

    s.commit("M6", "M5", {"package.json": '{\n  "name": "acme-storefront",\n  "version": "0.1.0",\n  "private": true,\n  "scripts": { "lint": "eslint --max-warnings 0 src" }\n}\n'},
             ANA, "2025-03-17 15:00:00", "chore: tighten lint rules")
    s.set_ref(head("main"), s.c["M6"]["sha"])
    s.set_ref(head("release/1.x"), s.c["M6"]["sha"])

    # feature/i18n (Ana), first version. It is rebased later, legitimately.
    s.commit("I1", "M6", {"src/i18n.js": "export const messages = { en: {} };\n"}, ANA, "2025-03-18 14:10:00", "feat: i18n scaffold")
    s.commit("I2", "I1", {"src/i18n.js": "export const messages = { en: {}, es: {} };\n"}, ANA, "2025-03-19 16:30:00", "feat: add Spanish locale")
    s.commit("I3", "I2", {"src/i18n.js": "export const messages = { en: {}, es: {}, fr: {} };\n"}, ANA, "2025-03-21 15:05:00", "feat: add French locale")
    s.set_ref(head("feature/i18n"), s.c["I3"]["sha"])
    s.forge_ref("refs/pull/10/head", "I3")

    # docs/onboarding (Dana) and feature/search-filters (Eli) start before retention.
    s.commit("O1", "M6", {"docs/onboarding.md": "# Onboarding\n\n1. Clone the repository.\n"}, DANA, "2025-03-20 09:15:00", "docs: start onboarding guide")
    s.set_ref(head("docs/onboarding"), s.c["O1"]["sha"])
    s.commit("S1", "M5", {"src/filters.js": "export const filters = [];\n"}, ELI, "2025-03-20 07:30:00", "feat: filter registry")
    s.set_ref(head("feature/search-filters"), s.c["S1"]["sha"])

    # ---- from here on the push log has every event ----
    s.commit("C1", "M6", {"src/checkout.js": "export function checkout(cart) {\n  return { ok: true, cart };\n}\n"}, BEN, "2025-03-24 09:30:00", "feat: checkout v2 skeleton")
    s.push(head("feature/checkout-v2"), "C1", BEN, "2025-03-24 09:31:02")

    s.commit("M7", "M6", {"src/cart.js": "export function total(items) {\n  if (!items || items.length === 0) return 0;\n  return items.reduce((sum, i) => sum + i.price, 0);\n}\n"},
             BEN, "2025-03-26 08:50:00", "fix: guard against empty cart on checkout")
    s.push(head("main"), "M7", BEN, "2025-03-26 08:51:10")

    s.commit("C2", "C1", {"src/checkout.js": "export function checkout(cart) {\n  const total = cart.items.length;\n  return { ok: total > 0, cart };\n}\n"}, BEN, "2025-03-26 13:20:00", "feat: validate cart before checkout")
    s.push(head("feature/checkout-v2"), "C2", BEN, "2025-03-26 13:21:40")

    s.commit("S2", "S1", {"src/filters.js": "export const filters = ['price'];\n"}, ELI, "2025-03-27 08:15:00", "feat: price filter")
    s.push(head("feature/search-filters"), "S2", ELI, "2025-03-27 08:16:05")

    s.commit("P1", "M7", {"src/profile.js": "export const profile = { name: '', email: '' };\n"}, DANA, "2025-03-27 10:05:00", "feat: profile email field")
    s.push(head("feature/profile-page"), "P1", DANA, "2025-03-27 10:06:30")
    s.commit("P2", "P1", {"src/profile.js": "export const profile = { name: '', email: '', avatar: null };\n"}, DANA, "2025-03-28 14:45:00", "feat: profile avatar field")
    s.push(head("feature/profile-page"), "P2", DANA, "2025-03-28 14:46:12")
    s.forge_ref("refs/pull/13/head", "P2")

    s.commit("C3", "C2", {"src/checkout.js": "export function checkout(cart) {\n  const total = cart.items.length;\n  return { ok: total > 0, cart, step: 'review' };\n}\n"}, BEN, "2025-03-31 09:10:00", "feat: checkout review step")
    s.push(head("feature/checkout-v2"), "C3", BEN, "2025-03-31 09:11:20")
    s.forge_ref("refs/pull/11/head", "C3")

    # QA signs off a release candidate with an annotated tag on the original C3.
    tag_env = {"GIT_COMMITTER_NAME": ELI.name, "GIT_COMMITTER_EMAIL": ELI.email,
               "GIT_COMMITTER_DATE": "%d %s" % (utc("2025-03-31 11:05:00"), ELI.tz)}
    s.git.run("tag", "-a", "-m", "QA sign-off: checkout v2 release candidate 1", "qa/checkout-v2-rc1", s.c["C3"]["sha"], env=tag_env)
    tag_obj = s.git.run("rev-parse", "refs/tags/qa/checkout-v2-rc1").strip()
    s.refs["refs/tags/qa/checkout-v2-rc1"] = tag_obj
    s.events.append({"ts": utc("2025-03-31 11:05:30"), "actor": ELI.login, "via": "git",
                     "ref": "refs/tags/qa/checkout-v2-rc1", "before": None, "after": tag_obj, "forced": False})

    # Ana cherry-picks Ben's fix to the release branch (git cherry-pick -x).
    s.replay("X1", "M7", "M6", ANA, "2025-03-31 14:30:00",
             body="(cherry picked from commit %s)" % s.c["M7"]["sha"])
    s.push(head("release/1.x"), "X1", ANA, "2025-03-31 14:31:00")
    s.push("refs/tags/v1.0.1", "X1", ANA, "2025-03-31 14:32:10")

    s.commit("O2", "O1", {"docs/onboarding.md": "# Onboarding\n\n1. Clone the repository.\n2. Run the linter.\n"}, DANA, "2025-04-01 10:40:00", "docs: add lint step")
    s.push(head("docs/onboarding"), "O2", DANA, "2025-04-01 10:41:05")

    s.commit("M8", "M7", {"README.md": "# acme-storefront\n\nSynthetic repository for a git forensics lab. Nothing here is real.\n\nRun `npm run lint` before opening a pull request.\n"},
             ANA, "2025-04-01 15:10:00", "docs: update README with run instructions")
    s.push(head("main"), "M8", ANA, "2025-04-01 15:11:00")

    # Dana amends her own last docs commit the next morning and force-pushes. Legitimate.
    s.commit("O2b", "O1", {"docs/onboarding.md": "# Onboarding\n\n1. Clone the repository.\n2. Run the linter with `npm run lint`.\n"},
             DANA, "2025-04-01 10:40:00", "docs: add lint step", cwhen="2025-04-02 08:05:00")
    s.push(head("docs/onboarding"), "O2b", DANA, "2025-04-02 08:05:30")

    s.commit("R1", "M8", {"src/cart.js": "export function total(items) {\n  if (!items || items.length === 0) return 0;\n  const sum = items.reduce((acc, i) => acc + i.price, 0);\n  return Math.round(sum * 100) / 100;\n}\n"},
             BEN, "2025-04-02 09:20:00", "fix: round cart total to cents")
    s.push(head("fix/cart-rounding"), "R1", BEN, "2025-04-02 09:21:15")

    s.commit("S3", "S2", {"src/filters.js": "export const filters = ['price', 'brand'];\n"}, ELI, "2025-04-03 06:50:00", "feat: brand filter")
    s.push(head("feature/search-filters"), "S3", ELI, "2025-04-03 06:51:00")
    s.forge_ref("refs/pull/12/head", "S3")

    s.commit("R2", "R1", {"src/cart.test.js": "import { total } from './cart.js';\nconsole.assert(total([{ price: 0.1 }, { price: 0.2 }]) === 0.3);\n"},
             BEN, "2025-04-03 08:10:00", "test: cart rounding case")
    s.push(head("fix/cart-rounding"), "R2", BEN, "2025-04-03 08:11:10")
    s.forge_ref("refs/pull/14/head", "R2")

    # Ana rebases feature/i18n onto main and force-pushes. Legitimate.
    s.replay("I1r", "I1", "M8", ANA, "2025-04-03 15:02:11")
    s.replay("I2r", "I2", "I1r", ANA, "2025-04-03 15:02:12")
    s.replay("I3r", "I3", "I2r", ANA, "2025-04-03 15:02:13")
    s.push(head("feature/i18n"), "I3r", ANA, "2025-04-03 15:02:40")
    s.forge_ref("refs/pull/10/head", "I3r")

    s.commit("D1", "M8", {"package.json": '{\n  "name": "acme-storefront",\n  "version": "0.1.1",\n  "private": true,\n  "scripts": { "lint": "eslint --max-warnings 0 src" }\n}\n'},
             ELI, "2025-04-04 07:05:00", "chore: bump version to 0.1.1")
    s.push(head("chore/deps-bump"), "D1", ELI, "2025-04-04 07:06:00")

    # ---- wave 1: 2025-04-08, 02:14 to 02:20 UTC, with Dana's credentials ----
    s.rewrite_with_payload("C2w", "C2", "C1", DANA, "2025-04-08 02:14:07")
    s.rewrite_with_payload("C3w", "C3", "C2w", DANA, "2025-04-08 02:14:08")
    s.push(head("feature/checkout-v2"), "C3w", DANA, "2025-04-08 02:14:21")
    s.forge_ref("refs/pull/11/head", "C3w")

    s.rewrite_with_payload("P2w", "P2", "P1", DANA, "2025-04-08 02:16:52")
    s.push(head("feature/profile-page"), "P2w", DANA, "2025-04-08 02:17:03")
    s.forge_ref("refs/pull/13/head", "P2w")

    s.rewrite_with_payload("R1w", "R1", "M8", DANA, "2025-04-08 02:19:30")
    s.rewrite_with_payload("R2w", "R2", "R1w", DANA, "2025-04-08 02:19:31")
    s.push(head("fix/cart-rounding"), "R2w", DANA, "2025-04-08 02:19:44")
    s.forge_ref("refs/pull/14/head", "R2w")

    # ---- the infection reaches main, is cleaned, comes back, is cleaned again ----
    s.merge("M9", "M8", "P2w", "M7", ANA, "2025-04-08 16:00:12", "Merge pull request #13 from feature/profile-page")
    s.push(head("main"), "M9", ANA, "2025-04-08 16:00:12", via="web")

    s.snapshot_commit("K1", ["M9"], disinfect(s.c["M9"]["files"]), ANA, "2025-04-09 14:30:00", ANA, "2025-04-09 14:30:00",
                      "fix: remove injected code from build.config.js")
    s.push(head("main"), "K1", ANA, "2025-04-09 14:31:00")

    s.snapshot_commit("K3", ["C3w"], disinfect(s.c["C3w"]["files"]), BEN, "2025-04-10 08:40:00", BEN, "2025-04-10 08:40:00",
                      "chore: remove stray code from config")
    s.push(head("feature/checkout-v2"), "K3", BEN, "2025-04-10 08:41:00")
    s.forge_ref("refs/pull/11/head", "K3")

    # A stale, still infected branch is merged: the payload returns to main.
    s.merge("M10", "K1", "R2w", "M8", ELI, "2025-04-10 11:20:05", "Merge pull request #14 from fix/cart-rounding")
    s.push(head("main"), "M10", ELI, "2025-04-10 11:20:05", via="web")

    s.snapshot_commit("K2", ["M10"], disinfect(s.c["M10"]["files"]), ANA, "2025-04-11 14:15:00", ANA, "2025-04-11 14:15:00",
                      "fix: remove injected code again and freeze merges")
    s.push(head("main"), "K2", ANA, "2025-04-11 14:16:00")

    # ---- wave 2: 2025-04-14, 03:41 to 03:45 UTC ----
    s.rewrite_with_payload("S2w", "S2", "S1", DANA, "2025-04-14 03:41:12")
    s.rewrite_with_payload("S3w", "S3", "S2w", DANA, "2025-04-14 03:41:13")
    s.push(head("feature/search-filters"), "S3w", DANA, "2025-04-14 03:41:25")
    s.forge_ref("refs/pull/12/head", "S3w")

    s.rewrite_with_payload("D1w", "D1", "M8", DANA, "2025-04-14 03:43:02")
    s.push(head("chore/deps-bump"), "D1w", DANA, "2025-04-14 03:43:11")

    # A new commit that claims to be a cleanup by Ben, but puts the payload back.
    s.snapshot_commit("F1", ["K3"], infect(s.c["K3"]["files"]), BEN, "2025-04-11 09:12:00", DANA, "2025-04-14 03:44:47",
                      "chore: cleanup config formatting")
    s.push(head("feature/checkout-v2"), "F1", DANA, "2025-04-14 03:44:58")
    s.forge_ref("refs/pull/11/head", "F1")

    sha = lambda key: s.c[key]["sha"]
    waves = [
        {"id": 1, "members": ["C2w", "C3w", "P2w", "R1w", "R2w"]},
        {"id": 2, "members": ["S2w", "S3w", "D1w", "F1"]},
    ]
    roles = {"C2w": "introduces", "C3w": "carries", "P2w": "introduces", "R1w": "introduces", "R2w": "carries",
             "S2w": "introduces", "S3w": "carries", "D1w": "introduces", "F1": "introduces"}
    truth = {
        "scenario": SCENARIO_ID,
        "ioc": IOC,
        "default_branch": DEFAULT_BRANCH,
        "attacker_commits": {
            sha(k): {"key": k, "role": roles[k], "kind": "forged-new" if k == "F1" else "rewrite",
                     "wave": next(w["id"] for w in waves if k in w["members"])}
            for k in roles
        },
        "waves": [
            {"id": w["id"], "committer_email": DANA.email,
             "start": iso(min(s.c[k]["cdate"] for k in w["members"])),
             "end": iso(max(s.c[k]["cdate"] for k in w["members"])),
             "commits": sorted(sha(k) for k in w["members"])}
            for w in waves
        ],
        "contaminated_legit_commits": sorted([sha("M9"), sha("M10")]),
        "genuine_cleanups": sorted([sha("K1"), sha("K2"), sha("K3")]),
        "disguised_cleanups": [sha("F1")],
        "default_branch_state": {
            "tip_clean": True,
            "infection_windows": [
                {"first_infected": sha("M9"), "first_clean": sha("K1")},
                {"first_infected": sha("M10"), "first_clean": sha("K2")},
            ],
        },
        "benign_rewrites": {
            sha("M3"): "forge rebase-merge", sha("M5"): "forge rebase-merge", sha("X1"): "cherry-pick",
            sha("I1r"): "self rebase", sha("I2r"): "self rebase", sha("I3r"): "self rebase",
            sha("O2b"): "self amend",
        },
        "first_malicious_activity": iso(s.c["C2w"]["cdate"]),
        "naive_author_date_trap": iso(min(s.c[k]["adate"] for k in roles)),
        "compromised_account": DANA.login,
        "attribution_level": "account",
        "keys": {k: v["sha"] for k, v in s.c.items()},
    }
    return truth


def _tree_has_ioc(git: Git, obj: str) -> bool:
    proc = subprocess.run(["git", "grep", "-q", "-F", "-e", IOC, obj], env=git.env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return proc.returncode == 0


def _write_outputs(s: Scenario, truth: dict, out_dir: Path) -> dict:
    git = s.git
    # Final ref snapshot straight from the repository (peeled for annotated tags).
    refs = []
    fmt = "%(refname)%00%(objectname)%00%(objecttype)%00%(*objectname)"
    for line in git.run("for-each-ref", "--format=" + fmt).splitlines():
        name, obj, kind, peeled = line.split("\x00")
        refs.append({"ref": name, "object": obj, "type": kind, "commit": peeled or obj})
    main_tip = next(r["commit"] for r in refs if r["ref"] == DEFAULT_BRANCH)

    infected, clean, open_risk, merged_infected = [], [], [], []
    for r in refs:
        if _tree_has_ioc(git, r["commit"]):
            infected.append(r["ref"])
            is_merged = git.ok("merge-base", "--is-ancestor", r["commit"], main_tip)
            (merged_infected if is_merged else open_risk).append(r["ref"])
        else:
            clean.append(r["ref"])
    truth["infected_refs"] = sorted(infected)
    truth["clean_refs"] = sorted(clean)
    truth["reinfection_risk_refs"] = sorted(open_risk)
    truth["merged_infected_refs"] = sorted(merged_infected)

    # Push log: only what the forge still retains.
    retention = calendar.timegm(time.strptime(RETENTION_START, "%Y-%m-%dT%H:%M:%SZ"))
    kept = sorted((e for e in s.events if e["ts"] >= retention), key=lambda e: e["ts"])
    log_lines = []
    by_after = {}
    for n, event in enumerate(kept, start=1):
        rec = {"id": "evt-%04d" % n, "ts": iso(event["ts"]), "actor": event["actor"], "via": event["via"],
               "ref": event["ref"], "before": event["before"], "after": event["after"], "forced": event["forced"]}
        by_after.setdefault(event["after"], []).append(rec["id"])
        log_lines.append(json.dumps(rec, sort_keys=True))
    push_log = out_dir / "push_log.jsonl"
    write_text(push_log, "\n".join(log_lines) + "\n")

    for wave in truth["waves"]:
        wave["push_events"] = sorted(eid for sha in wave["commits"] for eid in by_after.get(sha, []))

    manifest = {
        "scenario": SCENARIO_ID,
        "note": "Synthetic evidence set. Every person, date and identifier is invented.",
        "inputs": {
            "repository": "evidence.git (bare; analyse it without creating a working tree)",
            "push_log": "push_log.jsonl",
            "push_log_sha256": hashlib.sha256(push_log.read_bytes()).hexdigest(),
            "push_log_retention_start": RETENTION_START,
        },
        "ioc": IOC,
        "default_branch": DEFAULT_BRANCH,
        "forge_committer_email": WEB.email,
        "refs": refs,
    }
    write_text(out_dir / "evidence_manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    write_text(out_dir / "ground_truth.json", json.dumps(truth, indent=2, sort_keys=True) + "\n")
    return {"refs": refs, "events": len(kept), "truth": truth}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", default="build", help="output directory (default: build)")
    args = parser.parse_args(argv)
    result = build(Path(args.out))
    truth = result["truth"]
    print("scenario        : %s" % SCENARIO_ID)
    print("refs            : %d" % len(result["refs"]))
    print("push log events : %d (retention starts %s)" % (result["events"], RETENTION_START))
    print("attacker commits: %d in %d waves" % (len(truth["attacker_commits"]), len(truth["waves"])))
    print("written to      : %s" % Path(args.out).resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
