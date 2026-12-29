# git-rewrite-forensics-lab

A reproducible forensic reconstruction exercise: a synthetic git repository in which an attacker
rewrote history, a reference solution that reconstructs what happened from evidence alone, and
automated acceptance checks that grade any answer, including the wrong ones.

Everything runs offline with Python and git. The evidence is never checked out and nothing in it
is executed.

## Why this exists

When injected code turns up in a repository, the first question is when it got there. If an attacker
rewrote existing commits, `git log` answers that question with the wrong date and the wrong person,
because git keeps the original author dates on rewritten commits.

This lab turns that problem into an exercise that can be inspected, rerun and challenged. The
company, people, dates, commits and files are fictional, and the "payload" is an inert marker string.
The attack patterns are realistic on purpose: rewritten history, code hidden behind whitespace, a
misleading cleanup commit and reinfection through stale branches.

## The idea in 30 seconds

Every commit stores two timestamps and two identities.

| Field | Set when | After a rewrite (amend, rebase) |
| --- | --- | --- |
| author, author date | the change was first written | preserved |
| committer, committer date | this commit object was created | set again |

`git log` prints the author fields by default. After a rewrite it shows an old date and the
original developer next to code that developer never wrote. Reading both fields separates the two
stories.

Both dates are set by the client, so neither is proof alone. The reference solution does not stop at
metadata: it ties each conclusion to content (where the indicator first appears), to surviving
copies of the original commits, and to server-side push events.

## Quick start

```
python run_all.py
```

This builds the evidence, runs the reference solution, checks it against the acceptance criteria
and runs the tests. The last lines look like this:

```
11 of 11 criteria passed
...
Ran 13 tests in 18.2s

OK

All steps passed. Read build/report.md, or docs/reference_report.md for the committed copy.
```

Step by step:

```
python lab/build_scenario.py --out build     # evidence.git, push_log.jsonl, manifest, ground truth
python solution/analyze.py                   # build/findings.json and build/report.md
python checks/verify.py                      # the 11 acceptance criteria
python -m unittest discover -s tests -v      # 13 tests
```

To see the result without running anything, read
[`docs/reference_report.md`](docs/reference_report.md). A test fails if that file stops matching
what the reference solution produces.

## What is in the repository

| Path | What it is |
| --- | --- |
| [`TASK.md`](TASK.md) | The task as an analyst or a model receives it: situation, inputs, rules, questions, output schema, acceptance criteria. No spoilers. |
| `lab/build_scenario.py` | Deterministic generator. Builds the evidence with git plumbing only, with fixed identities and dates, ignoring the local git configuration. Same commit ids on every run. |
| `solution/analyze.py` | Reference solution. Read-only. Writes `findings.json` (machine-checkable) and `report.md`. |
| `checks/verify.py` | 11 binary acceptance criteria with stated tolerances. Grades any `findings.json`. |
| `tests/` | 13 tests: determinism, evidence left untouched, reference solution accepted, 7 known-wrong answers rejected for the right reason. |
| `docs/reference_report.md` | The report the reference solution produces for this scenario. |

## The scenario (spoilers)

A storefront project with four developers: 35 commits on 18 refs (9 branches, 2 tags, 7 pull
request refs) and 29 push events. One developer account is used to rewrite commits on other
people's branches in two short waves, six days apart, always at night for that account.

The exercise is built around the conclusions that look right and are wrong.

| Shortcut | What it concludes | What the evidence shows |
| --- | --- | --- |
| Read `git log` | "Ben added the code on 26 March." | That commit object was created on 8 April by another identity. A QA tag from 31 March still points at the clean original. |
| Flag commits whose committer is not the author | "These are the attacker's." | 5 legitimate commits match (forge rebase-merges, a cherry-pick, two merges) and one attacker commit does not, because the account rewrote its own commit. |
| Flag commits whose two dates differ | "These were rewritten by the attacker." | 7 legitimate rewrites match: forge rebase-merges, a cherry-pick, a rebase and an amend by their own authors. |
| Search the default branch | "main is clean, so we are fine." | main is clean at the tip. It was infected twice, and 5 open refs would infect it again if merged. |
| Trust commit titles | "The cleanup commit fixed it." | Three cleanups are real. One commit titled as a cleanup puts the code back, under a forged author. |
| Look for force pushes | "Force pushes are the attack." | Two force pushes are legitimate, one of them by the compromised account, and one malicious push is an ordinary fast-forward. |
| Name the account owner | "Dana did it." | The evidence reaches the account and the git identity. It does not reach a person. |

## How the reference solution works

1. **Verify the inputs.** The push log hash must match the evidence manifest.
2. **Read every commit on every ref** with both identities and both dates. Branches, tags and pull
   request refs are all included.
3. **Sweep content.** For each commit, is the indicator in its tree? A commit *introduces* it when no
   parent has it, and *carries* it otherwise.
4. **Find the waves.** Group the introducing commits by committer identity and committer time, then
   add the other commits rewritten in the same burst.
5. **Look for surviving originals.** A commit with the same author, author date and subject under
   another id is a copy. Equal patch ids mean the same change was replayed (rebase, cherry-pick).
   Different patch ids show what the rewrite added.
6. **Correlate with the push log.** Server times confirm or contradict the committer dates, and show
   which account moved each ref and whether the push replaced history.
7. **Explain every other rewrite.** Each legitimate commit whose dates or identities differ is listed
   with the reason it is legitimate.
8. **Judge cleanups by content.** A cleanup is a commit that removes the indicator from its parent,
   whatever its title says.
9. **Check the default branch** along its first-parent history, and **simulate merging** each infected
   open ref to see whether the indicator would return. The merge result is written to a scratch
   object directory, never to the evidence.
10. **Write down the limits** of what the evidence supports.

## What the push log adds

Run without the push log, the reference solution still passes 9 of the 11 criteria. For the two
others it declines to guess: it reports the kind of six commits as `undetermined`, names no
account, and states that the dates could not be corroborated. A test pins this behavior.

## Acceptance criteria

| Id | Criterion |
| --- | --- |
| C1 | Attacker commits identified exactly: none missed, no legitimate commit flagged. |
| C2 | Each attacker commit: introduces or carries, rewrite or forged-new. |
| C3 | Waves: count, window within 120 seconds, membership. |
| C4 | Infected refs across branches, tags and pull request refs. |
| C5 | Default branch: tip state and past infection windows. |
| C6 | Cleanups judged by content, not by commit title. |
| C7 | First malicious activity dated from committer evidence, within 120 seconds. |
| C8 | Every conclusion cites evidence that exists in the repository or the push log. |
| C9 | Open refs that would reinfect the default branch. |
| C10 | Attribution kept at account level. |
| C11 | Legitimate rewrites explained instead of flagged. |

## Known-wrong answers

A checker that accepts everything proves nothing. `tests/bad_submissions.py` builds seven plausible
wrong answers, and the tests assert that each one fails exactly the criteria it should.

| Wrong answer | Rejected by |
| --- | --- |
| Committer differs from author, so it is the attacker; dates from `git log` | all criteria except C8 |
| Any commit whose two dates differ is the attacker's | C1, C11 |
| Right commits, dated with author dates | C3, C7 |
| Only the default branch was searched | C4, C9 |
| Commit titles taken at face value | C6 |
| The account owner named as the attacker | C10 |
| A conclusion backed by a commit and an event that do not exist | C8 |

## Using the method on a real repository

- Acquire the repository yourself with `git clone --mirror` into an empty directory. A mirror clone
  brings every ref the server advertises, including pull request refs. A `.git` directory copied
  from someone else brings its own configuration and hooks, which git may execute.
- Do not check out. Work on the bare repository, with system and user git configuration disabled.
- Sweep every ref. Forge code search usually indexes only the default branch, so infected feature
  branches stay invisible to it.
- Do not rely on committer dates until something server-side agrees with them.
- Verify cleanups by content, and check what merging each open branch would do.
- State what the evidence cannot show, starting with the difference between an account and a person.

## Limitations

- The scenario is synthetic and small. It exercises the reasoning, not the scale of a real repository.
- The sweep looks for one indicator string. The whitespace check is an independent second detector,
  but injected code that avoids both would be missed.
- Pre-rewrite commits can be compared only where another ref still reaches them. In the scenario
  that is true for one of five rewritten branches.
- The push log is modeled on what forges record. Field names differ by product.

## Requirements

- Python 3.8 or newer, standard library only.
- git. Version 2.38 or newer is needed for the merge simulation; older versions skip that step and
  say so in the report.
- Tested on Linux with Python 3.8, 3.11, 3.12 and 3.13 and git 2.43. Written to run on Windows and
  macOS as well, where it has not been tested yet.

## License

MIT. See [`LICENSE`](LICENSE).

Built with AI-assisted development. The scenario, the method and the acceptance criteria are
documented so that every result can be verified without trusting the author or the tooling.
