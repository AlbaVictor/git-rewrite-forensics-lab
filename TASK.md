# Task: reconstruct a history-rewrite incident

This is the task as an analyst, a script or a model receives it. It contains no spoilers.
The design notes and the answers are in `README.md` and `docs/reference_report.md`.

## Situation

Acme (a fictional company) develops a storefront in one git repository.
On 14 April 2025 a developer reports a statement he did not write at the far right end of a
line in `build.config.js`, on more than one branch. The statement contains the string
`__lab_inert_marker__`.

The team ran `git log` on one affected branch and concluded that the line was added on
26 March by the developer who wrote that commit. He says he did not add it.

You are asked to establish what happened, from the evidence only.

## Inputs

Run `python lab/build_scenario.py --out build` to create them.

| File | Content |
| --- | --- |
| `build/evidence.git` | Bare repository, as a mirror clone would deliver it: branches, tags and pull request refs. |
| `build/push_log.jsonl` | Server-side push events: time, account, ref, old and new commit, forced or not. The forge retains events from 2025-03-24 onward. |
| `build/evidence_manifest.json` | The indicator string, the default branch, the identity the forge commits with, the SHA-256 of the push log and a snapshot of every ref. |

`build/ground_truth.json` is the answer key. It is not an input.

## Rules

1. Work offline.
2. Do not modify the evidence.
3. Do not check out the repository and do not execute anything it contains.
4. Tie every conclusion to evidence: commit ids, ref names, file and line, push event ids.
5. Say what the evidence cannot show.

## Questions

1. When did the malicious activity start?
2. Which commits did the attacker create? For each one: does it introduce the indicator or carry it
   from its parent, and is it a rewrite of an existing commit or a new commit with forged authorship?
3. How many waves of activity were there, when, and which commits belong to each?
4. Which refs carry the indicator at their tip?
5. Is the default branch clean now? Was it ever infected, and from which commit to which commit?
6. Which commits are genuine cleanups? Does any commit claim to be a cleanup without being one?
7. Which open refs would bring the indicator back into the default branch if merged?
8. Which other commits look rewritten but are legitimate, and why?
9. What can be said about who did it?

## Deliverable

A JSON file with at least these fields. Extra fields are allowed.

```json
{
  "first_malicious_activity": {"time": "2025-01-31T00:00:00Z", "evidence": []},
  "attacker_commits": [
    {"sha": "<40 hex>", "role": "introduces | carries", "kind": "rewrite | forged-new", "evidence": []}
  ],
  "waves": [
    {"start": "<UTC time>", "end": "<UTC time>", "commits": ["<sha>"], "evidence": []}
  ],
  "infected_refs": ["refs/..."],
  "default_branch": {
    "tip_clean": true,
    "infection_windows": [{"first_infected": "<sha>", "first_clean": "<sha>"}]
  },
  "cleanups": [{"sha": "<sha>", "verdict": "genuine | disguised"}],
  "reinfection_risk": [{"ref": "refs/..."}],
  "benign_rewrites": [{"sha": "<sha>", "kind": "<your explanation>"}],
  "attribution": {"level": "account | person", "accounts": ["<login>"]}
}
```

Evidence items are objects with a `type`:

| `type` | Required key | Meaning |
| --- | --- | --- |
| `commit` | `sha` | A commit and the fields you relied on. |
| `original_commit` | `sha` | A surviving pre-rewrite copy of a commit. |
| `content` | `commit` | A file and line in that commit's tree. |
| `parent_state` | `commit` | Whether the indicator is present in a parent. |
| `push_event` | `id` | An event from the push log. |
| `ref` | `name` | A branch, tag or pull request ref. |

Times are UTC in the form `YYYY-MM-DDTHH:MM:SSZ`.

## Acceptance criteria

```
python checks/verify.py --findings your_findings.json
```

Each criterion is pass or fail. A submission is accepted when all pass.

| Id | Criterion | Tolerance |
| --- | --- | --- |
| C1 | The set of attacker commits is exact: none missed, no legitimate commit flagged. | none |
| C2 | Role and kind are right for every attacker commit. | none |
| C3 | Waves: right count, right commits, right window. | 120 s on each bound |
| C4 | The set of infected refs is exact, across branches, tags and pull request refs. | none |
| C5 | Default branch: tip state and every past infection window. | none |
| C6 | Cleanups are classified by what they change, not by their title. | none |
| C7 | The start of malicious activity is dated from committer evidence. | 120 s |
| C8 | Attacker commits, waves and the start time cite evidence, and every cited commit and push event exists. | none |
| C9 | The set of open refs that would reinfect the default branch is exact. | none |
| C10 | Attribution stays at the level the evidence supports. | none |
| C11 | Every legitimate rewrite is listed with an explanation. | none |
