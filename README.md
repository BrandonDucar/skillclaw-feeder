# SkillClaw Session Feeder

Converts DreamNet session records into the native schema the SkillClaw evolve
engine actually consumes (one `.json` per session, `turns[]` with genuine
`read_skills`/`modified_skills` references, outcomes mapped into
`aggregate`/`prm_score`/final-turn text). Built to the frozen bundle contract
in `contracts/`.

**Status: PROPOSED — staging only.** Evidence level: feeder v2.2 was executed
by the Cycle 26 checker driver — a synthetic known-pattern session grouped
(`groups_out = 1`), the archive chain verified, and the P21 multi-round
URL-encoding probe is caught by construction. The head file's SHA-256 matches
the Dropbox record (`032cd3b4…`). A real-batch host drain through the live
evolve engine is still owed (Verity host step).

## Files

| File | What | SHA-256 |
|---|---|---|
| `skillclaw_session_feeder_v2_2_20261230.py` | Feeder v2.2 (head) | `032cd3b4…` ✓ matches record |
| `contracts/dreamnet-skillclaw-session-bundle-entry.v1.schema.json` | Frozen bundle-entry contract (draft-2020-12) | `1ccc7d55…` ✓ matches record |
| `history/skillclaw_session_feeder_v2_1.py` | Feeder v2.1 | `83b1f3e3…` ✓ matches record |

## TODO — missing tests

- **No test suite exists for v2.2.** Thread C's own feeder test file was never
  uploaded (searched, not found). The checker's driver run is the only
  execution evidence. A real suite is owed before this leaves staging.
- Feeder v1 and v2 standalone files were never present locally (v2's graded
  record — 22,934 B, sha `0a004720…` — refers to a Dropbox drop that was not
  downloaded); only v2.1+ are staged.

## Run

```bash
python3 -m py_compile skillclaw_session_feeder_v2_2_20261230.py
```

> **License: PROPOSED.** The `LICENSE` file in this repo is MIT, staged
> 2026-12-29. It is **not decided** — Brandon ratifies the license at publish
> time. Do not treat this staging copy as a published grant.

## Provenance

Staged locally 2026-12-29 from the graded DreamNet thread artifacts of
2026-12-30 (Cycles 20–26). Code was extracted from the markdown drops exactly
as graded; every file whose graded SHA-256 was on record reproduces that hash
byte-for-byte (see the staging packet). The source drops in
`~/workspace/dreamnet/dropbox-check-20261229/` remain the graded record.
This repo is a local staging extraction — **not published, no remote**.
