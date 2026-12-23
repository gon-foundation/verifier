# Pilot RP:CB, second edition (23 December 2026)

The pilot of 22 December 2026 ([first edition](../bio-pilot-rpcb-2026-12-22/README.md)), decided again after the correction of issue #33. Data, mapping, profile, keys and limits are those of the first edition and are described there; the data file is read from its folder.

## What changed

The Decision Record must list every counted Record without a verdict or with result false. In the first edition it did so only when the claim reached the Verified Fact gate. All 136 claims were decided as they should be, but in 93 of them the record did not name the Records without a verdict, or a contradicting one next to them.

| | First edition | Second edition |
|---|---|---|
| Verified Fact | 36 | 36 |
| Not Verified Fact: original not significant | 42 | 42 |
| Not Verified Fact: no significant replication | 51 | 51 |
| Not Verified Fact: a replication contradicts | 7 | 7 |
| `decision_id` that differ | | 93 |
| sha256 of `decisions.jsonl` | `7c35cd11...9a86` | `3559ec59...4dba` |

The 93 are the 42 and the 51 effects of the second and third row. In every one of the 136 lines, `decision_id` is the only member that can differ; outcome, status, state and profile result are the same. `tests/test_bio_pilot.py` checks this.

The first edition stays as published. Its `decision_id`s belong to the code of commit `5df8308` and earlier.

## Repeat it

```bash
git clone https://github.com/gon-foundation/verifier && cd verifier
pip install -e .
python tools/bio_pilot_rpcb.py     # writes this folder; summary.json: decisions_sha256 3559ec59...4dba
```

For the first edition, check out commit `5df8308` before the last command.

---

Note added on 23 December 2026: the text and files above are unchanged. With the rules of draft-gravit-gevp-23 the script writes the [third edition](../bio-pilot-rpcb-2026-12-23-ed3/README.md). To repeat this second edition, check out tag `v0.10.0` before running the script.
