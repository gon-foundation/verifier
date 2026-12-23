# Pilot RP:CB, third edition (23 December 2026)

The pilot of 22 December 2026 ([first edition](../bio-pilot-rpcb-2026-12-22/README.md)), decided with the rules of draft-gravit-gevp-23. Data, mapping, profile, keys and limits are those of the first edition and are described there; the data file is read from its folder.

## What changed

The profile asks for at least two independent sources. Until now a source counted whatever its Record said, so an effect whose replication gave no verdict still met the profile. Now only sources whose Records have result true count.

| | [Second edition](../bio-pilot-rpcb-2026-12-23/README.md) | Third edition |
|---|---|---|
| Verified Fact | 36 | 36 |
| Probabilistic Assessment, DEGRADED | 100 | 4 |
| No state, REJECTED (profile not met) | 0 | 96 |

REJECTED means that the evidence does not meet this profile. It does not mean that the effect was shown to be false.

The four effects that stay DEGRADED are p9-e2-f2, p9-e2-f3, p9-e2-f4 and p48-e1-f1. Two sources support each of them, but an internal replication without a verdict represents its team, so convergence fails (first edition, "A property of the protocol that the pilot made visible").

The outcome column is the same in all 136 lines: 36 Verified Fact, 42 original not significant, 51 no significant replication, 7 a replication contradicts.

## Repeat it

```bash
git clone https://github.com/gon-foundation/verifier && cd verifier
pip install -e .
python tools/bio_pilot_rpcb.py     # writes this folder
```

`summary.json` holds the sha256 of `decisions.jsonl`. For the second edition, check out tag `v0.10.0` before the last command.
