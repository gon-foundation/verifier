# Pilot: Reproducibility Project: Cancer Biology under a preclinical evidence profile (22 December 2026)

The 136 original positive effects of the Reproducibility Project: Cancer Biology (RP:CB), each with its replications, decided by the Gravit Verifier under the evidence profile `gevp-profile/bio-preclinical-pilot` (claimed state Verified Fact, accepted registry, at least two independent sources; [docs/bio-profile.md](../../docs/bio-profile.md)).

This is a test of the method on real replication data, not a judgement of the biology or of the original authors. The verdicts of each study come from RP:CB's own data; the verifier only applies the rules of GEVP to them.

## Data

- "RP_CB Final Analysis - Effect level data.csv" and its data dictionary, Center for Open Science, OSF project [e5nvr](https://osf.io/e5nvr/), licence CC BY 4.0. Copies in [`data/`](data/); sha256 of the data file `111a99b2fa5834161f48fc3038b96545dcc75dbdb8e5bff1736bd26bc40c9465`.
- Papers: Errington et al., *Challenges for assessing replicability in preclinical cancer biology*, eLife 2021, doi:10.7554/eLife.67995; *Investigating the replicability of preclinical cancer biology*, eLife 2021, doi:10.7554/eLife.71601.

## Mapping

The mapping was fixed in [`tools/bio_pilot_rpcb.py`](../../tools/bio_pilot_rpcb.py) before any Gravit outcome was computed. The column values had been looked at beforehand.

- One claim per effect whose original direction is "Positive" (136 effects from 22 papers). The 27 rows with an original null finding are left out.
- **The original study** gives one Record. Its result is true if the original p value is below 0.05; otherwise the Record has no verdict.
- **Each replication** of the effect gives one Record, internal replications included (for example the same experiment in another cell line). The result is taken from RP:CB's column "Observed difference in replication?":
  - Positive gives true;
  - Negative gives false;
  - Null, Null-positive and Null-negative give no verdict.
- **Theta** is 0.9 for a Record with a result and 0.5 for a Record without one.
- **Independence.** The original lab and the replication team are different operators with different provenance. Internal replications of one effect share operator and provenance, so they count as one source (CANON-IND-004).
- **Keys.** Records are signed with TEST keys that stand in for the two sides: v1 for the original lab, v2 for the replication lab. They are not signatures by these labs.
- **No Artifact Statement.** The data are not signed by their origin, so the profile does not ask for one.

## Result

| Outcome | Effects |
|---|---|
| Verified Fact | 36 |
| Not Verified Fact: original not significant | 42 |
| Not Verified Fact: no significant replication | 51 |
| Not Verified Fact: a replication contradicts | 7 |
| **Total** | **136** |

`decisions.jsonl` lists every effect with its Records' results, the Decision Record's status and state, the profile result and the `decision_id`. `summary.json` holds the counts and the sha256 of `decisions.jsonl`: `7c35cd11d5f7b9612d024853a9df656b5fd0414c0d453973cdcedc1c07ec9a86`.

## A property of the protocol that the pilot made visible

A direct count gives 40 effects with a significant original, at least one significant replication and no contradicting one. The verifier gives 36. The 4 effects (p9-e2-f2, p9-e2-f3, p9-e2-f4 and p48-e1-f1) each have several internal replications: at least one significant and at least one null.

GEVP represents each independent source by its **lowest-theta Record**, so that a source cannot outvote itself. The replication team is one source, so its null Record (theta 0.5) represents it. Convergence then fails (h = 0.5), and the claim stays a Probabilistic Assessment.

For biology this is a substantive choice: a team that finds an effect in one cell line and not in another is counted as an uncertain source. Whether that is right, or whether internal replications under different conditions should count separately, is a question for the profile and for GEVP-22 (independence by condition or method).

## Limits

- The p < 0.05 rule for the original study and RP:CB's classification of replications are simple criteria. RP:CB itself reports several criteria (direction and significance, effect sizes and confidence intervals, meta-analysis). This pilot uses one.
- Theta values are a convention of the pilot, not a statistical estimate.
- The keys are test keys and the data carry no origin signatures; the pilot shows the method, not a deployment.

## Repeat it

```bash
git clone https://github.com/gon-foundation/verifier && cd verifier
pip install -e .
python tools/bio_pilot_rpcb.py
# compares nothing by itself: check that summary.json shows decisions_sha256 7c35cd11...9a86
```

The script stops if the data file differs from the published one.

---

Note added on 23 December 2026: the text and files above are unchanged. After the correction of issue #33 the current code gives other `decision_id`s for 93 of the 136 effects, with the same outcomes; see the [second edition](../bio-pilot-rpcb-2026-12-23/README.md). To repeat this first edition, check out commit `5df8308` before running the script.
