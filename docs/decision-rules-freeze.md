# Decision rules: no changes from 4 January to 5 March 2027

The Foundation does not change the decision rules of GEVP for 60 days, from
2027-01-04T00:00:00Z to 2027-03-05T00:00:00Z. Revisions followed each other
quickly: revision 12 was posted on 2 November 2026 and revision 23 on
23 December 2026. Anyone who implements or reviews the rules needs a text that
stays the same.

## What stays the same

The rules of [draft-gravit-gevp-23](https://datatracker.ietf.org/doc/draft-gravit-gevp/23/)
as release v0.12.0 applies them. The same input gives the same state, status,
reason and `decision_id`. The reference points are the 65 core vectors and the
197 cases of gevp-conformance 0.7.

## What may change

- **A security fix.** If it changes a decision, we publish an advisory.
- **The correction of an error:** the code does not do what the draft says, or
  the draft contradicts itself. We publish the affected cases, before and after.
- Everything that changes no decision: documentation, tools, tests, speed,
  integrations, and the registry of operators.

Every exception that changes a decision is listed below with its date, its
reason and its pull request.

## What we ask for

Please read the rules, implement them from the text alone, or send a case that
they decide wrongly. We collect proposals in the issues during this time and
decide on them after 5 March.

## Exceptions

None so far.
