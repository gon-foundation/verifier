# Registry serial, expiry and rollback

Status: implemented (experimental), 25 December 2026, in Python, Rust, Go and TypeScript. Vectors RU-P01 to RU-P22, RU-U01 to RU-U26 and RU-E01 to RU-E09 in `tests/golden/registry_update_vectors.json`. The text is planned for revision -01 of draft-gravit-agent-key-compromise, which is not posted yet.

## Problem

Root signatures over a registry do not expire. A registry that was replaced because a key was compromised still verifies, and whoever can deliver it to a relying party undoes the replacement. This can make a mandate active, not only cause refusals. Reproduced at 725512c in all four implementations with test keys:

- a resumption signed by a key that a later registry revokes lifts an ordinary suspension, and its stream verification makes a mandate count as live;
- a key registered after a compromise suspension, then compromised and revoked itself, lifts that suspension again;
- a forged resumption that the Trust Root withdrew counts again.

A new registry can do the same harm if it deletes a compromised key instead of marking it revoked (its suspensions become "unknown key"), or moves the key's `valid_from` to a later time.

## Two optional registry members

| Member | Value | Any other value |
|---|---|---|
| `registry_serial` | integer from 1 to 2^53-1, without fraction or exponent | registry rejected |
| `registry_expires` | timestamp `YYYY-MM-DDTHH:MM:SSZ` | registry rejected |

Both are covered by the root signatures. `registry_version` stays 1: it names the file format and is not a serial. A registry without these members is read as before, with the same digest and the same decisions.

## Expiry

If `evaluation_time` is later than `registry_expires`, or is missing or invalid, the kernel decides as if no registry had been loaded: a named mandate is `unknown` and the status REJECTED, other claims reach at most Probabilistic Assessment, and `registry_digest` is null. `registry_in_force` tells the caller which case it is. The kernel still reads no clock. **The caller must take `evaluation_time` from its own clock; if the requester supplies it, the expiry protects nothing.**

## Update check

`check_registry_update` (Rust the same; `CheckRegistryUpdate` in Go, `checkRegistryUpdate` in TypeScript) answers whether a registry that passed the signature check may be used for new decisions. It returns nothing if so, otherwise the reason. In this order:

1. no serial, although a serial is stored or a minimum is configured;
2. serial below the configured minimum;
3. serial below the stored one;
4. stored serial, but another file digest;
5. compared with the previous registry, if the caller still has it: a key is missing; the Operator of a key changed; a revoked key is no longer revoked; the `valid_from` of a key was added, changed or removed; a withdrawn event is no longer listed.

If no serial is stored, the serial of the previous registry counts as the stored one.

## What the caller must do

The kernel keeps no state. A caller that loads a registry without this check has no rollback protection; the command line tool is such a caller.

- Store serial and digest durably, in one atomic step with the check, before the first decision with the new registry.
- Pin a minimum serial next to the Trust Root, for the first contact and for a lost or restored store.
- Keep the stored serial when the Trust Root changes. A registry signed by three of four remaining holders still verifies after one root key is replaced.
- Do not apply the check when repeating an earlier decision; use the registry that decision names in `registry_digest`.

## Limits

- Within the validity period, withholding a newer registry is not detected.
- An expired registry stops every decision that needs it, so root key holders must sign a new one in time even if nothing changed. The period is not decided yet.
- The conformance suite stays at 0.7: it tests Decision Records of GEVP -23, which does not have these members. The new vectors run in the tests of each implementation.
