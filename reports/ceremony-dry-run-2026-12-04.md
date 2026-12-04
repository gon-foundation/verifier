# Root key ceremony: dry run, 4 December 2026

Procedure: `docs/ceremony-dry-run.md`. Path tested: the fallback of
`docs/root-key-custody.md` §4 step 1 (key created and encrypted on the holder's own
computer with `tools/ceremony.py keygen`, no hardware token).

| Item | Value |
|---|---|
| Participants | holder 1 (dry run), maintainer |
| Device | holder's own computer (macOS), software key, encrypted with the holder's passphrase |
| Tool selftest | 3 of 3 `True` |
| Challenge | `gravit-root-key-v1 <holder> 2026-12-04`, 43 bytes, SHA-256 `b2dff1bf22019c042471775c30ae53f6138e158dfa579e20aa517b3e0f535967` |
| Signing command | `tools/ceremony.py sign` (plain Ed25519 over the exact bytes) |
| Signature | 64 bytes |
| Verification | `tools/ceremony.py verify`: **OK**, plain Ed25519 proof verified |
| Dry-run key id | `a4f1bf52c6607381` (not used anywhere; private key file destroyed after the run) |

Result: the fallback path produces signatures the kernel accepts. The hardware-token path
(YubiKey) is not yet tested; that needs one device.

Open decisions before the real ceremony (custody §8): the five holders (A1.1),
the device per holder (A1.2), where backups are kept (A1.4).
