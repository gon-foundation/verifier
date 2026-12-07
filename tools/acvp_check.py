"""Checks the libraries behind gravit_verifier/hybrid.py against the official
NIST ACVP sigVer vectors (pure mode, external interface):
ML-DSA-65 with `cryptography`, SLH-DSA-SHA2-128s with `SLH-DSA`.

    python tools/acvp_check.py ML-DSA-sigVer-FIPS204.json SLH-DSA-sigVer-FIPS205.json

The files are internalProjection.json from
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
"""
import json
import sys

import slhdsa
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey


def mldsa_ok(t):
    try:
        MLDSA65PublicKey.from_public_bytes(bytes.fromhex(t["pk"])).verify(
            bytes.fromhex(t["signature"]), bytes.fromhex(t["message"]), bytes.fromhex(t["context"]))
        return True
    except (InvalidSignature, ValueError):
        return False


def slhdsa_ok(t):
    try:
        pk = slhdsa.PublicKey.from_digest(bytes.fromhex(t["pk"]), slhdsa.sha2_128s)
        return bool(pk.verify_pure(bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["context"])))
    except Exception:
        return False


def run(path, param, check):
    groups = [g for g in json.load(open(path))["testGroups"]
              if g["parameterSet"] == param and g["signatureInterface"] == "external" and g["preHash"] == "pure"]
    n = bad = 0
    for g in groups:
        for t in g["tests"]:
            n += 1
            if check(t) != t["testPassed"]:
                bad += 1
                print(f"MISMATCH {param} tcId {t['tcId']} ({t.get('reason')})")
    print(f"{param}: {n} vectors, {n - bad} agree with NIST, {bad} differ")
    return bad


if __name__ == "__main__":
    sys.exit(1 if run(sys.argv[1], "ML-DSA-65", mldsa_ok) + run(sys.argv[2], "SLH-DSA-SHA2-128s", slhdsa_ok) else 0)
