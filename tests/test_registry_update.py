"""registry_serial, registry_expires and check_registry_update (docs/registry-rollback.md)."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import make_golden as g  # noqa: E402
import make_registry_vectors as maker  # noqa: E402
from gravit_verifier.explain import explain  # noqa: E402
from gravit_verifier.kernel import (EpistemicState, EvidenceRecord, VerificationRequest,  # noqa: E402
                                    evaluation_result)
from gravit_verifier.registry import RegistryError, check_registry_update, registry_in_force  # noqa: E402

DOC = json.loads(maker.OUT.read_text(encoding="utf-8"))


def ids(vectors):
    return [v["id"] for v in vectors]


@pytest.mark.parametrize("v", DOC["parse"], ids=ids(DOC["parse"]))
def test_members_accepted_or_registry_rejected(v):
    if v["accepted"]:
        maker.load(v)
    else:
        with pytest.raises(RegistryError, match="registry_(serial|expires) must be"):
            maker.load(v)


@pytest.mark.parametrize("v", DOC["updates"], ids=ids(DOC["updates"]))
def test_update(v):
    acc = v["accepted"] or {}
    previous = maker.load(DOC["registries"][v["previous"]]) if v["previous"] else None
    assert check_registry_update(maker.load(DOC["registries"][v["offered"]]), acc.get("serial"), acc.get("digest"),
                                 v["minimum_serial"], previous) == v["expected"]


@pytest.mark.parametrize("v", DOC["decisions"], ids=ids(DOC["decisions"]))
def test_decision_with_expiry(v):
    reg = maker.load(v)
    claimed = EpistemicState(v["claimed_state"])
    request = VerificationRequest(v["name"], claimed, [EvidenceRecord.from_json(e) for e in v["evidence"]], v["context"])
    kernel = g.build_kernel(reg)
    decision = kernel.verify(request)
    assert decision.to_dict() == v["expected"]
    in_force = registry_in_force(reg, v["context"]) is not None
    assert evaluation_result(claimed, v["context"], in_force) == v["evaluation"]
    assert (decision.registry_digest is not None) == in_force
    explain(request, decision, kernel)  # works with an expired registry


def test_vector_file_is_current(tmp_path, monkeypatch):
    monkeypatch.setattr(maker, "OUT", tmp_path / "v.json")
    maker.main()
    assert (tmp_path / "v.json").read_bytes() == (ROOT / "tests/golden/registry_update_vectors.json").read_bytes()
