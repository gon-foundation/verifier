package gravitverifier

import "testing"

// Replays tests/golden/registry_update_vectors.json (docs/registry-rollback.md).

func loadInline(t *testing.T, v map[string]any) (*Registry, error) {
	t.Helper()
	root, err := TrustRootFromBytes(readFile(t, "trust_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	return RegistryFromBytes([]byte(v["registry"].(string)), v["signatures"].(string), root)
}

func updateVectors(t *testing.T, member string, count int) (map[string]any, []any) {
	t.Helper()
	doc := obj(golden(t, "registry_update_vectors.json"))
	list := doc[member].([]any)
	if len(list) != count {
		t.Fatalf("expected %d %s vectors, found %d", count, member, len(list))
	}
	return doc, list
}

func TestRegistryMembers(t *testing.T) {
	_, list := updateVectors(t, "parse", 22)
	for _, x := range list {
		v := obj(x)
		if _, err := loadInline(t, v); (err == nil) != v["accepted"].(bool) {
			t.Errorf("%s %s: error %v", v["id"], v["situation"], err)
		}
	}
}

func TestRegistryUpdateVectors(t *testing.T) {
	doc, list := updateVectors(t, "updates", 26)
	named := func(name any) *Registry {
		if name == nil {
			return nil
		}
		reg, err := loadInline(t, obj(obj(doc["registries"])[name.(string)]))
		if err != nil {
			t.Fatal(err)
		}
		return reg
	}
	for _, x := range list {
		v := obj(x)
		var accepted *AcceptedRegistry
		if a := obj(v["accepted"]); a != nil {
			n, _ := exactUint(a["serial"])
			accepted = &AcceptedRegistry{n, a["digest"].(string)}
		}
		minimum, _ := exactUint(v["minimum_serial"])
		want, _ := v["expected"].(string)
		if got := CheckRegistryUpdate(named(v["offered"]), accepted, minimum, named(v["previous"])); got != want {
			t.Errorf("%s %s: got %q, expected %q", v["id"], v["situation"], got, want)
		}
	}
}

func TestDecisionsWithRegistryExpiry(t *testing.T) {
	bindings := golden(t, "bindings.json").([]any)
	_, list := updateVectors(t, "decisions", 9)
	for _, x := range list {
		v := obj(x)
		reg, err := loadInline(t, v)
		if err != nil {
			t.Fatal(err)
		}
		claimed, context := claimedOf(v["claimed_state"]), obj(v["context"])
		got := Verify(bindings, v["name"].(string), claimed, evidenceOf(v["evidence"]), context, reg)
		if CanonicalJSON(got) != CanonicalJSON(v["expected"]) {
			t.Errorf("%s:\n got      %s\n expected %s", v["id"], CanonicalJSON(got), CanonicalJSON(v["expected"]))
		}
		ev := EvaluationResult(claimed, context, RegistryInForce(reg, context) != nil)
		if CanonicalJSON(ev) != CanonicalJSON(v["evaluation"]) {
			t.Errorf("%s: evaluation %s", v["id"], CanonicalJSON(ev))
		}
	}
}
