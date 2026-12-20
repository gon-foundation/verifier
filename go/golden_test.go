package gravitverifier

import (
	"crypto/sha3"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func golden(t *testing.T, name string) any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "tests", "golden", name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseJSON(data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "tests", "golden", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func registry(t *testing.T, name string) *Registry {
	t.Helper()
	root, err := TrustRootFromBytes(readFile(t, "trust_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := RegistryFromBytes(readFile(t, name+".json"), string(readFile(t, name+".json.sig")), root)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func evidenceOf(v any) []Evidence {
	var out []Evidence
	for _, e := range v.([]any) {
		out = append(out, EvidenceFromValue(e))
	}
	return out
}

func claimedOf(v any) *Epistemic {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	e, _ := EpistemicFromName(s)
	return &e
}

func TestGoldenVectors(t *testing.T) {
	bindings := golden(t, "bindings.json").([]any)
	reg := registry(t, "registry")
	vectors := golden(t, "vectors.json").([]any)
	if len(vectors) != 65 {
		t.Fatalf("expected 65 vectors, found %d", len(vectors))
	}
	for _, x := range vectors {
		v := obj(x)
		name := v["name"].(string)
		var r *Registry
		if v["use_registry"].(bool) {
			r = reg
		}
		got := Verify(bindings, name, claimedOf(v["claimed_state"]), evidenceOf(v["evidence"]), obj(v["context"]), r)
		if CanonicalJSON(got) != CanonicalJSON(v["expected"]) {
			t.Errorf("%s:\n got      %s\n expected %s", name, CanonicalJSON(got), CanonicalJSON(v["expected"]))
		}
	}
}

func TestRevisionVectors(t *testing.T) {
	bindings := golden(t, "bindings.json").([]any)
	regs := map[string]*Registry{"registry": registry(t, "registry"), "registry_revised": registry(t, "registry_revised"), "none": nil}
	vectors := obj(golden(t, "revision_vectors.json"))["vectors"].([]any)
	if len(vectors) != 4 {
		t.Fatalf("expected 4 revision vectors, found %d", len(vectors))
	}
	for _, x := range vectors {
		v := obj(x)
		for _, step := range []string{"before", "after"} {
			s := obj(v[step])
			got := Verify(bindings, v["name"].(string), claimedOf(v["claimed_state"]), evidenceOf(v["evidence"]),
				obj(s["context"]), regs[s["registry"].(string)])
			if CanonicalJSON(got) != CanonicalJSON(s["expected"]) {
				t.Errorf("%s %s:\n got      %s\n expected %s", v["id"], step, CanonicalJSON(got), CanonicalJSON(s["expected"]))
			}
		}
	}
}

func TestMandateVectors(t *testing.T) {
	bindings := golden(t, "bindings.json").([]any)
	regs := map[string]*Registry{"registry": registry(t, "registry"), "valid_from": registry(t, "registry_valid_from"),
		"registry_edge": registry(t, "registry_edge"), "registry_edge_revoked": registry(t, "registry_edge_revoked"), "none": nil}
	vectors := obj(golden(t, "mandate_vectors.json"))["vectors"].([]any)
	if len(vectors) != 46 {
		t.Fatalf("expected 46 mandate vectors, found %d", len(vectors))
	}
	for _, x := range vectors {
		v := obj(x)
		got := Verify(bindings, v["name"].(string), claimedOf(v["claimed_state"]), evidenceOf(v["evidence"]),
			obj(v["context"]), regs[v["registry"].(string)])
		if CanonicalJSON(got) != CanonicalJSON(v["expected"]) {
			t.Errorf("%s:\n got      %s\n expected %s", v["id"], CanonicalJSON(got), CanonicalJSON(v["expected"]))
		}
	}
}

func TestCanonicalJSONVectors(t *testing.T) {
	for _, x := range obj(golden(t, "jcs_vectors.json"))["vectors"].([]any) {
		v := obj(x)
		in, err := ParseJSON([]byte(v["input"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		got := CanonicalJSON(in)
		if got != v["expected"].(string) {
			t.Errorf("%s: got %s", v["name"], got)
		}
		h := sha3.Sum256([]byte(got))
		if hex.EncodeToString(h[:]) != v["expected_sha3_256"].(string) {
			t.Errorf("%s: digest differs", v["name"])
		}
	}
}

func TestJCSNumber(t *testing.T) {
	for in, want := range map[float64]string{1: "1", 0.5: "0.5", 2.0 / 3: "0.6666666666666666", 1e21: "1e+21",
		1e-7: "1e-7", 123456789012345680000: "123456789012345680000", -0.000001: "-0.000001", 5e-324: "5e-324"} {
		if got := JCSNumber(in); got != want {
			t.Errorf("JCSNumber(%v) = %s, want %s", in, got, want)
		}
	}
}

func TestRegistryChangedAfterSigningIsRejected(t *testing.T) {
	root, _ := TrustRootFromBytes(readFile(t, "trust_root.json"))
	data := append(readFile(t, "registry.json"), ' ')
	if _, err := RegistryFromBytes(data, string(readFile(t, "registry.json.sig")), root); err == nil {
		t.Fatal("a registry changed after signing must be rejected")
	}
}
