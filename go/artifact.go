package gravitverifier

// Artifact Statement and CANON-VAL-002 revision 2.0 (GEVP-21); mirrors gravit_verifier/artifact.py.

import (
	"crypto/sha3"
	"encoding/hex"
	"strings"
)

const artifactDomain = "gravit-artifact-v1"

var statementMembers = []string{"artifact_id", "content_sha3_256", "created", "schema_id", "key_id", "signature"}

func noLineBreak(s string) bool { return !strings.ContainsAny(s, "\n\r") }

// ArtifactSigningMessage returns the exact bytes the origin signs.
func ArtifactSigningMessage(st map[string]any) []byte {
	return []byte(strings.Join([]string{artifactDomain, strOr(st["artifact_id"]), strOr(st["content_sha3_256"]),
		strOr(st["created"]), strOr(st["schema_id"])}, "\n"))
}

func statementWellFormed(st map[string]any) bool {
	if st == nil {
		return false
	}
	for _, m := range statementMembers {
		if _, ok := st[m].(string); !ok {
			return false
		}
	}
	h := st["content_sha3_256"].(string)
	_, okCreated := ParseUTCTimestamp(st["created"].(string))
	schema := st["schema_id"].(string)
	return noLineBreak(st["artifact_id"].(string)) && len(h) == 64 && strings.Trim(h, "0123456789abcdef") == "" &&
		okCreated && schema != "" && noLineBreak(schema)
}

func statementFresh(created int64, context map[string]any) bool {
	_, hasT := context["evaluation_time"]
	_, hasM := context["freshness_max_age_seconds"]
	if !hasT && !hasM {
		return true
	}
	ts, isStr := context["evaluation_time"].(string)
	now, okT := ParseUTCTimestamp(ts)
	maxAge, okM := exactUint(context["freshness_max_age_seconds"])
	if !isStr || !okT || !okM {
		return false
	}
	age := now - created
	return age >= 0 && uint64(age) <= maxAge
}

// ArtifactAdmissibility returns the Decision Record member artifact_admissibility,
// or nil when the context carries no artifact_statement.
func ArtifactAdmissibility(context map[string]any, artifactID string, reg *Registry) map[string]any {
	raw, present := context["artifact_statement"]
	if !present {
		return nil
	}
	st, _ := raw.(map[string]any)
	var digest any
	contentText, isStr := context["artifact_content"].(string)
	content, okContent := b64decodeStrict(contentText)
	okContent = okContent && isStr
	if okContent {
		h := sha3.Sum256(content)
		digest = hex.EncodeToString(h[:])
	}
	var origin any
	result := func(reason string) map[string]any {
		return map[string]any{"admissible": reason == "", "reason": reason, "origin": origin, "content_sha3_256": digest}
	}
	if reg == nil {
		return result("no_registry")
	}
	if !statementWellFormed(st) || !okContent {
		return result("malformed")
	}
	key, known := reg.keys[st["key_id"].(string)]
	if known {
		origin = key.operator
	}
	if st["artifact_id"].(string) != artifactID {
		return result("artifact_mismatch")
	}
	if !known {
		return result("unknown_key")
	}
	if key.revoked {
		return result("revoked_key")
	}
	sig, okSig := b64decodeStrict(st["signature"].(string))
	if !okSig || len(sig) != 64 || !verifyEd25519(key.publicKey, sig, ArtifactSigningMessage(st)) {
		return result("bad_signature")
	}
	if digest != st["content_sha3_256"].(string) {
		return result("integrity")
	}
	created, _ := ParseUTCTimestamp(st["created"].(string))
	if !statementFresh(created, context) {
		return result("stale")
	}
	if !reg.acceptedSchemas[st["schema_id"].(string)] {
		return result("schema_not_accepted")
	}
	return result("")
}
