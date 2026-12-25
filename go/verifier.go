// Package gravitverifier is the Go port of gravit_verifier/kernel.py and
// registry.py (Python is the reference; the Rust port is in ../rust).
//
// It conforms only while `go test ./...` reproduces every vector in
// ../tests/golden: vectors.json, revision_vectors.json, mandate_vectors.json and
// jcs_vectors.json.
// Standard library only. The experimental hybrid profile (hybrid.py) is not
// ported.
package gravitverifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Epistemic is a state of the VEDS ladder.
type Epistemic int

const (
	Raw Epistemic = iota
	Validated
	Speculative
	Probabilistic
	Fact
)

var epistemicNames = [...]string{"RAW", "VALIDATED", "Speculative Claim", "Probabilistic Assessment", "Verified Fact"}

func (e Epistemic) Name() string { return epistemicNames[e] }

// EpistemicFromName returns the state with this name.
func EpistemicFromName(s string) (Epistemic, bool) {
	for i, n := range epistemicNames {
		if n == s {
			return Epistemic(i), true
		}
	}
	return 0, false
}

// demoted is one step down the ladder; RAW demotes to nothing (mirrors Python).
func (e Epistemic) demoted() (Epistemic, bool) {
	if e == Raw {
		return 0, false
	}
	return e - 1, true
}

// ParseJSON decodes JSON keeping numbers as json.Number, as the ports compare exact forms.
func ParseJSON(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return v, nil
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func str(v any) (string, bool) { s, ok := v.(string); return s, ok }

func strOr(v any) string { s, _ := v.(string); return s }

// exactUint mirrors serde_json's as_u64: an integer written without fraction or exponent.
func exactUint(v any) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(string(n), 10, 64)
	return u, err == nil
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil && !math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case float64:
		return n, true
	}
	return 0, false
}

// Evidence is one Record (GEVP Section 4.2).
type Evidence struct {
	RecordID, VerifierID, Timestamp, Provenance, IntegrityHash, KeyID, Signature string
	Theta                                                                        float64
	ThetaIsNumber                                                                bool
	Result                                                                       any // true, false or nil when well formed
	WellFormed                                                                   bool
	WellFormedSigned                                                             bool // without verifier_id, which is not signed (GHSA-8m5r-qjj5-7697)
	ReportedID                                                                   any  // record_id as reported: the string, or nil
}

// EvidenceFromValue mirrors Evidence::from_value (Rust) and record_is_well_formed (Python).
func EvidenceFromValue(v any) Evidence {
	m := obj(v)
	get := func(k string) any {
		if m == nil {
			return nil
		}
		return m[k]
	}
	textOK := func(k string, required bool) bool {
		if m == nil {
			return false
		}
		x, present := m[k]
		if !present {
			return !required
		}
		_, ok := x.(string)
		return ok
	}
	theta, thetaNum := asFloat(get("theta"))
	_, isNumber := get("theta").(json.Number)
	thetaOK := isNumber && thetaNum && !math.IsInf(theta, 0) && !math.IsNaN(theta)
	resultOK := false
	if m != nil {
		r, present := m["result"]
		switch r.(type) {
		case nil, bool:
			resultOK = true
		}
		if !present {
			resultOK = true
		}
	}
	wfs := m != nil && thetaOK && resultOK
	for _, k := range []string{"record_id", "timestamp", "provenance", "integrity_hash"} {
		wfs = wfs && textOK(k, true)
	}
	for _, k := range []string{"key_id", "signature"} {
		wfs = wfs && textOK(k, false)
	}
	wf := wfs && textOK("verifier_id", true)
	var reported any
	if s, ok := str(get("record_id")); ok {
		reported = s
	}
	if !thetaNum {
		theta = 0
	}
	return Evidence{
		RecordID: strOr(get("record_id")), VerifierID: strOr(get("verifier_id")), Timestamp: strOr(get("timestamp")),
		Provenance: strOr(get("provenance")), IntegrityHash: strOr(get("integrity_hash")), KeyID: strOr(get("key_id")),
		Signature: strOr(get("signature")), Theta: theta, ThetaIsNumber: isNumber, Result: get("result"),
		WellFormed: wf, WellFormedSigned: wfs, ReportedID: reported,
	}
}

func tier(state string) int {
	switch state {
	case "RAW":
		return 0
	case "VALIDATED":
		return 1
	case "VERIFIED":
		return 2
	case "COMMITTED":
		return 3
	}
	return -1
}

func path(v any, keys ...any) any {
	for _, k := range keys {
		switch kk := k.(type) {
		case string:
			v = obj(v)[kk]
		case int:
			a, _ := v.([]any)
			if kk >= len(a) {
				return nil
			}
			v = a[kk]
		}
	}
	return v
}

func kindOf(b any) string {
	if s, ok := str(path(b, "kind")); ok {
		return s
	}
	return "state_gate"
}

func rid(b any) string { return strOr(path(b, "requirement_id")) }

// ---------------------------------------------------------------------------
// Verifier registry and signed evidence (CANON-SIG-011); mirrors registry.py
// ---------------------------------------------------------------------------

type registeredKey struct {
	publicKey [32]byte
	operator  string
	revoked   bool
	// validFrom is the optional registry valid_from (docs/compromise-resumption.md), kept as text.
	validFrom *string
}

// Registry is a verifier registry accepted under a TrustRoot.
type Registry struct {
	keys            map[string]registeredKey
	Digest          string
	TrustRootDigest string
	Signers         []string
	// withdrawn holds SHA3-256 hex digests of mandate events the Trust Root
	// withdrew (docs/compromise-edge-cases.md).
	withdrawn map[string]bool
	// acceptedSchemas: schema identifiers an Artifact Statement may name (GEVP-21).
	acceptedSchemas map[string]bool
	// Serial is registry_serial, 0 if absent; Expires is registry_expires in
	// seconds since 1970, nil if absent (docs/registry-rollback.md).
	Serial  uint64
	Expires *int64
}

// maxRegistrySerial: the integers every JSON implementation reads exactly.
const maxRegistrySerial = 1<<53 - 1

// TrustRoot holds pinned root public keys and the signing threshold.
type TrustRoot struct {
	keys      map[string][32]byte
	threshold int
	Digest    string
}

func sha256Hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// b64decodeStrict accepts only the canonical padded standard encoding.
func b64decodeStrict(s string) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != s {
		return nil, false
	}
	return raw, true
}

type keyEntry struct {
	kid string
	pk  [32]byte
	v   map[string]any
}

func publicKeyEntries(entries any, what string) ([]keyEntry, error) {
	list, ok := entries.([]any)
	if !ok {
		return nil, fmt.Errorf("'%s' must be a list", what)
	}
	var out []keyEntry
	seenIDs, seenPK := map[string]bool{}, map[[32]byte]bool{}
	for i, x := range list {
		m := obj(x)
		if m == nil {
			return nil, fmt.Errorf("%s[%d] must be an object", what, i)
		}
		s, _ := str(m["public_key"])
		raw, ok := b64decodeStrict(s)
		if !ok || len(raw) != 32 {
			return nil, fmt.Errorf("%s[%d].public_key must be base64 of 32 bytes", what, i)
		}
		var pk [32]byte
		copy(pk[:], raw)
		kid := sha256Hex(pk[:])[:16]
		if k, ok := str(m["key_id"]); !ok || k != kid {
			return nil, fmt.Errorf("%s[%d].key_id does not match its public_key", what, i)
		}
		if seenIDs[kid] || seenPK[pk] {
			return nil, fmt.Errorf("%s[%d] duplicates an earlier key", what, i)
		}
		seenIDs[kid], seenPK[pk] = true, true
		out = append(out, keyEntry{kid, pk, m})
	}
	return out, nil
}

func verifyEd25519(pk [32]byte, sig []byte, msg []byte) bool {
	defer func() { _ = recover() }()
	return ed25519.Verify(pk[:], msg, sig)
}

// TrustRootFromBytes mirrors TrustRoot.from_bytes.
func TrustRootFromBytes(data []byte) (*TrustRoot, error) {
	doc, err := ParseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("trust root is not valid JSON: %v", err)
	}
	if v, ok := exactUint(obj(doc)["trust_root_version"]); obj(doc) == nil || !ok || v != 1 {
		return nil, fmt.Errorf("trust_root_version must be 1")
	}
	entries, err := publicKeyEntries(obj(doc)["root_keys"], "root_keys")
	if err != nil {
		return nil, err
	}
	t, ok := exactUint(obj(doc)["threshold"])
	if !ok || t < 1 {
		return nil, fmt.Errorf("threshold must be a positive integer")
	}
	if int(t) > len(entries) {
		return nil, fmt.Errorf("threshold is larger than the number of root keys")
	}
	if 2*int(t) <= len(entries) {
		return nil, fmt.Errorf("threshold must be more than half of the root keys")
	}
	keys := map[string][32]byte{}
	for _, e := range entries {
		keys[e.kid] = e.pk
	}
	return &TrustRoot{keys: keys, threshold: int(t), Digest: sha256Hex(data)}, nil
}

// RegistrySigningMessage is what a root key holder signs.
func RegistrySigningMessage(registry []byte) []byte {
	return append([]byte("gravit-registry-v1\n"), registry...)
}

// VerifyRegistrySignatures mirrors verify_registry_signatures.
func VerifyRegistrySignatures(data []byte, signatures string, root *TrustRoot) ([]string, error) {
	msg := RegistrySigningMessage(data)
	signers := map[string]bool{}
	for n, raw := range strings.Split(signatures, "\n") {
		line := strings.Trim(raw, " \t\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, " ")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("signature line %d must be '<key_id> <signature>'", n+1)
		}
		sig, ok := b64decodeStrict(parts[1])
		if !ok || len(sig) != 64 {
			return nil, fmt.Errorf("signature line %d is not base64 of 64 bytes", n+1)
		}
		if pk, ok := root.keys[parts[0]]; ok && verifyEd25519(pk, sig, msg) {
			signers[parts[0]] = true
		}
	}
	if len(signers) < root.threshold {
		return nil, fmt.Errorf("registry has %d valid root signature(s), %d required", len(signers), root.threshold)
	}
	out := make([]string, 0, len(signers))
	for k := range signers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// RegistryFromBytes accepts a registry only if enough root keys signed these exact bytes.
func RegistryFromBytes(data []byte, signatures string, root *TrustRoot) (*Registry, error) {
	signers, err := VerifyRegistrySignatures(data, signatures, root)
	if err != nil {
		return nil, err
	}
	doc, err := ParseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("registry is not valid JSON: %v", err)
	}
	if v, ok := exactUint(obj(doc)["registry_version"]); obj(doc) == nil || !ok || v != 1 {
		return nil, fmt.Errorf("registry_version must be 1")
	}
	entries, err := publicKeyEntries(obj(doc)["verifiers"], "verifiers")
	if err != nil {
		return nil, err
	}
	keys := map[string]registeredKey{}
	for i, e := range entries {
		op, ok := str(e.v["operator"])
		if !ok || op == "" {
			return nil, fmt.Errorf("verifiers[%d].operator must be a non-empty string", i)
		}
		revoked := false
		if r, present := e.v["revoked"]; present {
			b, ok := r.(bool)
			if !ok {
				return nil, fmt.Errorf("verifiers[%d].revoked must be true or false", i)
			}
			revoked = b
		}
		var validFrom *string
		if vf, present := e.v["valid_from"]; present && vf != nil {
			sv, ok := vf.(string)
			if !ok {
				return nil, fmt.Errorf("verifiers[%d].valid_from must be a string", i)
			}
			validFrom = &sv
		}
		keys[e.kid] = registeredKey{e.pk, op, revoked, validFrom}
	}
	withdrawn := map[string]bool{}
	if w, present := obj(doc)["withdrawn_mandate_events"]; present {
		errW := fmt.Errorf("withdrawn_mandate_events must be a list of SHA3-256 hex digests")
		list, ok := w.([]any)
		if !ok {
			return nil, errW
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok || len(s) != 64 || strings.Trim(s, "0123456789abcdef") != "" {
				return nil, errW
			}
			withdrawn[s] = true
		}
	}
	schemas := map[string]bool{}
	if a, present := obj(doc)["accepted_schemas"]; present {
		errS := fmt.Errorf("accepted_schemas must be a list of non-empty strings without line breaks")
		list, ok := a.([]any)
		if !ok {
			return nil, errS
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok || s == "" || !noLineBreak(s) {
				return nil, errS
			}
			schemas[s] = true
		}
	}
	var serial uint64
	if v, present := obj(doc)["registry_serial"]; present {
		n, ok := exactUint(v)
		if !ok || n < 1 || n > maxRegistrySerial {
			return nil, fmt.Errorf("registry_serial must be an integer from 1 to 2^53-1")
		}
		serial = n
	}
	var expires *int64
	if v, present := obj(doc)["registry_expires"]; present {
		s, _ := v.(string)
		t, ok := ParseUTCTimestamp(s)
		if !ok {
			return nil, fmt.Errorf("registry_expires must be a timestamp YYYY-MM-DDTHH:MM:SSZ")
		}
		expires = &t
	}
	return &Registry{keys: keys, Digest: sha256Hex(data), TrustRootDigest: root.Digest, Signers: signers, withdrawn: withdrawn,
		acceptedSchemas: schemas, Serial: serial, Expires: expires}, nil
}

// RegistryInForce mirrors registry_in_force in registry.py: nil if the registry
// has expired at the evaluation_time of the context, or if that time is missing
// or invalid.
func RegistryInForce(reg *Registry, context map[string]any) *Registry {
	if reg == nil || reg.Expires == nil {
		return reg
	}
	s, _ := context["evaluation_time"].(string)
	if now, ok := ParseUTCTimestamp(s); ok && now <= *reg.Expires {
		return reg
	}
	return nil
}

// AcceptedRegistry is what a caller stores for the newest registry it accepted.
type AcceptedRegistry struct {
	Serial uint64
	Digest string
}

// CheckRegistryUpdate mirrors check_registry_update in registry.py: "" if offered
// may be used for new decisions, otherwise the reason. minimumSerial 0 means none
// is configured; accepted and previous may be nil. The caller stores the new
// serial durably, in one atomic step with this check, before the first decision
// (docs/registry-rollback.md).
func CheckRegistryUpdate(offered *Registry, accepted *AcceptedRegistry, minimumSerial uint64, previous *Registry) string {
	if accepted == nil && previous != nil && previous.Serial != 0 {
		// Without a stored serial, the serial of previous counts as the accepted one.
		accepted = &AcceptedRegistry{previous.Serial, previous.Digest}
	}
	if offered.Serial == 0 {
		if accepted != nil || minimumSerial != 0 {
			return "registry has no serial"
		}
	} else {
		if offered.Serial < minimumSerial {
			return "registry serial is lower than the configured minimum"
		}
		if accepted != nil {
			if offered.Serial < accepted.Serial {
				return "registry serial is lower than the accepted serial"
			}
			if offered.Serial == accepted.Serial && offered.Digest != accepted.Digest {
				return "another registry has the accepted serial"
			}
		}
	}
	if previous == nil {
		return ""
	}
	return successorError(previous, offered)
}

// successorError: what a later registry must keep, in this order over all keys.
func successorError(previous, offered *Registry) string {
	operator, revoked, validFrom := false, false, false
	for kid, old := range previous.keys {
		k, ok := offered.keys[kid]
		if !ok {
			return "a key of the previous registry is missing"
		}
		operator = operator || k.operator != old.operator
		revoked = revoked || (old.revoked && !k.revoked)
		same := (k.validFrom == nil) == (old.validFrom == nil) && (k.validFrom == nil || *k.validFrom == *old.validFrom)
		validFrom = validFrom || !same
	}
	switch {
	case operator:
		return "the operator of a key changed"
	case revoked:
		return "a revoked key is no longer revoked"
	case validFrom:
		return "the valid_from of a key changed"
	}
	for d := range previous.withdrawn {
		if !offered.withdrawn[d] {
			return "a withdrawn mandate event is no longer listed"
		}
	}
	return ""
}

// SigningMessage returns the exact bytes a verifier signs, or false if the Record is malformed.
func SigningMessage(artifactID string, e Evidence) ([]byte, bool) {
	for _, s := range []string{artifactID, e.RecordID, e.Timestamp, e.Provenance, e.IntegrityHash} {
		if strings.ContainsAny(s, "\n\r") {
			return nil, false
		}
	}
	if !e.ThetaIsNumber || math.IsInf(e.Theta, 0) || math.IsNaN(e.Theta) {
		return nil, false
	}
	theta := strconv.FormatFloat(e.Theta, 'f', 6, 64)
	if back, err := strconv.ParseFloat(theta, 64); err != nil || back != e.Theta {
		return nil, false
	}
	var result string
	switch r := e.Result.(type) {
	case bool:
		result = strconv.FormatBool(r)
	case nil:
		result = "null"
	default:
		return nil, false
	}
	lines := []string{"gravit-evidence-v1", artifactID, e.RecordID, theta, result, e.Timestamp, e.Provenance, e.IntegrityHash}
	return []byte(strings.Join(lines, "\n")), true
}

func exclusionReason(reg *Registry, artifactID string, e Evidence) string {
	if e.KeyID == "" || e.Signature == "" {
		return "unsigned"
	}
	key, ok := reg.keys[e.KeyID]
	if !ok {
		return "unknown_key"
	}
	if key.revoked {
		return "revoked_key"
	}
	msg, ok := SigningMessage(artifactID, e)
	if !ok {
		return "malformed"
	}
	sig, ok := b64decodeStrict(e.Signature)
	if !ok || len(sig) != 64 {
		return "bad_signature"
	}
	if verifyEd25519(key.publicKey, sig, msg) {
		return ""
	}
	return "bad_signature"
}

type admitted struct {
	e        *Evidence
	operator string
}

type screening struct {
	admissible []admitted
	excluded   []any
}

func screen(reg *Registry, artifactID string, evidence []Evidence) *screening {
	s := &screening{excluded: []any{}}
	for i := range evidence {
		e := &evidence[i]
		reason := "malformed"
		if e.WellFormedSigned {
			reason = exclusionReason(reg, artifactID, *e)
		}
		if reason == "" {
			s.admissible = append(s.admissible, admitted{e, reg.keys[e.KeyID].operator})
		} else {
			s.excluded = append(s.excluded, map[string]any{"record_id": e.ReportedID, "reason": reason})
		}
	}
	return s
}

func countedEvidence(evidence []Evidence, s *screening) ([]Evidence, []any) {
	if s != nil {
		out := make([]Evidence, 0, len(s.admissible))
		for _, a := range s.admissible {
			out = append(out, *a.e)
		}
		return out, s.excluded
	}
	out, excl := []Evidence{}, []any{}
	for _, e := range evidence {
		if e.WellFormed {
			out = append(out, e)
		} else {
			excl = append(excl, map[string]any{"record_id": e.ReportedID, "reason": "malformed"})
		}
	}
	return out, excl
}

// convergence is GEVP Section 4.5 over source representatives.
func convergence(reps []*Evidence) (bool, float64, float64) {
	n := float64(len(reps))
	hc, fc := 0, 0
	for _, e := range reps {
		if e.Theta >= 0.7 {
			hc++
		}
		if e.Theta < 0.5 {
			fc++
		}
	}
	h, f := float64(hc)/n, float64(fc)/n
	return h > 0.7 && f < 0.3, h, f
}

// countedIdentities is the verifier identity of each counted Record, in the order
// of countedEvidence: with a registry the Operator of the signing key, never
// verifier_id, which is not signed; without one verifier_id (issue #36).
func countedIdentities(counted []Evidence, s *screening) []string {
	ids := make([]string, len(counted))
	for i := range counted {
		if s != nil {
			ids[i] = s.admissible[i].operator
		} else {
			ids[i] = counted[i].VerifierID
		}
	}
	return ids
}

func independentRecords(evidence []Evidence, identities []string) []*Evidence {
	refs := make([]*Evidence, len(evidence))
	for i := range evidence {
		refs[i] = &evidence[i]
	}
	return independentSubset(refs, identities)
}

// independentSubset is one representative per independent source (CANON-IND-004).
func independentSubset(evidence []*Evidence, identities []string) []*Evidence {
	parent := make([]int, len(evidence))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	type key struct{ kind, v string }
	first := map[key]int{}
	for i, e := range evidence {
		for _, k := range []key{{"identity", identities[i]}, {"provenance", e.Provenance}} {
			j, ok := first[k]
			if !ok {
				first[k], j = i, i
			}
			ri, rj := find(i), find(j)
			parent[ri] = rj
		}
	}
	rep := map[int]int{}
	for i, e := range evidence {
		root := find(i)
		if r, ok := rep[root]; ok && evidence[r].Theta <= e.Theta {
			continue
		}
		rep[root] = i
	}
	idx := make([]int, 0, len(rep))
	for _, i := range rep {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	out := make([]*Evidence, len(idx))
	for k, i := range idx {
		out[k] = evidence[i]
	}
	return out
}

// gevpEvaluate mirrors GEVPEvaluator.evaluate in kernel.py. VALIDATED holds on an
// admissible Artifact Statement (GEVP-21) and needs no Record; without a statement
// (admissibility nil) it is evaluated as in revision 20.
func gevpEvaluate(binding any, evidence []Evidence, identities []string, admissibility map[string]any) (bool, map[string]any) {
	required := strOr(path(binding, "verification_condition", "required_verification_state"))
	if required == "VALIDATED" && admissibility != nil {
		ok, _ := admissibility["admissible"].(bool)
		return ok, map[string]any{"record_count": len(evidence)}
	}
	switch required {
	case "COMMITTED":
		ind := independentRecords(evidence, identities)
		if len(ind) < 2 {
			return false, map[string]any{"independent_records": len(ind)}
		}
		ok, h, f := convergence(ind)
		return ok, map[string]any{"h": h, "f": f, "independent_records": len(ind)}
	case "VERIFIED", "VALIDATED":
		return len(evidence) > 0, map[string]any{"record_count": len(evidence)}
	case "RAW":
		return true, map[string]any{"record_count": len(evidence)}
	}
	return false, map[string]any{}
}

func classify(binding any, ok bool) (Epistemic, bool) {
	if !ok {
		return 0, false
	}
	allowed := map[string]bool{}
	if a, isList := path(binding, "policy_obligation", "allowed_epistemic_states").([]any); isList {
		for _, x := range a {
			if s, isStr := x.(string); isStr {
				allowed[s] = true
			}
		}
	}
	for _, s := range []Epistemic{Fact, Probabilistic, Speculative, Validated, Raw} {
		if allowed[s.Name()] {
			return s, true
		}
	}
	return 0, false
}

type constraintResult struct {
	ok          bool
	reason      string
	informative bool
	cap         *Epistemic
	// contradicted: every verdict in the counted records is false (CANON-RES-012, GEVP-23)
	contradicted bool
	metrics      map[string]any
}

func check(ok bool, reason string) constraintResult {
	if ok {
		reason = ""
	}
	return constraintResult{ok: ok, reason: reason, metrics: map[string]any{}}
}

func capAt(e Epistemic) *Epistemic { return &e }

func signedEvidence(tentative *Epistemic, s *screening) constraintResult {
	if tentative == nil || *tentative != Fact {
		r := check(true, "")
		if s == nil {
			// The record states that signed evidence could not be evaluated,
			// whatever state the gates reached.
			r.metrics = map[string]any{"registry": false}
		}
		return r
	}
	if s == nil {
		r := check(false, "no verifier registry loaded; Verified Fact requires signed evidence")
		r.cap, r.metrics["registry"] = capAt(Probabilistic), false
		return r
	}
	records := make([]*Evidence, len(s.admissible))
	ops := make([]string, len(s.admissible))
	hashes := map[string]bool{}
	for i, a := range s.admissible {
		records[i], ops[i] = a.e, a.operator
		hashes[a.e.IntegrityHash] = true
	}
	sources := independentSubset(records, ops)
	m := map[string]any{"registry": true, "admissible_records": len(records), "independent_sources": len(sources),
		"integrity_hashes": len(hashes)}
	if len(hashes) > 1 {
		r := check(false, fmt.Sprintf("counted records refer to different content (%d distinct integrity_hash values)", len(hashes)))
		r.cap, r.metrics = capAt(Probabilistic), m
		return r
	}
	ok := false
	if len(sources) >= 2 {
		conv, h, f := convergence(sources)
		ok, m["h"], m["f"] = conv, h, f
	}
	r := check(ok, "signed evidence from independent operators does not converge")
	r.cap, r.metrics = capAt(Probabilistic), m
	return r
}

// signedResult is CANON-RES-012. Below a Verified Fact the rule changes nothing, but
// counted false and null records are still listed (issue #33); without such a record
// the metrics are left out there.
func signedResult(tentative *Epistemic, evidence []Evidence, s *screening) constraintResult {
	isFact := tentative != nil && *tentative == Fact
	var counted []admitted
	if s != nil {
		counted = s.admissible
	} else {
		for i := range evidence {
			counted = append(counted, admitted{&evidence[i], evidence[i].VerifierID})
		}
	}
	var supRecords []*Evidence
	var supOps []string
	contradicting, noVerdict := []any{}, []any{}
	for _, a := range counted {
		switch r := a.e.Result.(type) {
		case bool:
			if r {
				supRecords, supOps = append(supRecords, a.e), append(supOps, a.operator)
			} else {
				contradicting = append(contradicting, a.e.RecordID)
			}
		default:
			noVerdict = append(noVerdict, a.e.RecordID)
		}
	}
	if !isFact && len(contradicting) == 0 && len(noVerdict) == 0 {
		return check(true, "")
	}
	sources := len(independentSubset(supRecords, supOps))
	metrics := map[string]any{"supporting_sources": sources, "contradicting_records": contradicting, "no_verdict_records": noVerdict}
	contradicted := len(contradicting) > 0 && len(supRecords) == 0
	if !isFact {
		r := check(!contradicted, fmt.Sprintf("%d record(s) report result=false and none reports result=true: the claim is contradicted", len(contradicting)))
		r.cap, r.contradicted, r.metrics = capAt(Probabilistic), contradicted, metrics
		return r
	}
	reason := ""
	if len(contradicting) > 0 {
		reason = fmt.Sprintf("%d record(s) report result=false: the claim is contradicted", len(contradicting))
	} else if len(noVerdict) > 0 && sources < 2 {
		reason = fmt.Sprintf("only %d independent source(s) report result=true (%d record(s) report no verdict)", sources, len(noVerdict))
	}
	r := check(reason == "", reason)
	r.cap, r.contradicted, r.metrics = capAt(Probabilistic), contradicted, metrics
	return r
}

// ParseUTCTimestamp returns seconds since 1970 for exactly 'YYYY-MM-DDTHH:MM:SSZ'.
func ParseUTCTimestamp(ts string) (int64, bool) {
	b := []byte(ts)
	if len(b) != 20 || b[4] != '-' || b[7] != '-' || b[10] != 'T' || b[13] != ':' || b[16] != ':' || b[19] != 'Z' {
		return 0, false
	}
	num := func(lo, hi int) (int64, bool) {
		var n int64
		for _, c := range b[lo:hi] {
			if c < '0' || c > '9' {
				return 0, false
			}
			n = n*10 + int64(c-'0')
		}
		return n, true
	}
	y, ok1 := num(0, 4)
	mo, ok2 := num(5, 7)
	d, ok3 := num(8, 10)
	h, ok4 := num(11, 13)
	mi, ok5 := num(14, 16)
	s, ok6 := num(17, 19)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return 0, false
	}
	leap := y%4 == 0 && (y%100 != 0 || y%400 == 0)
	feb := int64(28)
	if leap {
		feb = 29
	}
	md := []int64{31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if mo < 1 || mo > 12 || d < 1 || d > md[mo-1] || h > 23 || mi > 59 || s > 59 {
		return 0, false
	}
	yy := y
	if mo <= 2 {
		yy = y - 1
	}
	era := yy / 400 // yy >= -1 only for year 0000 in Jan/Feb
	if yy < 0 {
		era = (yy - 399) / 400
	}
	yoe := yy - era*400
	m3 := mo + 9
	if mo > 2 {
		m3 = mo - 3
	}
	doy := (153*m3+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return (era*146097+doe-719468)*86400 + h*3600 + mi*60 + s, true
}

// EvaluationResult implements GEVP Section "Result Vocabulary"; it mirrors
// evaluation_result in kernel.py: {"result": "evaluated" | "not_evaluable",
// "reasons": [...]}. Not part of the Decision Record, so decision_id is unchanged.
func EvaluationResult(claimed *Epistemic, context map[string]any, registryLoaded bool) map[string]any {
	if context == nil {
		context = map[string]any{}
	}
	reasons := []any{}
	if !registryLoaded {
		if claimed != nil && *claimed == Fact {
			reasons = append(reasons, "no verifier registry loaded: independent signed evidence (CANON-SIG-011) cannot be evaluated")
		}
		if _, ok := context["mandate"]; ok {
			reasons = append(reasons, "no verifier registry loaded: mandate events (CANON-MND-013) cannot be checked")
		}
		if _, ok := context["artifact_statement"]; ok {
			reasons = append(reasons, "no verifier registry loaded: the artifact statement (CANON-VAL-002) cannot be checked")
		}
	}
	if !freshnessCheck(nil, context).ok {
		reasons = append(reasons, "the freshness policy in the request is invalid or incomplete")
	}
	result := "evaluated"
	if len(reasons) > 0 {
		result = "not_evaluable"
	}
	return map[string]any{"result": result, "reasons": reasons}
}

func freshnessCheck(evidence []Evidence, context map[string]any) constraintResult {
	_, hasT := context["evaluation_time"]
	_, hasM := context["freshness_max_age_seconds"]
	if !hasT && !hasM {
		ok := true
		for _, e := range evidence {
			ok = ok && e.Timestamp != ""
		}
		return check(ok, "evidence missing Freshness Bound timestamp")
	}
	ts, isStr := context["evaluation_time"].(string)
	now, okT := ParseUTCTimestamp(ts)
	maxAge, okM := exactUint(context["freshness_max_age_seconds"])
	if !isStr || !okT || !okM {
		return check(false, "invalid Freshness Bound policy in context")
	}
	for _, e := range evidence {
		t, ok := ParseUTCTimestamp(e.Timestamp)
		switch {
		case !ok:
			return check(false, "evidence timestamp missing or not YYYY-MM-DDTHH:MM:SSZ")
		case t > now:
			return check(false, "evidence timestamp after evaluation_time")
		case now-t > int64(maxAge):
			return check(false, "evidence older than Freshness Bound")
		}
	}
	return check(true, "")
}

func constraintEvaluate(id string, evidence []Evidence, identities []string, context map[string]any, tentative *Epistemic, s *screening) constraintResult {
	switch id {
	case "CANON-IND-004":
		ok := tentative == nil || *tentative != Fact || len(independentRecords(evidence, identities)) >= 2
		return check(ok, "records not independently produced")
	case "CANON-FRS-005":
		return freshnessCheck(evidence, context)
	case "CANON-PRV-006":
		if hi, _ := context["high_impact"].(bool); !hi {
			return check(true, "")
		}
		ok := true
		for _, e := range evidence {
			ok = ok && e.IntegrityHash != "" && e.Provenance != ""
		}
		return check(ok, "high-impact decision lacks strong provenance binding")
	case "CANON-SIG-011":
		return signedEvidence(tentative, s)
	case "CANON-RES-012":
		return signedResult(tentative, evidence, s)
	case "CANON-NSD-007":
		r := check(true, "")
		r.informative = true
		return r
	}
	return check(true, "")
}

// Verify runs the full pipeline and returns the DecisionRecord, decision_id included.
// bindings is the array of tests/golden/bindings.json; context may be nil.
func Verify(bindings []any, artifactID string, claimed *Epistemic, evidence []Evidence, context map[string]any, reg *Registry) map[string]any {
	if context == nil {
		context = map[string]any{}
	}
	reg = RegistryInForce(reg, context)
	var s *screening
	if reg != nil {
		s = screen(reg, artifactID, evidence)
	}
	counted, excluded := countedEvidence(evidence, s)
	identities := countedIdentities(counted, s)
	admissibility := ArtifactAdmissibility(context, artifactID, reg)
	var gates, constraints []any
	for _, b := range bindings {
		if strOr(path(b, "status")) != "normative" {
			continue
		}
		switch kindOf(b) {
		case "state_gate":
			gates = append(gates, b)
		case "constraint":
			constraints = append(constraints, b)
		}
	}

	metrics := map[string]any{}
	classifications := map[string]Epistemic{}
	for _, b := range gates {
		ok, m := gevpEvaluate(b, counted, identities, admissibility)
		metrics[rid(b)] = m
		if st, has := classify(b, ok); has {
			classifications[rid(b)] = st
		}
	}

	ranked := append([]any(nil), gates...)
	req := func(b any) int { return tier(strOr(path(b, "verification_condition", "required_verification_state"))) }
	sort.SliceStable(ranked, func(i, j int) bool { return req(ranked[i]) > req(ranked[j]) })
	var achieved *Epistemic
	winning := ""
	for _, b := range ranked {
		if st, has := classifications[rid(b)]; has {
			achieved, winning = capAt(st), rid(b)
			break
		}
	}
	tentative := achieved

	type idResult struct {
		id string
		r  constraintResult
	}
	var results []idResult
	for _, c := range constraints {
		id := rid(c)
		r := constraintEvaluate(id, counted, identities, context, tentative, s)
		m := map[string]any{}
		for k, v := range r.metrics {
			m[k] = v
		}
		m["constraint_ok"] = r.ok
		metrics[id] = m
		results = append(results, idResult{id, r})
	}

	reasons := []string{}
	if achieved == nil {
		reasons = append(reasons, "no state_gate Binding's verification condition was satisfied")
	}
	demoted := false
	for _, ir := range results {
		r := ir.r
		if r.informative || r.ok || achieved == nil {
			continue
		}
		if r.cap != nil {
			if *achieved > *r.cap {
				demoted = true
				reasons = append(reasons, ir.id+": "+r.reason)
				achieved = capAt(*r.cap)
			} else if r.contradicted {
				reasons = append(reasons, ir.id+": "+r.reason)
			}
			continue
		}
		demoted = true
		reasons = append(reasons, ir.id+": "+r.reason)
		if d, ok := achieved.demoted(); ok {
			achieved = capAt(d)
		} else {
			achieved = nil
		}
	}

	status := "SUCCESS"
	switch {
	case achieved == nil:
		status = "REJECTED"
	case claimed == nil:
	case *achieved == *claimed:
		if demoted {
			status = "DEGRADED"
		}
	case *achieved < *claimed:
		reasons = append(reasons, fmt.Sprintf("claimed '%s' not justified by evidence; capped at '%s'", claimed.Name(), achieved.Name()))
		status = "DEGRADED"
	}

	for _, ir := range results {
		if status == "SUCCESS" && claimed != nil && ir.r.contradicted {
			status = "DEGRADED"
		}
	}

	all := append(append([]any(nil), gates...), constraints...)
	reverse := []any{}
	for _, b := range all {
		id := rid(b)
		achievedName := "None"
		if st, has := classifications[id]; has {
			achievedName = st.Name()
		}
		desc := strings.TrimSpace(strOr(path(b, "policy_obligation", "description")))
		obligation := ""
		if desc != "" {
			r := []rune(desc)
			if len(r) > 120 {
				r = r[:120]
			}
			obligation = string(r) + "..."
		}
		cref := "unknown"
		if c, ok := str(path(b, "canonical_reference", 0)); ok {
			cref = c
		}
		isWin := "False"
		if winning == id {
			isWin = "True"
		}
		for _, ev := range evidence {
			reverse = append(reverse, map[string]any{"evidence_id": ev.ReportedID, "binding_id": id, "canon_reference": cref,
				"policy_obligation": obligation, "achieved_state": achievedName, "is_winning_gate": isWin})
		}
	}
	canon := []any{}
	for _, b := range all {
		if c, ok := str(path(b, "canonical_reference", 0)); ok {
			canon = append(canon, c)
		}
	}
	reason := "All applicable Bindings satisfied"
	if len(reasons) > 0 {
		reason = strings.Join(reasons, "; ")
	}
	reqIDs := make([]any, len(all))
	for i, b := range all {
		reqIDs[i] = rid(b)
	}
	evIDs := make([]any, len(evidence))
	for i, e := range evidence {
		evIDs[i] = e.ReportedID
	}
	var final any
	if achieved != nil {
		final = achieved.Name()
	}
	var regDigest, rootDigest any
	if reg != nil {
		regDigest, rootDigest = reg.Digest, reg.TrustRootDigest
	}
	record := map[string]any{
		"artifact_id": artifactID, "requirement_ids": reqIDs, "final_epistemic_state": final, "status": status,
		"evidence_ids": evIDs, "convergence_metrics": metrics, "canon_trace": canon, "reverse_trace": reverse,
		"reason": reason, "c_down": achieved != nil && status != "REJECTED", "c_up": winning != "",
		"excluded_evidence": excluded, "registry_digest": regDigest, "trust_root_digest": rootDigest,
	}
	if admissibility != nil {
		record["artifact_admissibility"] = admissibility
		if ok, _ := admissibility["admissible"].(bool); !ok {
			reject(record, "CANON-VAL-002: artifact statement not admissible ("+admissibility["reason"].(string)+")")
		}
	}
	var support []*Evidence
	var supportIDs []string
	hashes := make([]string, len(counted))
	for i := range counted {
		hashes[i] = counted[i].IntegrityHash
		if counted[i].Result == true {
			support, supportIDs = append(support, &counted[i]), append(supportIDs, identities[i])
		}
	}
	applyMandateAndProfile(record, context, claimed, reg, len(independentSubset(support, supportIDs)), hashes)
	applySupersedes(record, context)
	record["decision_id"] = decisionID(record)
	return record
}

// SupersedesIgnored is appended to the reason when context.supersedes is malformed.
const SupersedesIgnored = "supersedes ignored: not a decision_id (16 lowercase hex)"

func applySupersedes(record map[string]any, context map[string]any) {
	v, present := context["supersedes"]
	if !present {
		return
	}
	if s, ok := v.(string); ok && len(s) == 16 && strings.Trim(s, "0123456789abcdef") == "" {
		record["supersedes"] = s
		return
	}
	record["reason"] = record["reason"].(string) + "; " + SupersedesIgnored
}

func decisionID(record map[string]any) string {
	h := sha3.Sum256([]byte(CanonicalJSON(record)))
	return hex.EncodeToString(h[:8])
}

// CanonicalJSON is the JSON Canonicalization Scheme, RFC 8785.
func CanonicalJSON(v any) string {
	var b strings.Builder
	writeCanonical(&b, v)
	return b.String()
}

func writeCanonical(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case float64:
		b.WriteString(JCSNumber(x))
	case json.Number:
		if i, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			b.WriteString(strconv.FormatInt(i, 10))
		} else if u, err := strconv.ParseUint(string(x), 10, 64); err == nil {
			b.WriteString(strconv.FormatUint(u, 10))
		} else {
			f, _ := strconv.ParseFloat(string(x), 64)
			b.WriteString(JCSNumber(f))
		}
	case string:
		writeString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonical(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			writeCanonical(b, x[k])
		}
		b.WriteByte('}')
	default:
		panic(fmt.Sprintf("canonical JSON: unsupported type %T", v))
	}
}

func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// writeString escapes as RFC 8785 (and serde_json, Python json.dumps(ensure_ascii=False)) do.
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// JCSNumber is ECMAScript Number::toString (RFC 8785, Section 3.2.2.3).
func JCSNumber(x float64) string {
	if x == 0 {
		return "0"
	}
	sign := ""
	if x < 0 {
		sign = "-"
	}
	sci := strconv.FormatFloat(math.Abs(x), 'e', -1, 64) // shortest round trip, e.g. "6.666666666666666e-01"
	mant, expS, _ := strings.Cut(sci, "e")
	digits := strings.TrimRight(strings.ReplaceAll(mant, ".", ""), "0")
	if digits == "" {
		digits = "0"
	}
	exp, _ := strconv.Atoi(expS)
	k, n := len(digits), exp+1 // value = 0.<digits> * 10^n
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	e := n - 1
	m := digits
	if k > 1 {
		m = digits[:1] + "." + digits[1:]
	}
	es := "+"
	if e < 0 {
		es = "-"
	}
	if e < 0 {
		e = -e
	}
	return sign + m + "e" + es + strconv.Itoa(e)
}
