package gravitverifier

// Mandate events (CANON-MND-013) and evidence profiles; mirrors
// gravit_verifier/mandate.py (Python is the reference). Design notes:
// ../docs/suspension-events.md, ../docs/evidence-profiles.md.

import (
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// MandateRule is the requirement id of the mandate rule.
const MandateRule = "CANON-MND-013"

// MandateSigningDomain is the first line of the signed mandate event message.
const MandateSigningDomain = "gravit-mandate-event-v1"

// MandateSigningDomainV2 is the first line for events that carry reason.
const MandateSigningDomainV2 = "gravit-mandate-event-v2"

const compromiseReason = "compromise"
const resumeNeedsNewKey = "resumption after compromise needs a key registered after the suspension"

const withdrawnByRoot = "withdrawn by the Trust Root"

// tightening events can only cause a refusal; they keep counting when their
// key is later revoked (docs/compromise-edge-cases.md).
var tightening = map[string]bool{"mandate-suspended": true, "mandate-revoked": true}

var eventTypes = map[string]bool{"mandate-suspended": true, "mandate-resumed": true, "mandate-revoked": true, "stream-verification": true}
var eventTextFields = []string{"mandate_id", "event_type", "suspension_id", "event_timestamp", "issuer", "set_sha256"}
var profileMembers = map[string]bool{
	"profile_id": true, "version": true, "claimed_state": true, "freshness_max_age_seconds": true, "high_impact": true,
	"registry_required": true, "mandate_required": true, "mandate_liveness_max_age_seconds": true,
	"artifact_statement_required": true, "accepted_artifact_schemas": true, "min_independent_operators": true,
	"records_cover_artifact": true,
}
var epistemicValues = map[string]bool{"Verified Fact": true, "Probabilistic Assessment": true, "Speculative Claim": true}

func sha3Hex(s string) string { h := sha3.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// count mirrors _is_count: a non-negative JSON integer below 2^63.
func count(v any, present bool) (int64, bool) {
	if !present {
		return 0, false
	}
	u, ok := exactUint(v)
	if !ok || u >= 1<<63 {
		return 0, false
	}
	return int64(u), true
}

// text mirrors _text_ok: a string without line breaks.
func text(v any) (string, bool) {
	s, ok := v.(string)
	if !ok || strings.ContainsAny(s, "\r\n") {
		return "", false
	}
	return s, true
}

func nonemptyText(v any) (string, bool) {
	s, ok := text(v)
	return s, ok && s != ""
}

// MandateEventSigningMessage returns the exact bytes the mandate issuer signs.
func MandateEventSigningMessage(e map[string]any) []byte {
	reason, hasReason := e["reason"]
	domain := MandateSigningDomain
	if hasReason {
		domain = MandateSigningDomainV2
	}
	lines := []string{domain}
	for _, f := range eventTextFields {
		lines = append(lines, strOr(e[f]))
	}
	if hasReason {
		lines = append(lines, strOr(reason))
	}
	return []byte(strings.Join(lines, "\n"))
}

func eventMalformed(x any) bool {
	e, ok := x.(map[string]any)
	if !ok {
		return true
	}
	for _, f := range eventTextFields {
		v, present := e[f]
		if f == "suspension_id" && !present {
			continue
		}
		if _, ok := text(v); !ok {
			return true
		}
	}
	ty := strOr(e["event_type"])
	if !eventTypes[ty] || strOr(e["mandate_id"]) == "" || strOr(e["issuer"]) == "" {
		return true
	}
	if (ty == "mandate-suspended" || ty == "mandate-resumed") && strOr(e["suspension_id"]) == "" {
		return true
	}
	if r, present := e["reason"]; present {
		if _, ok := nonemptyText(r); !ok {
			return true
		}
	}
	h := strOr(e["set_sha256"])
	if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
		return true
	}
	if _, ok := ParseUTCTimestamp(strOr(e["event_timestamp"])); !ok {
		return true
	}
	for _, f := range []string{"key_id", "signature"} {
		if v, present := e[f]; present {
			if _, ok := text(v); !ok {
				return true
			}
		}
	}
	return false
}

func eventExclusion(x any, mandateID, issuer string, reg *Registry, evalTime *int64) string {
	if eventMalformed(x) {
		return "malformed"
	}
	e := x.(map[string]any)
	if len(reg.withdrawn) > 0 && reg.withdrawn[sha3Hex(CanonicalJSON(e))] {
		return withdrawnByRoot
	}
	if strOr(e["mandate_id"]) != mandateID {
		return "other mandate"
	}
	if strOr(e["issuer"]) != issuer {
		return "other issuer"
	}
	kid, sigText := strOr(e["key_id"]), strOr(e["signature"])
	if kid == "" || sigText == "" {
		return "unsigned"
	}
	key, ok := reg.keys[kid]
	if !ok {
		return "unknown key"
	}
	if key.revoked && !tightening[strOr(e["event_type"])] {
		return "revoked key"
	}
	if key.operator != issuer {
		return "key of another operator"
	}
	sig, ok := b64decodeStrict(sigText)
	if !ok || len(sig) != 64 || !verifyEd25519(key.publicKey, sig, MandateEventSigningMessage(e)) {
		return "bad signature"
	}
	if evalTime != nil {
		if t, _ := ParseUTCTimestamp(strOr(e["event_timestamp"])); t > *evalTime {
			return "after evaluation_time"
		}
	}
	return ""
}

// MandateState mirrors mandate_state in mandate.py.
func MandateState(context map[string]any, reg *Registry) map[string]any {
	out := map[string]any{"mandate_id": nil, "mandate_state": "unknown", "mandate_events_digest": nil,
		"counted_events": 0, "excluded_events": []any{}, "reason": ""}
	ref, isObj := context["mandate"].(map[string]any)
	mid, ok1 := nonemptyText(ref["mandate_id"])
	issuer, ok2 := nonemptyText(ref["issuer"])
	if !isObj || !ok1 || !ok2 {
		out["reason"] = "mandate reference malformed"
		return out
	}
	out["mandate_id"] = mid
	events := []any{}
	if v, present := context["mandate_events"]; present {
		list, ok := v.([]any)
		if !ok {
			out["reason"] = "mandate_events is not a list"
			return out
		}
		events = list
	}
	if reg == nil {
		out["reason"] = "no accepted Verifier Registry to check mandate events"
		return out
	}
	var evalTime *int64
	if v, present := context["evaluation_time"]; present {
		t, ok := ParseUTCTimestamp(strOr(v))
		if _, isStr := v.(string); !ok || !isStr {
			out["reason"] = "evaluation_time invalid"
			return out
		}
		evalTime = &t
	}

	type indexed struct {
		i int
		e map[string]any
	}
	type exclusion struct {
		i   int
		why string
	}
	var countedIx []indexed
	var excl []exclusion
	for i, e := range events {
		if why := eventExclusion(e, mid, issuer, reg, evalTime); why != "" {
			excl = append(excl, exclusion{i, why})
		} else {
			countedIx = append(countedIx, indexed{i, e.(map[string]any)})
		}
	}
	// docs/compromise-resumption.md: a suspension with reason "compromise" is
	// closed only by a resumption signed with a key whose valid_from is later
	// than the suspension; none or unparseable never qualifies.
	compromised := map[string]int64{}
	for _, c := range countedIx {
		if strOr(c.e["event_type"]) == "mandate-suspended" && strOr(c.e["reason"]) == compromiseReason {
			t, _ := ParseUTCTimestamp(strOr(c.e["event_timestamp"]))
			sid := strOr(c.e["suspension_id"])
			if old, ok := compromised[sid]; !ok || t > old {
				compromised[sid] = t
			}
		}
	}
	var counted []map[string]any
	for _, c := range countedIx {
		if strOr(c.e["event_type"]) == "mandate-resumed" {
			if tSusp, ok := compromised[strOr(c.e["suspension_id"])]; ok {
				good := false
				if vf := reg.keys[strOr(c.e["key_id"])].validFrom; vf != nil {
					if t, ok := ParseUTCTimestamp(*vf); ok && t > tSusp {
						good = true
					}
				}
				if !good {
					excl = append(excl, exclusion{c.i, resumeNeedsNewKey})
					continue
				}
			}
		}
		counted = append(counted, c.e)
	}
	sort.Slice(excl, func(a, b int) bool { return excl[a].i < excl[b].i })
	excluded := []any{}
	for _, x := range excl {
		excluded = append(excluded, map[string]any{"index": x.i, "reason": x.why})
	}
	sorted := make([]string, len(counted))
	for i, e := range counted {
		sorted[i] = CanonicalJSON(e)
	}
	sort.Strings(sorted)
	out["counted_events"] = len(counted)
	out["excluded_events"] = excluded
	out["mandate_events_digest"] = sha3Hex("[" + strings.Join(sorted, ",") + "]")

	opened, closed := map[string]bool{}, map[string]bool{}
	for _, e := range counted {
		switch strOr(e["event_type"]) {
		case "mandate-revoked":
			out["mandate_state"], out["reason"] = "revoked", "mandate revoked"
			return out
		case "mandate-suspended":
			opened[strOr(e["suspension_id"])] = true
		case "mandate-resumed":
			closed[strOr(e["suspension_id"])] = true
		}
	}
	for sid := range opened {
		if !closed[sid] {
			out["mandate_state"], out["reason"] = "suspended", "mandate suspended"
			return out
		}
	}
	if v, present := context["mandate_liveness_max_age_seconds"]; present {
		maxAge, ok := count(v, true)
		if !ok || evalTime == nil {
			out["reason"] = "liveness policy incomplete or invalid"
			return out
		}
		alive := false
		for _, e := range counted {
			if strOr(e["event_type"]) != "stream-verification" {
				continue
			}
			if t, ok := ParseUTCTimestamp(strOr(e["event_timestamp"])); ok && *evalTime-t >= 0 && *evalTime-t <= maxAge {
				alive = true
			}
		}
		if !alive {
			out["reason"] = "no stream verification within the liveness bound"
			return out
		}
	}
	out["mandate_state"], out["reason"] = "active", "mandate active"
	return out
}

// ProfileCheck mirrors profile_check in mandate.py.
func ProfileCheck(context map[string]any, claimed *Epistemic, reg *Registry, admissibility map[string]any, supportingSources int, recordHashes []string) map[string]any {
	out := map[string]any{"profile_id": nil, "version": nil, "profile_digest": nil, "met": false, "unmet": []any{}}
	p, isObj := context["evidence_profile"].(map[string]any)
	pid, ok1 := nonemptyText(p["profile_id"])
	version, ok2 := count(p["version"], isObj)
	if !isObj || !ok1 || !ok2 || version < 1 {
		out["unmet"] = []any{"profile malformed"}
		return out
	}
	out["profile_id"], out["version"] = pid, int(version)
	out["profile_digest"] = sha3Hex(CanonicalJSON(p))
	var unmet []string

	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !profileMembers[k] {
			unmet = append(unmet, "unsupported member "+k)
		}
	}
	if v, present := p["claimed_state"]; present {
		s, ok := v.(string)
		if !ok || !epistemicValues[s] {
			unmet = append(unmet, "claimed_state invalid in profile")
		} else if claimed == nil || claimed.Name() != s {
			unmet = append(unmet, "claimed_state differs from profile")
		}
	}
	if v, present := p["freshness_max_age_seconds"]; present {
		if pv, ok := count(v, true); !ok {
			unmet = append(unmet, "freshness_max_age_seconds invalid in profile")
		} else {
			cv, okc := count(context["freshness_max_age_seconds"], hasKey(context, "freshness_max_age_seconds"))
			if !okc || !hasKey(context, "evaluation_time") || cv > pv {
				unmet = append(unmet, "freshness policy weaker than profile")
			}
		}
	}
	flags := []struct {
		name string
		ok   bool
		msg  string
	}{
		{"high_impact", context["high_impact"] == true, "high_impact not set"},
		{"registry_required", reg != nil, "no accepted Verifier Registry"},
		{"mandate_required", hasKey(context, "mandate"), "no mandate named"},
	}
	for _, f := range flags {
		if v, present := p[f.name]; present {
			b, ok := v.(bool)
			if !ok {
				unmet = append(unmet, f.name+" invalid in profile")
			} else if b && !f.ok {
				unmet = append(unmet, f.msg)
			}
		}
	}
	if v, present := p["mandate_liveness_max_age_seconds"]; present {
		if pv, ok := count(v, true); !ok {
			unmet = append(unmet, "mandate_liveness_max_age_seconds invalid in profile")
		} else if cv, okc := count(context["mandate_liveness_max_age_seconds"], hasKey(context, "mandate_liveness_max_age_seconds")); !okc || cv > pv {
			unmet = append(unmet, "liveness bound weaker than profile")
		}
	}
	admissible := admissibility != nil && admissibility["admissible"] == true
	if v, present := p["artifact_statement_required"]; present {
		if b, ok := v.(bool); !ok {
			unmet = append(unmet, "artifact_statement_required invalid in profile")
		} else if b && !admissible {
			unmet = append(unmet, "no admissible artifact statement")
		}
	}
	if v, present := p["accepted_artifact_schemas"]; present {
		arr, ok := v.([]any)
		valid := ok && len(arr) > 0
		seen := map[string]bool{}
		for _, x := range arr {
			s, okx := nonemptyText(x)
			if !okx || seen[s] {
				valid = false
				break
			}
			seen[s] = true
		}
		if !valid {
			unmet = append(unmet, "accepted_artifact_schemas invalid in profile")
		} else {
			schema := ""
			if st, okst := context["artifact_statement"].(map[string]any); okst {
				schema, _ = st["schema_id"].(string)
			}
			if !admissible || !seen[schema] {
				unmet = append(unmet, "artifact schema not accepted by profile")
			}
		}
	}
	if v, present := p["min_independent_operators"]; present {
		if pv, ok := count(v, true); !ok || pv < 1 {
			unmet = append(unmet, "min_independent_operators invalid in profile")
		} else if int64(supportingSources) < pv {
			unmet = append(unmet, "fewer independent sources than profile")
		}
	}
	if v, present := p["records_cover_artifact"]; present {
		if b, ok := v.(bool); !ok {
			unmet = append(unmet, "records_cover_artifact invalid in profile")
		} else if b {
			covered := admissible && len(recordHashes) > 0
			if covered {
				digest, _ := admissibility["content_sha3_256"].(string)
				for _, h := range recordHashes {
					covered = covered && h == digest
				}
			}
			if !covered {
				unmet = append(unmet, "records do not cover the artifact content")
			}
		}
	}
	list := make([]any, len(unmet))
	for i, u := range unmet {
		list[i] = u
	}
	out["met"] = len(unmet) == 0
	out["unmet"] = list
	return out
}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func reject(record map[string]any, reason string) {
	record["final_epistemic_state"] = nil
	record["status"] = "REJECTED"
	record["c_down"] = false
	if old := strOr(record["reason"]); old != "All applicable Bindings satisfied" {
		reason = old + "; " + reason
	}
	record["reason"] = reason
}

// applyMandateAndProfile mirrors apply_mandate_and_profile in kernel.py.
func applyMandateAndProfile(record map[string]any, context map[string]any, claimed *Epistemic, reg *Registry, supportingSources int, recordHashes []string) {
	if hasKey(context, "mandate") {
		m := MandateState(context, reg)
		record["requirement_ids"] = append(record["requirement_ids"].([]any), MandateRule)
		record["mandate"] = m
		if m["mandate_state"] != "active" {
			reject(record, fmt.Sprintf("%s: mandate %s (%s)", MandateRule, m["mandate_state"], m["reason"]))
		}
	}
	if hasKey(context, "evidence_profile") {
		adm, _ := record["artifact_admissibility"].(map[string]any)
		pr := ProfileCheck(context, claimed, reg, adm, supportingSources, recordHashes)
		record["evidence_profile"] = pr
		if pr["met"] != true {
			parts := []string{}
			for _, u := range pr["unmet"].([]any) {
				parts = append(parts, u.(string))
			}
			reject(record, "evidence profile not met: "+strings.Join(parts, ", "))
		}
	}
}
