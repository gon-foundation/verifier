// Command replay is the differential-testing helper for the Go port, with the
// same contract as rust/examples/replay.rs: it reads a vectors file (format of
// tests/golden/vectors.json, `expected` optional) and prints one JSON line per
// vector, {"i": index, "got": DecisionRecord} or {"i": index, "panic": message}.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	gv "github.com/gon-foundation/verifier/go"
)

func goldenPath(name string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "tests", "golden", name)
}

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return v
}

func main() {
	if len(os.Args) != 2 && len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: replay <vectors.json> [registry name]")
		os.Exit(2)
	}
	// Optional second argument: the registry file stem in tests/golden (default "registry").
	regName := "registry"
	if len(os.Args) == 3 {
		regName = os.Args[2]
	}
	bindings := must(gv.ParseJSON(must(os.ReadFile(goldenPath("bindings.json"))))).([]any)
	root := must(gv.TrustRootFromBytes(must(os.ReadFile(goldenPath("trust_root.json")))))
	reg := must(gv.RegistryFromBytes(must(os.ReadFile(goldenPath(regName+".json"))),
		string(must(os.ReadFile(goldenPath(regName+".json.sig")))), root))
	vectors := must(gv.ParseJSON(must(os.ReadFile(os.Args[1])))).([]any)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for i, x := range vectors {
		func() {
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(out, "{\"i\":%d,\"panic\":%s}\n", i, gv.CanonicalJSON(fmt.Sprint(r)))
				}
			}()
			v := x.(map[string]any)
			var claimed *gv.Epistemic
			if s, ok := v["claimed_state"].(string); ok {
				e, ok := gv.EpistemicFromName(s)
				if !ok {
					panic("unknown claimed_state")
				}
				claimed = &e
			}
			var ev []gv.Evidence
			for _, e := range v["evidence"].([]any) {
				ev = append(ev, gv.EvidenceFromValue(e))
			}
			var r *gv.Registry
			if v["use_registry"].(bool) {
				r = reg
			}
			ctx, _ := v["context"].(map[string]any)
			got := gv.Verify(bindings, v["name"].(string), claimed, ev, ctx, r)
			evaluation := gv.EvaluationResult(claimed, ctx, gv.RegistryInForce(r, ctx) != nil)
			fmt.Fprintf(out, "{\"i\":%d,\"got\":%s,\"evaluation\":%s}\n", i, gv.CanonicalJSON(got), gv.CanonicalJSON(evaluation))
		}()
	}
}
