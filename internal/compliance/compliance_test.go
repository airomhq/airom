package compliance

import (
	"reflect"
	"testing"

	"github.com/airomhq/airom/pkg/airom"
)

// inv builds a small inventory: a root, a hosted model, a framework, and a
// weights file carrying a risk.
func inv() *airom.Inventory {
	return &airom.Inventory{
		Root: "airom:0000000000000000",
		Components: []airom.Component{
			{ID: "airom:0000000000000000", Kind: airom.KindApplication, Name: "app"},
			{ID: "airom:1111111111111111", Kind: airom.KindHostedLLM, Name: "gpt-4o"},
			{ID: "airom:2222222222222222", Kind: airom.KindFramework, Name: "transformers"},
			{
				ID: "airom:3333333333333333", Kind: airom.KindLocalModelFile, Name: "m.pt",
				Risks: []airom.ArtifactRisk{{ID: airom.RiskUnsafeLoad, Severity: airom.RiskMedium}},
			},
		},
	}
}

// TestEmbeddedSpecsLoad: every shipped framework spec parses, validates, and
// compiles — a broken spec would break the binary.
func TestEmbeddedSpecsLoad(t *testing.T) {
	fws, err := loadFrameworks()
	if err != nil {
		t.Fatalf("embedded specs do not load: %v", err)
	}
	if len(fws) == 0 {
		t.Fatal("no frameworks embedded")
	}
	for _, want := range []string{"nist-ai-rmf", "owasp-agentic"} {
		if _, ok := fws[want]; !ok {
			t.Errorf("%s not embedded; got %v", want, IDs())
		}
	}
}

// TestOWASPAgenticMapsRCE: the one auto-evaluable OWASP threat (T11, code
// execution) maps to the risk overlay — a risk present makes it a gap.
func TestOWASPAgenticMapsRCE(t *testing.T) {
	res, err := Evaluate(inv(), []string{"owasp-agentic"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res[0].Controls {
		if c.ID == "T11" {
			if c.State != airom.ControlGap { // inv() has an unsafe-load risk
				t.Errorf("T11 = %s, want gap (risk present)", c.State)
			}
			return
		}
	}
	t.Fatal("T11 not found in owasp-agentic")
}

// TestEvaluateStates: met (evidence found), gap (a risk present), and manual
// each resolve correctly, and manual never carries a score.
func TestEvaluateStates(t *testing.T) {
	results, err := Evaluate(inv(), []string{"nist-ai-rmf"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	byID := map[string]airom.ControlOutcome{}
	for _, c := range results[0].Controls {
		byID[c.ID] = c
	}

	// MAP-2.1 is evidence_of models/frameworks → met. The hosted model, the
	// framework, AND the local weights file all match (local-model-file is in
	// the expression), so 3 components supply evidence.
	if c := byID["MAP-2.1"]; c.State != airom.ControlMet || len(c.Evidence) != 3 || c.Score == nil || *c.Score != 1.0 {
		t.Errorf("MAP-2.1 = %+v, want met/score1/3 evidence", c)
	}
	// MEASURE-2.7 is gap_if risk → the weights risk trips it.
	if c := byID["MEASURE-2.7"]; c.State != airom.ControlGap || len(c.Counter) != 1 || c.Score == nil || *c.Score != 0.0 {
		t.Errorf("MEASURE-2.7 = %+v, want gap/score0/1 counter", c)
	}
	// A governance control is manual with NO score — the honesty invariant.
	if c := byID["GOVERN-1.1"]; c.State != airom.ControlManual || c.Score != nil {
		t.Errorf("GOVERN-1.1 = %+v, want manual with nil score", c)
	}
}

// TestGapClears: with no risks in the inventory, a gap_if control flips to met.
func TestGapClears(t *testing.T) {
	in := inv()
	in.Components[3].Risks = nil // drop the risk
	results, _ := Evaluate(in, []string{"nist-ai-rmf"}, false)
	for _, c := range results[0].Controls {
		if c.ID == "MEASURE-2.7" {
			if c.State != airom.ControlMet {
				t.Errorf("MEASURE-2.7 = %s, want met (no risk present)", c.State)
			}
			return
		}
	}
	t.Fatal("MEASURE-2.7 not found")
}

// TestManualNeverScores: NO manual control in any spec ever carries a score.
func TestManualNeverScores(t *testing.T) {
	fws, _ := loadFrameworks()
	for id := range fws {
		res, _ := Evaluate(inv(), []string{id}, false)
		for _, c := range res[0].Controls {
			if c.State == airom.ControlManual && c.Score != nil {
				t.Errorf("%s/%s is manual but has score %v", id, c.ID, *c.Score)
			}
		}
	}
}

// TestUnknownFramework errors, naming the valid set.
func TestUnknownFramework(t *testing.T) {
	if _, err := Evaluate(inv(), []string{"nope"}, false); err == nil {
		t.Error("unknown framework did not error")
	}
}

// TestDeterministic: evaluation is stable across runs (P7).
func TestDeterministic(t *testing.T) {
	a, _ := Evaluate(inv(), []string{"nist-ai-rmf"}, false)
	b, _ := Evaluate(inv(), []string{"nist-ai-rmf"}, false)
	if !reflect.DeepEqual(a, b) {
		t.Error("evaluation is not deterministic")
	}
}

// TestValidateRejectsBadSpec: the load-time contract rejects malformed specs.
func TestValidateRejectsBadSpec(t *testing.T) {
	cases := []framework{
		{ID: "", Name: "n", Version: "1"},                                                                                                  // no id
		{ID: "x", Name: "n", Version: "1"},                                                                                                 // no controls
		{ID: "x", Name: "n", Version: "1", Controls: []control{{ID: "A", Title: "t"}}},                                                     // no directive
		{ID: "x", Name: "n", Version: "1", Controls: []control{{ID: "A", Title: "t", Manual: true, EvidenceOf: "*"}}},                      // two directives
		{ID: "x", Name: "n", Version: "1", Controls: []control{{ID: "A", Title: "t", EvidenceOf: "not-a-kind"}}},                           // bad expr
		{ID: "x", Name: "n", Version: "1", Controls: []control{{ID: "A", Title: "t", Manual: true}, {ID: "A", Title: "t2", Manual: true}}}, // dup id
	}
	for i := range cases {
		if err := validate(&cases[i]); err == nil {
			t.Errorf("case %d validated but should have failed", i)
		}
	}
}

// TestTestOnlyComponentsAreNotComplianceEvidence: a governance report that
// asserts a control is MET and cites `testdata/rag/usage.py` claims a practice
// the shipped system does not have — worse than reporting a gap. The same cut
// keeps `--fail-on compliance:gap` consistent with every other gate, which
// would otherwise fail a build over a finding `--fail-on risk` ignores.
func TestTestOnlyComponentsAreNotComplianceEvidence(t *testing.T) {
	in := inv()
	for i := range in.Components {
		in.Components[i].TestOnly = true
	}

	scoped, err := Evaluate(in, []string{"nist-ai-rmf"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range scoped[0].Controls {
		if len(c.Evidence) > 0 {
			t.Errorf("control %s cites test-scoped components as evidence: %v", c.ID, c.Evidence)
		}
		if len(c.Counter) > 0 {
			t.Errorf("control %s counts test-scoped components as a gap: %v", c.ID, c.Counter)
		}
	}

	// --include-tests restores them: the user asked to count tests.
	counted, err := Evaluate(in, []string{"nist-ai-rmf"}, true)
	if err != nil {
		t.Fatal(err)
	}
	var cited int
	for _, c := range counted[0].Controls {
		cited += len(c.Evidence) + len(c.Counter)
	}
	if cited == 0 {
		t.Error("--include-tests must let test-scoped components back into the mapping")
	}
}

// TestHubModelSuppliesModelEvidence: a model pulled from a hub by repo id is a
// model for inventory purposes. When hub-model was split out of hosted-llm, the
// two NIST controls keyed on model kinds would have silently stopped counting
// it — the component is still in the AIBOM, so nothing looks broken, but
// MAP-2.1 ("the AI methods in use are inventoried") loses the evidence that
// made it met, and MAP-4.1 loses it for a component that is third-party by
// definition. A compliance claim that quietly weakens is the worst kind.
func TestHubModelSuppliesModelEvidence(t *testing.T) {
	in := inv()
	in.Components = append(in.Components, airom.Component{
		ID: "airom:4444444444444444", Kind: airom.KindHubModel,
		Name: "meta-llama/llama-2-7b-hf",
	})

	results, err := Evaluate(in, []string{"nist-ai-rmf"}, false)
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"MAP-2.1", "MAP-4.1"} {
		var got *airom.ControlOutcome
		for i := range results[0].Controls {
			if results[0].Controls[i].ID == id {
				got = &results[0].Controls[i]
			}
		}
		if got == nil {
			t.Fatalf("%s missing from the spec", id)
		}
		found := false
		for _, e := range got.Evidence {
			if e == "airom:4444444444444444" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the hub-model is not counted as evidence (evidence: %v)", id, got.Evidence)
		}
	}
}

// A registry entry is a model, so it is inventory evidence (MAP-2.1). It is
// usually the organization's own model, so it must not count as evidence that
// THIRD-PARTY components are tracked (MAP-4.1).
func TestRegistryModelIsNotThirdPartyEvidence(t *testing.T) {
	const id = "airom:5555555555555555"
	in := inv()
	in.Components = append(in.Components, airom.Component{
		ID: id, Kind: airom.KindRegistryModel, Name: "fraud-detector",
	})
	results, err := Evaluate(in, []string{"nist-ai-rmf"}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"MAP-2.1": true, "MAP-4.1": false}
	seen := 0
	for _, c := range results[0].Controls {
		w, ok := want[c.ID]
		if !ok {
			continue
		}
		seen++
		got := false
		for _, e := range c.Evidence {
			got = got || string(e) == id
		}
		if got != w {
			t.Errorf("%s: registry-model counted = %v, want %v", c.ID, got, w)
		}
	}
	if seen != len(want) {
		t.Fatalf("saw %d of %d controls", seen, len(want))
	}
}
