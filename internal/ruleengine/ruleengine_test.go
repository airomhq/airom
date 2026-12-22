package ruleengine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
	"github.com/airomhq/airom/rules"
)

// openaiPack is the canonical worked example from docs/rule-schema.md.
const openaiPack = `
pack: openai
version: 4
rules:
  - id: openai/model-literal
    kind: hosted-llm
    provider: openai
    languages: [python, javascript, typescript, go, java, rust, csharp, kotlin]
    keywords: ["gpt-", "o3", "o4-", "chatgpt-"]
    pattern: '\b(?i:[a-z0-9_]*model[a-z0-9_]*)\s*[:=]\s*["''](?P<model>gpt-[\w.\-]+|o[34][\w.\-]*)["'']'
    regions: [code, string]
    claim: { name: "${model}" }
    confidence: 0.85

  - id: openai/chat-call
    kind: library
    provider: openai
    keywords: ["chat.completions.create", "responses.create"]
    pattern: '\.(chat\.completions|responses)\.create\s*\('
    regions: [code]
    claim: { name: "openai" }
    relations:
      - { type: uses, target: { kind: hosted-llm, from_field: model } }
    capture_params:
      within_lines: 12
      names: [temperature, top_p, top_k, max_tokens, max_output_tokens, seed,
              stop, reasoning_effort, response_format]
    confidence: 0.7
`

const pythonFixture = `import openai

client = openai.OpenAI()

# model = "gpt-4.1-in-a-comment" must NOT match (comments are never scanned)
def ask(q):
    resp = client.chat.completions.create(
        model="gpt-4.1",
        temperature=0.2,
        max_tokens=512,
        messages=[{"role": "user", "content": q}],
    )
    return resp
`

func loadTestPack(t *testing.T, yaml string) *Matcher {
	t.Helper()
	rs, err := Load(nil, nil, "", []string{"test.yaml"}, func(string) ([]byte, error) { return []byte(yaml), nil })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	m, err := Compile(rs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return m
}

func detectOn(t *testing.T, m *Matcher, path, content string) []detect.Finding {
	t.Helper()
	d := NewDetector(m)
	f := detect.NewFile(detect.FileRef{
		Path:     path,
		Size:     int64(len(content)),
		Language: detect.LanguageOf(path),
	}, []byte(content), detect.FileProviders{
		Content: func() ([]byte, bool, error) { return []byte(content), false, nil },
	})
	findings, err := d.DetectFile(context.Background(), f)
	if err != nil {
		t.Fatalf("DetectFile: %v", err)
	}
	return findings
}

// TestEndToEnd exercises the full flow on the canonical pack: parse →
// validate → compile → lex → prefilter → match → template → capture.
func TestEndToEnd(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	findings := detectOn(t, m, "app.py", pythonFixture)

	var model, call *detect.Finding
	for i := range findings {
		switch findings[i].Occurrence.DetectorID {
		case "rules/openai/model-literal":
			model = &findings[i]
		case "rules/openai/chat-call":
			call = &findings[i]
		}
	}

	if model == nil {
		t.Fatalf("model-literal did not fire; findings: %+v", findings)
	}
	if model.Claim.Name != "gpt-4.1" {
		t.Errorf("claim name = %q, want gpt-4.1 (template expansion)", model.Claim.Name)
	}
	if model.Claim.Kind != airom.KindHostedLLM || model.Claim.Provider != "openai" {
		t.Errorf("claim kind/provider = %v/%v", model.Claim.Kind, model.Claim.Provider)
	}
	if model.Occurrence.Location.Line != 8 {
		t.Errorf("model line = %d, want 8 (1-based)", model.Occurrence.Location.Line)
	}
	if model.Occurrence.Method != airom.MethodSourceCode {
		t.Errorf("method = %v", model.Occurrence.Method)
	}
	if model.Occurrence.Fields["model"] != "gpt-4.1" {
		t.Errorf("fields = %v, want model binding", model.Occurrence.Fields)
	}

	if call == nil {
		t.Fatal("chat-call did not fire")
	}
	if call.Occurrence.Fields["param.temperature"] != "0.2" {
		t.Errorf("captured params = %v, want param.temperature=0.2", call.Occurrence.Fields)
	}
	if call.Occurrence.Fields["param.max_tokens"] != "512" {
		t.Errorf("captured params = %v, want param.max_tokens=512", call.Occurrence.Fields)
	}
	if len(call.Relations) != 1 || call.Relations[0].Target.FromField != "model" {
		t.Errorf("relations = %+v", call.Relations)
	}

	// The commented model id must NOT produce a finding (comments never scanned).
	for _, f := range findings {
		if strings.Contains(f.Claim.Name, "in-a-comment") {
			t.Error("comment region produced a finding")
		}
	}
}

// TestKeywordPrefilterGates: a file with no keyword hit runs zero regexes
// and yields zero findings.
func TestKeywordPrefilterGates(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	if got := detectOn(t, m, "clean.py", "print('no ai here')\n"); len(got) != 0 {
		t.Errorf("findings = %+v, want none", got)
	}
	// keyword present ONLY in a comment: prefilter runs on masked buffer
	if got := detectOn(t, m, "c.py", "# gpt-4.1 mentioned in comment only\nx = 1\n"); len(got) != 0 {
		t.Errorf("comment-only keyword produced findings: %+v", got)
	}
}

// TestRiskFieldEmitsRiskClaim: a rule with a `risk:` field attaches a
// catalog RiskClaim to the component it claims, carrying the call-site
// occurrence as evidence. Exercises the shipped unsafe-load rule.
func TestRiskFieldEmitsRiskClaim(t *testing.T) {
	pack := `
pack: test
version: 1
rules:
  - id: test/unsafe
    kind: library
    provider: pytorch
    languages: [python]
    keywords: ["torch.load"]
    pattern: '\btorch\.load\s*\((?:[^()]|\([^()]*\))*\bweights_only\s*=\s*False\b'
    regions: [code]
    claim: { name: "torch" }
    risk: AIROM-RISK-UNSAFE-LOAD
    confidence: 0.8
`
	m := loadTestPack(t, pack)
	got := detectOn(t, m, "load.py", "import torch\nx = torch.load(p, weights_only=False)\n")
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	risks := got[0].Claim.Risks
	if len(risks) != 1 || risks[0].ID != airom.RiskUnsafeLoad {
		t.Fatalf("Risks = %+v, want one AIROM-RISK-UNSAFE-LOAD", risks)
	}
	if got[0].Occurrence.Location.Line != 2 {
		t.Errorf("occurrence line = %d, want 2 (the call site)", got[0].Occurrence.Location.Line)
	}
	// The safe path must not fire.
	safe := detectOn(t, m, "ok.py", "import torch\nx = torch.load(p, weights_only=True)\n")
	if len(safe) != 0 {
		t.Errorf("safe torch.load flagged: %+v", safe)
	}
}

// TestLanguageGate: rules with a language list never fire on other
// languages.
func TestLanguageGate(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	// model-literal is language-gated; .txt classifies as unknown.
	if got := detectOn(t, m, "notes.txt", `model="gpt-4.1"`); len(got) != 0 {
		t.Errorf("unknown-language file produced language-gated findings: %+v", got)
	}
}

// TestSharedKeywordAcrossRules: two rules sharing a keyword string must
// both activate (the trie dedupes needles; owners must not collapse).
func TestSharedKeywordAcrossRules(t *testing.T) {
	pack := `
pack: shared
version: 1
rules:
  - id: shared/rule-a
    kind: hosted-llm
    provider: p
    keywords: ["needle"]
    pattern: 'needle-a-(?P<model>\w+)'
    claim: { name: "${model}" }
    confidence: 0.5
  - id: shared/rule-b
    kind: vector-db
    keywords: ["needle"]
    pattern: 'needle-b-(?P<name>\w+)'
    claim: { name: "${name}" }
    confidence: 0.5
`
	m := loadTestPack(t, pack)
	findings := detectOn(t, m, "x.py", "a = 'needle-a-one'\nb = 'needle-b-two'\n")
	if len(findings) != 2 {
		t.Fatalf("findings = %d, want both rules to fire: %+v", len(findings), findings)
	}
}

// TestValidationTable: the startup lint contract rejects each violation
// with a useful error.
func TestValidationTable(t *testing.T) {
	base := func(mutate string) string {
		return strings.Replace(`
pack: test
version: 1
rules:
  - id: test/rule
    kind: hosted-llm
    keywords: ["kw"]
    pattern: 'kw-(?P<model>\w+)'
    claim: { name: "${model}" }
    confidence: 0.8
`, "PLACEHOLDER", "", 1) + mutate
	}
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"no keywords", strings.Replace(base(""), `keywords: ["kw"]`, "keywords: []", 1), "keywords is mandatory"},
		{"bad regex", strings.Replace(base(""), `pattern: 'kw-(?P<model>\w+)'`, `pattern: 'kw-(unclosed'`, 1), "does not compile"},
		{"bad kind", strings.Replace(base(""), "kind: hosted-llm", "kind: local-model-file", 1), "not rule-expressible"},
		{"confidence 1.0", strings.Replace(base(""), "confidence: 0.8", "confidence: 1.0", 1), "confidence"},
		{"unreferenced group", strings.Replace(base(""), `pattern: 'kw-(?P<model>\w+)'`, `pattern: 'kw-(?P<model>\w+)-(?P<extra>\w+)'`, 1), "never referenced"},
		{"unknown template var", strings.Replace(base(""), `claim: { name: "${model}" }`, `claim: { name: "${nope}" }`, 1), "not a named group"},
		{"bad language", strings.Replace(base(""), `kind: hosted-llm`, "kind: hosted-llm\n    languages: [cobol]", 1), "unsupported language"},
		{"bad region", strings.Replace(base(""), `kind: hosted-llm`, "kind: hosted-llm\n    regions: [comment]", 1), "subset of [code, string]"},
		{"unknown yaml key", strings.Replace(base(""), "confidence: 0.8", "confidence: 0.8\n    surprise: true", 1), "field surprise not found"},
		{"unknown risk id", strings.Replace(base(""), "confidence: 0.8", "confidence: 0.8\n    risk: AIROM-RISK-NOPE", 1), "not a known catalog id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(nil, nil, "", []string{"test.yaml"}, func(string) ([]byte, error) { return []byte(tc.yaml), nil })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

// TestOverlayMergeSemantics: add (namespaced), override (whole rule),
// disable — later layers win (docs/rule-schema.md).
func TestOverlayMergeSemantics(t *testing.T) {
	overlay := `
pack: mycorp
version: 1
rules:
  - id: openai/model-literal
    disable: true
  - id: mycorp/custom
    kind: hosted-llm
    provider: mycorp
    keywords: ["mycorp-llm"]
    pattern: 'mycorp-llm-(?P<model>\w+)'
    claim: { name: "${model}" }
    confidence: 0.9
`
	files := map[string]string{"openai.yaml": openaiPack, "extra.yaml": overlay}
	rs, err := Load(nil, nil, "", []string{"openai.yaml", "extra.yaml"}, func(p string) ([]byte, error) {
		return []byte(files[p]), nil
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	ids := map[string]bool{}
	for _, r := range rs.Rules {
		ids[r.ID] = true
	}
	if ids["openai/model-literal"] {
		t.Error("disabled rule survived")
	}
	if !ids["openai/chat-call"] || !ids["mycorp/custom"] {
		t.Errorf("effective rules wrong: %v", ids)
	}

	// A non-namespaced ADD must be rejected.
	bad := `
pack: mycorp
version: 1
rules:
  - id: other/rule
    kind: hosted-llm
    keywords: ["x"]
    pattern: 'x(?P<model>\w+)'
    claim: { name: "${model}" }
    confidence: 0.5
`
	if _, err := Load(nil, nil, "", []string{"bad.yaml"}, func(string) ([]byte, error) { return []byte(bad), nil }); err == nil {
		t.Error("non-namespaced overlay add accepted")
	}
}

// TestRulesetHashChangesOnAnyEdit: the self-invalidating cache-key
// ingredient.
func TestRulesetHashChangesOnAnyEdit(t *testing.T) {
	h1 := loadTestPack(t, openaiPack).Hash()
	h2 := loadTestPack(t, strings.Replace(openaiPack, "confidence: 0.85", "confidence: 0.86", 1)).Hash()
	if h1 == h2 {
		t.Error("editing a rule did not change the effective-ruleset hash")
	}
	if h1 != loadTestPack(t, openaiPack).Hash() {
		t.Error("hash is not deterministic")
	}
}

// TestMatchCap: pathological inputs are bounded (P2).
func TestMatchCap(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	var b strings.Builder
	for i := 0; i < maxMatchesPerRulePerFile+50; i++ {
		fmt.Fprintf(&b, "model=\"gpt-4.%d\"\n", i)
	}
	findings := detectOn(t, m, "gen.py", b.String())
	count := 0
	for _, f := range findings {
		if f.Occurrence.DetectorID == "rules/openai/model-literal" {
			count++
		}
	}
	if count != maxMatchesPerRulePerFile {
		t.Errorf("matches = %d, want capped at %d", count, maxMatchesPerRulePerFile)
	}
}

// TestCaptureParamsNearestCallSite is the window-bleed regression: with two
// calls a few lines apart, each call's occurrence must carry ITS OWN model
// and params — a preceding call's bindings must not shadow them (§9.5, D12).
func TestCaptureParamsNearestCallSite(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	src := `import openai
client = openai.OpenAI()

a = client.chat.completions.create(
    model="gpt-4.1",
    temperature=0.1,
)

b = client.chat.completions.create(
    model="o3",
    temperature=0.9,
)
`
	findings := detectOn(t, m, "two.py", src)
	var calls []detect.Finding
	for _, f := range findings {
		if f.Occurrence.DetectorID == "rules/openai/chat-call" {
			calls = append(calls, f)
		}
	}
	if len(calls) != 2 {
		t.Fatalf("chat-call findings = %d, want 2", len(calls))
	}
	// findings are emitted in match order: call A (line 4) then call B (line 9)
	a, b := calls[0], calls[1]
	if a.Occurrence.Fields["model"] != "gpt-4.1" || a.Occurrence.Fields["param.temperature"] != "0.1" {
		t.Errorf("call A fields = %v, want its own model/temperature", a.Occurrence.Fields)
	}
	if b.Occurrence.Fields["model"] != "o3" || b.Occurrence.Fields["param.temperature"] != "0.9" {
		t.Errorf("call B fields = %v, want its own model/temperature (not call A's)", b.Occurrence.Fields)
	}
}

// TestVariableBoundModelResolution: a model id bound through a module-level
// variable (the shape of every fine-tuning script) must still yield the
// hosted-llm claim, and the call site's bareword model= reference must
// resolve to the literal so the uses edge and params can attach downstream.
// (Cisco-comparison gap: AIROM missed BASE_MODEL entirely.)
func TestVariableBoundModelResolution(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	src := `import openai

BASE_MODEL = "gpt-4o-mini-2024-07-18"
TEMP = 0.35

client = openai.OpenAI()

def launch(q):
    return client.chat.completions.create(
        model=BASE_MODEL,
        temperature=TEMP,
        messages=[{"role": "user", "content": q}],
    )
`
	findings := detectOn(t, m, "finetune.py", src)

	var model, call *detect.Finding
	for i := range findings {
		switch findings[i].Occurrence.DetectorID {
		case "rules/openai/model-literal":
			model = &findings[i]
		case "rules/openai/chat-call":
			call = &findings[i]
		}
	}

	if model == nil {
		t.Fatalf("model-literal did not fire on the BASE_MODEL assignment; findings: %+v", findings)
	}
	if model.Claim.Name != "gpt-4o-mini-2024-07-18" {
		t.Errorf("claim name = %q, want the assigned literal", model.Claim.Name)
	}
	if model.Occurrence.Location.Line != 3 {
		t.Errorf("model line = %d, want 3 (the assignment)", model.Occurrence.Location.Line)
	}

	if call == nil {
		t.Fatal("chat-call did not fire")
	}
	if got := call.Occurrence.Fields["model"]; got != "gpt-4o-mini-2024-07-18" {
		t.Errorf("model field = %q, want the resolved literal (bareword resolution)", got)
	}
	if got := call.Occurrence.Fields["param.temperature"]; got != "0.35" {
		t.Errorf("param.temperature = %q, want 0.35 (numeric bareword resolution)", got)
	}
}

// TestCodeRegionCallSiteCapturesQuotedModel: production call-shape rules run
// with regions [code]; the param window must still see string literals, or
// model="gpt-4.1" never reaches the occurrence fields (the pre-fix goldens
// carried the resulting `occurrence has no "model" field` warning).
func TestCodeRegionCallSiteCapturesQuotedModel(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	findings := detectOn(t, m, "app.py", pythonFixture)
	for _, f := range findings {
		if f.Occurrence.DetectorID != "rules/openai/chat-call" {
			continue
		}
		if got := f.Occurrence.Fields["model"]; got != "gpt-4.1" {
			t.Errorf("model field = %q, want gpt-4.1 (window must include string regions)", got)
		}
		return
	}
	t.Fatal("chat-call did not fire")
}

// TestAssignResolverRefusesAmbiguity: an identifier assigned two different
// literals never resolves — the bareword is kept verbatim (refusal over
// guessing), and no hosted-llm claim is fabricated from either value.
func TestAssignResolverRefusesAmbiguity(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	src := `import openai

CHAT_MODEL = "gpt-4.1"
if fast:
    CHAT_MODEL = "gpt-4.1-mini"

client = openai.OpenAI()
r = client.chat.completions.create(
    model=CHAT_MODEL,
)
`
	findings := detectOn(t, m, "pick.py", src)
	for _, f := range findings {
		if f.Occurrence.DetectorID != "rules/openai/chat-call" {
			continue
		}
		if got := f.Occurrence.Fields["model"]; got != "CHAT_MODEL" {
			t.Errorf("model field = %q, want the unresolved bareword CHAT_MODEL", got)
		}
		return
	}
	t.Fatal("chat-call did not fire")
}

// TestKwargsAreNotAssignments: call-site kwargs, default args, and tuple RHS
// elements must never enter the assignment map — resolving a bareword from an
// UNRELATED call site fabricates a same-call-site binding (D12). (Adversarial
// review findings: `deploy="canary"` in another call resolved `model=deploy`;
// `provider, model_name = "openai-prov", "gpt-4o"` bound model_name to the
// FIRST tuple element.)
func TestKwargsAreNotAssignments(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	src := `import openai
telemetry.configure(deploy="canary")
provider, model_name = "openai-prov", "gpt-4o"

def ask(q, deploy):
    return client.chat.completions.create(
        model=deploy,
    )

def ask2(q):
    return client.chat.completions.create(
        model=model_name,
    )
`
	findings := detectOn(t, m, "svc.py", src)
	var calls []detect.Finding
	for _, f := range findings {
		if f.Occurrence.DetectorID == "rules/openai/chat-call" {
			calls = append(calls, f)
		}
	}
	if len(calls) != 2 {
		t.Fatalf("chat-call findings = %d, want 2", len(calls))
	}
	if got := calls[0].Occurrence.Fields["model"]; got != "deploy" {
		t.Errorf("call 1 model = %q, want unresolved bareword deploy (kwargs are not assignments)", got)
	}
	if got := calls[1].Occurrence.Fields["model"]; got != "model_name" {
		t.Errorf("call 2 model = %q, want unresolved bareword model_name (tuple RHS is positional)", got)
	}
}

// TestCRLFAssignmentsResolve: Windows-authored files must resolve too.
func TestCRLFAssignmentsResolve(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	src := strings.ReplaceAll(`import openai
BASE_MODEL = "gpt-4o-mini-2024-07-18"
def go(q):
    return client.chat.completions.create(
        model=BASE_MODEL,
    )
`, "\n", "\r\n")
	findings := detectOn(t, m, "win.py", src)
	for _, f := range findings {
		if f.Occurrence.DetectorID != "rules/openai/chat-call" {
			continue
		}
		if got := f.Occurrence.Fields["model"]; got != "gpt-4o-mini-2024-07-18" {
			t.Errorf("model = %q, want resolution to survive CRLF line endings", got)
		}
		return
	}
	t.Fatal("chat-call did not fire")
}

// TestStringProseDoesNotFeedParamWindow: a [code]-region rule's param window
// may read kwarg VALUES out of string literals, but a binding whose KEY lives
// inside a string (prose, JSON blobs, docstrings) is not a kwarg of the call.
func TestStringProseDoesNotFeedParamWindow(t *testing.T) {
	m := loadTestPack(t, openaiPack)
	src := `import openai
STYLE = "answer with temperature: 1.5 vibes, model: gpt-nope"
DOC = 'defaults... model = "gpt-3.5-turbo" ...'

def ask(cfg):
    return client.chat.completions.create(**cfg)
`
	findings := detectOn(t, m, "prose.py", src)
	for _, f := range findings {
		if f.Occurrence.DetectorID != "rules/openai/chat-call" {
			continue
		}
		if got, has := f.Occurrence.Fields["model"]; has {
			t.Errorf("model = %q captured from string prose; want absent", got)
		}
		if got, has := f.Occurrence.Fields["param.temperature"]; has {
			t.Errorf("param.temperature = %q captured from string prose; want absent", got)
		}
		return
	}
	t.Fatal("chat-call did not fire")
}

// TestWidenedModelKeyRejectsNonModelValues: the identifier widening must be
// paid for with tight value alternations — a model-shaped KEY with a
// non-model VALUE claims nothing. (Adversarial review: "command-line",
// "o365", and "buy-instant" all minted hosted-llm components.)
func TestWidenedModelKeyRejectsNonModelValues(t *testing.T) {
	rs, err := Load(rules.FS(), nil, "", nil, nil)
	if err != nil {
		t.Fatalf("Load embedded packs: %v", err)
	}
	m, err := Compile(rs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	src := `import cohere, openai, groq
data_model = "command-line"
MODEL = 'o365'
PRICING_MODEL = "buy-instant"

GOOD_OAI_MODEL = "o3-mini"
COHERE_MODEL = "command-r-plus-04-2024"
GROQ_MODEL = "llama-3.3-70b-versatile"
`
	findings := detectOn(t, m, "fp.py", src)
	got := map[string]bool{}
	for _, f := range findings {
		if f.Claim.Kind == airom.KindHostedLLM {
			got[f.Claim.Name] = true
		}
	}
	for _, fp := range []string{"command-line", "o365", "buy-instant"} {
		if got[fp] {
			t.Errorf("hosted-llm %q fabricated from a non-model value", fp)
		}
	}
	for _, tp := range []string{"o3-mini", "command-r-plus-04-2024", "llama-3.3-70b-versatile"} {
		if !got[tp] {
			t.Errorf("hosted-llm %q missed: variable-bound real model ids must still match", tp)
		}
	}
}

// TestPrefilterFoldsCaseAndWhitespace: a (?i) or \s+ pattern must fire across
// casing and whitespace variants; the Aho–Corasick prefilter is folded so a
// single-cased, single-spaced literal keyword no longer defeats it. (Phase 10
// review, ruleengine findings.)
func TestPrefilterFoldsCaseAndWhitespace(t *testing.T) {
	pack := `pack: fold
version: 1
rules:
  - id: fold/vllm
    kind: infra
    languages: [python]
    keywords: ["vllm serve"]
    pattern: '\bvllm\s+serve\b'
    claim: { name: "vllm" }
    confidence: 0.7
  - id: fold/pgvector
    kind: vector-db
    languages: [python]
    keywords: ["CREATE EXTENSION"]
    pattern: '(?i)create\s+extension\s+vector'
    claim: { name: "pgvector" }
    confidence: 0.7
`
	m := loadTestPack(t, pack)
	cases := []struct {
		name    string
		content string
	}{
		{"vllm single space", `cmd = "vllm serve model"`},
		{"vllm double space", `cmd = "vllm  serve model"`},
		{"vllm tab", "cmd = \"vllm\tserve model\""},
		{"pgvector upper", `q = "CREATE EXTENSION vector"`},
		{"pgvector title", `q = "Create Extension vector"`},
		{"pgvector mixed", `q = "CREATE extension vector"`},
	}
	for _, tc := range cases {
		if got := detectOn(t, m, "a.py", tc.content); len(got) != 1 {
			t.Errorf("%s: got %d findings, want 1", tc.name, len(got))
		}
	}
}

// pack returns a minimal, valid one-rule pack for layering tests.
func pack(name, id string, conf float64) []byte {
	return fmt.Appendf(nil, `pack: %s
version: 1
rules:
  - id: %s
    kind: framework
    provider: %s
    languages: [python]
    keywords: ["%s"]
    pattern: '\b%s\b'
    regions: [code]
    claim: { name: "%s" }
    confidence: %g
`, name, id, name, name, name, name, conf)
}

// TestBundleLayersOverEmbeddedRatherThanReplacingIt is the regression test for
// the v0.1.8 incident: the cached bundle used to be selected INSTEAD of the
// embedded packs, so a bundle that did not carry a pack deleted it for every
// user who had run `airom rules update`. Publishing a 9-pack bundle against a
// 69-pack built-in set took a scan of `messages.create(model="claude-opus-5")`
// from three components to zero.
//
// Without the fix this fails on the two embedded rules, not on the bundle one.
func TestBundleLayersOverEmbeddedRatherThanReplacingIt(t *testing.T) {
	embedded := fstest.MapFS{
		"frameworks/alpha.yaml": {Data: pack("alpha", "alpha/one", 0.5)},
		"frameworks/beta.yaml":  {Data: pack("beta", "beta/one", 0.5)},
	}
	// A bundle that carries neither of the embedded packs — the shape that broke.
	bundle := fstest.MapFS{
		"frameworks/gamma.yaml": {Data: pack("gamma", "gamma/one", 0.5)},
	}

	rs, err := Load(embedded, bundle, "bundle v0.1.8", nil, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := map[string]string{}
	for _, r := range rs.Rules {
		got[r.ID] = r.Layer
	}
	for _, id := range []string{"alpha/one", "beta/one"} {
		if _, ok := got[id]; !ok {
			t.Errorf("embedded rule %q vanished when a bundle was installed; the bundle replaced the built-ins instead of layering over them", id)
		}
	}
	if layer, ok := got["gamma/one"]; !ok {
		t.Error("bundle rule gamma/one missing: the bundle layer did not apply")
	} else if layer != "bundle v0.1.8" {
		t.Errorf("gamma/one layer = %q, want %q", layer, "bundle v0.1.8")
	}
}

// TestBundleOverridesEmbeddedRuleByID: shipping a fix for a built-in rule
// without a scanner release is the channel's reason to exist, so a bundle rule
// with an embedded rule's ID must win and say so.
func TestBundleOverridesEmbeddedRuleByID(t *testing.T) {
	embedded := fstest.MapFS{"frameworks/alpha.yaml": {Data: pack("alpha", "alpha/one", 0.50)}}
	bundle := fstest.MapFS{"frameworks/alpha.yaml": {Data: pack("alpha", "alpha/one", 0.91)}}

	rs, err := Load(embedded, bundle, "bundle v1", nil, nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rs.Rules) != 1 {
		t.Fatalf("got %d rules, want 1 (the override must replace, not duplicate)", len(rs.Rules))
	}
	if got := rs.Rules[0].Confidence; got != 0.91 {
		t.Errorf("confidence = %v, want 0.91 — the embedded rule won", got)
	}
	if got := rs.Rules[0].Layer; got != "bundle v1" {
		t.Errorf("layer = %q, want %q", got, "bundle v1")
	}
}

// TestBundleSkipsNonRulePackDirs: a bundle carrying model lifecycle catalogs
// under eol/ must still load its rules. ParsePack uses KnownFields, so walking
// that directory would fail the whole ruleset — publishing a catalog would
// switch the channel's rules off.
func TestBundleSkipsNonRulePackDirs(t *testing.T) {
	embedded := fstest.MapFS{"frameworks/alpha.yaml": {Data: pack("alpha", "alpha/one", 0.5)}}
	bundle := fstest.MapFS{
		"frameworks/gamma.yaml": {Data: pack("gamma", "gamma/one", 0.5)},
		"eol/anthropic.yaml":    {Data: []byte("provider: anthropic\nversion: 1\nmodels: []\n")},
	}

	rs, err := Load(embedded, bundle, "bundle v1", nil, nil)
	if err != nil {
		t.Fatalf("Load with a catalog in the bundle: %v", err)
	}
	if len(rs.Rules) != 2 {
		t.Errorf("got %d rules, want 2 (alpha/one + gamma/one)", len(rs.Rules))
	}
}

// TestHubModelsAreNotClaimedAsHostedAPIs: a model named by a hub repo id is
// pulled and run by the user, so hosted-llm is a wrong claim about it — it
// carries the external-dependency and provider-lifetime implications of an API
// model that nobody operates on your behalf. Every detection path for a hub id
// must say hub-model, and they must agree, because they fold into one
// component: if from_pretrained and hub_download disagreed on kind the result
// would depend on which line the scanner reached first. (Issue #36.)
func TestHubModelsAreNotClaimedAsHostedAPIs(t *testing.T) {
	rs, err := Load(rules.FS(), nil, "", nil, nil)
	if err != nil {
		t.Fatalf("Load embedded packs: %v", err)
	}
	m, err := Compile(rs)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	src := `from transformers import AutoModelForSequenceClassification, pipeline
from huggingface_hub import hf_hub_download, snapshot_download

clf = AutoModelForSequenceClassification.from_pretrained("acme-ai/claims-classifier-v4")
bare = AutoModelForSequenceClassification.from_pretrained("bert-base-uncased")
ner = pipeline("ner", model="dslim/bert-base-NER")
w = hf_hub_download(repo_id="TheBloke/Mistral-7B-Instruct-v0.2-GGUF", filename="m.gguf")
s = snapshot_download(repo_id="meta-llama/Llama-2-7b-hf")
URL = "https://huggingface.co/gpt2/resolve/main/model.safetensors"
`
	kinds := map[string]airom.ComponentKind{}
	for _, f := range detectOn(t, m, "hub.py", src) {
		if f.Claim.Provider == "huggingface" && f.Claim.Kind != airom.KindLibrary {
			kinds[f.Claim.Name] = f.Claim.Kind
		}
	}

	want := []string{
		"acme-ai/claims-classifier-v4", "bert-base-uncased", "dslim/bert-base-NER",
		"TheBloke/Mistral-7B-Instruct-v0.2-GGUF", "meta-llama/Llama-2-7b-hf", "gpt2",
	}
	for _, name := range want {
		switch k, ok := kinds[name]; {
		case !ok:
			t.Errorf("%q was not detected at all", name)
		case k != airom.KindHubModel:
			t.Errorf("%q claimed as %q, want %q — a hub id is not an API model",
				name, k, airom.KindHubModel)
		}
	}
}

// A rule may opt in to looking its captured identifier up in the file's
// assignments. Anything short of one unambiguous, well-shaped value claims
// nothing.
func TestResolveGroup(t *testing.T) {
	m := loadTestPack(t, `
pack: p
version: 1
rules:
  - id: p/var
    kind: hub-model
    keywords: ["load("]
    pattern: '\bload\((?P<model>[A-Za-z_][\w.]*)[^)]*\)'
    exclude: 'skip=True'
    resolve: { model: '[\w\-]+/[\w\-]+' }
    regions: [code, string]
    claim: { name: "${model}" }
    confidence: 0.7
`)
	cases := []struct{ name, path, src, want string }{
		{"python constant", "a.py", "M = \"org/m\"\nload(M)\n", "org/m"},
		{"attribute", "a.py", "self.m = \"org/m\"\nload(self.m)\n", "org/m"},
		{"js const", "a.js", "const M = \"org/m\";\nload(M);\n", "org/m"},
		{"ts exported typed const", "a.ts", "export const M: string = 'org/m';\nload(M);\n", "org/m"},

		{"unassigned", "a.py", "load(M)\n", ""},
		{"ambiguous", "a.py", "M = \"org/a\"\nM = \"org/b\"\nload(M)\n", ""},
		{"computed", "a.py", "M = \"org/\" + name\nload(M)\n", ""},
		{"value refused by the regex", "a.py", "M = \"./org/m\"\nload(M)\n", ""},
		{"assignment only in a comment", "a.py", "# M = \"org/m\"\nload(M)\n", ""},
		{"excluded", "a.py", "M = \"org/m\"\nload(M, skip=True)\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			for _, f := range detectOn(t, m, tc.path, tc.src) {
				got += f.Claim.Name
				if f.Occurrence.Fields["model"] != f.Claim.Name {
					t.Errorf("model field = %q, claim = %q", f.Occurrence.Fields["model"], f.Claim.Name)
				}
			}
			if got != tc.want {
				t.Errorf("claimed %q, want %q", got, tc.want)
			}
		})
	}
}

func TestExcludeAndResolveValidation(t *testing.T) {
	base := Rule{
		ID: "p/r", Kind: "hub-model", Keywords: []string{"k"},
		Pattern: `(?P<model>\w+)`, Claim: ClaimTmpl{Name: "${model}"}, Confidence: 0.5,
	}
	if err := validateRule(base); err != nil {
		t.Fatalf("base rule: %v", err)
	}
	for name, mutate := range map[string]func(*Rule){
		"bad exclude":        func(r *Rule) { r.Exclude = "(" },
		"unknown group":      func(r *Rule) { r.Resolve = map[string]string{"nope": "x"} },
		"empty value regex":  func(r *Rule) { r.Resolve = map[string]string{"model": ""} },
		"broken value regex": func(r *Rule) { r.Resolve = map[string]string{"model": "("} },
	} {
		r := base
		mutate(&r)
		if validateRule(r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
