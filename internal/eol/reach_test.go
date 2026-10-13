package eol

import (
	"context"
	"strings"
	"testing"

	"github.com/airomhq/airom/internal/ruleengine"
	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
	"github.com/airomhq/airom/rules"
)

// TestEveryCatalogModelIsReachableByARule: a lifecycle record whose model id no
// rule can detect is a record that can never fire. The component never appears,
// so the overlay is never asked, so a retired model reports as "unknown" —
// silence that reads as safety.
//
// This has now happened twice. The first time, the catalog carried dall-e,
// sora, whisper, the moderation models, computer-use-preview, codex-mini and
// the babbage/davinci bases while NO rule matched any of them: 17 records that
// could never fire, and AIROM saw none of OpenAI's non-text surface at all. The
// second time was text-davinci-003 (issue #35), reported as a per-class gap in
// the LangChain wrappers but really the same thing — the catalog was about to
// describe a model no pattern could name.
//
// Nothing structural prevented either, because the catalog and the rule packs
// are separate data files that no test read together. This is that test. It is
// the honest direction of the implication: a rule may detect models the catalog
// says nothing about (that is "unknown", which is fine), but a catalog record
// nobody can detect is dead weight that silently weakens the overlay.
func TestEveryCatalogModelIsReachableByARule(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Fatalf("load the embedded catalog: %v", err)
	}

	rs, err := ruleengine.Load(rules.FS(), nil, "", nil, nil)
	if err != nil {
		t.Fatalf("load the embedded rule packs: %v", err)
	}
	m, err := ruleengine.Compile(rs)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	det := ruleengine.NewDetector(m)

	// Probe in the shape the rules are written against: a model id in a
	// `model=` position in Python. The real engine does the matching — lexer,
	// keyword prefilter and all — so this guard cannot drift from the scan.
	probe := func(t *testing.T, id string) []detect.Finding {
		t.Helper()
		content := "client = thing(model=\"" + id + "\")\n"
		f := detect.NewFile(detect.FileRef{
			Path:     "probe.py",
			Size:     int64(len(content)),
			Language: detect.LanguageOf("probe.py"),
		}, []byte(content), detect.FileProviders{
			Content: func() ([]byte, bool, error) { return []byte(content), false, nil },
		})
		found, err := det.DetectFile(context.Background(), f)
		if err != nil {
			t.Fatalf("DetectFile(%q): %v", id, err)
		}
		return found
	}

	var unreachable []string
	for k := range cat.byKey {
		provider, id, ok := strings.Cut(k, "\x00")
		if !ok {
			t.Fatalf("malformed catalog key %q", k)
		}

		// Azure publishes its own retirement schedule and the catalog says so
		// explicitly; those records are keyed to provider "openai" and matched
		// by the openai rules, so nothing extra is needed here.
		reached := false
		for _, f := range probe(t, id) {
			if !strings.EqualFold(f.Claim.Provider, provider) {
				continue
			}
			// The lifecycle overlay only consults model kinds, so a rule that
			// claims the id as a library does not make the record reachable.
			if f.Claim.Kind != airom.KindHostedLLM && f.Claim.Kind != airom.KindEmbeddingModel {
				continue
			}
			reached = true
			break
		}
		if !reached {
			unreachable = append(unreachable, provider+" "+id)
		}
	}

	if len(unreachable) > 0 {
		t.Errorf("%d lifecycle record(s) no rule can detect — each one is a "+
			"retirement date that can never be reported:\n  %s",
			len(unreachable), strings.Join(unreachable, "\n  "))
	}
}
