package infra

import (
	"context"
	"strings"

	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
)

// Dockerfile detects AI serving infrastructure declared in a Dockerfile:
// recognized base images, AI environment variables, and models baked into the
// image from a Hugging Face Hub weights URL or passed to a model server.
type Dockerfile struct{}

// NewDockerfile constructs the Dockerfile detector.
func NewDockerfile() *Dockerfile { return &Dockerfile{} }

// ID is the stable SARIF ruleId.
func (*Dockerfile) ID() string { return "infra/dockerfile" }

// Version participates in the cache key; bump on any behavior change.
func (*Dockerfile) Version() int { return 3 }

// Selector routes Dockerfiles by basename and the *.Dockerfile convention.
func (*Dockerfile) Selector() detect.Selector {
	return detect.Selector{
		Basenames: []string{"Dockerfile"},
		PathGlobs: []string{"**/Dockerfile", "**/*.Dockerfile"},
		Need:      detect.NeedContent,
	}
}

// DetectFile line-scans a Dockerfile for FROM/EXPOSE/ENV signals, attributing
// ports and env keys to the most recent recognized base image.
func (d *Dockerfile) DetectFile(_ context.Context, f *detect.File) ([]detect.Finding, error) {
	content, err := f.Content()
	if err != nil {
		return nil, err
	}

	var hits []*hit
	var extra []detect.Finding
	seen := map[string]bool{}
	var cur *hit
	var args modelArgScanner

	for i, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// A Hub weights URL can sit behind any keyword — ADD, RUN curl, RUN
		// wget, an ARG default — so it is read from the whole line rather than
		// from one instruction. Comments are already skipped above, which is
		// what keeps a commented-out ADD from being claimed.
		for _, id := range hubModelURLs(line) {
			if seen["hf:"+id] {
				continue
			}
			seen["hf:"+id] = true
			extra = append(extra, hubModelFinding(id, i+1))
		}

		for _, id := range args.scan(line) {
			if !seen["hf:"+id] {
				seen["hf:"+id] = true
				extra = append(extra, hubModelFinding(id, i+1))
			}
		}

		keyword, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(keyword) {
		case "FROM":
			// A new FROM opens a new build stage: stop attributing EXPOSE/ENV to
			// the previous stage's base image. Otherwise a later non-AI stage's
			// port/env leaks onto an earlier recognized AI base image. (Phase 10
			// review, detectors finding.)
			cur = nil
			tool, kind, prov, ok := matchImage(arg)
			args.setImage(tool)
			if ok && !seen[tool] {
				seen[tool] = true
				cur = newHit(tool, kind, prov, i+1, 0.75)
				hits = append(hits, cur)
			}
		case "EXPOSE":
			if cur != nil && cur.endpoint == "" {
				cur.endpoint = firstPort(arg)
			}
		case "ENV":
			// A MODEL_ID env var names a served model regardless of the base
			// image, so it stands alone rather than attaching to a hit.
			if v, ok := envModelID(arg); ok {
				extra = append(extra, modelEnvFinding(v, i+1))
			}
			// OLLAMA_HOST is specific enough to stand alone when no base
			// image named Ollama has matched.
			if cur == nil && strings.Contains(line, "OLLAMA_HOST") && !seen["ollama"] {
				seen["ollama"] = true
				cur = newHit("ollama", airom.KindInfra, "", i+1, 0.7)
				hits = append(hits, cur)
			}
			if cur != nil {
				cur.addEnv(line)
			}
		}
	}

	return append(findings(hits), extra...), nil
}
