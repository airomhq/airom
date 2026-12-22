package infra

import (
	"context"
	"strings"

	"github.com/airomhq/airom/pkg/airom/detect"
)

// Compose detects AI serving services declared in a docker-compose file.
type Compose struct{}

// NewCompose constructs the docker-compose detector.
func NewCompose() *Compose { return &Compose{} }

// ID is the stable SARIF ruleId.
func (*Compose) ID() string { return "infra/compose" }

// Version participates in the cache key; bump on any behavior change.
func (*Compose) Version() int { return 2 }

// Selector routes the recognized compose filenames.
func (*Compose) Selector() detect.Selector {
	return detect.Selector{
		Basenames: []string{
			"docker-compose.yml",
			"docker-compose.yaml",
			"compose.yml",
			"compose.yaml",
		},
		Need: detect.NeedContent,
	}
}

// DetectFile line-scans a compose file, attributing ports and env keys to the
// most recent recognized service image. This is deliberately structural line
// matching, not a full YAML parse.
func (c *Compose) DetectFile(_ context.Context, f *detect.File) ([]detect.Finding, error) {
	content, err := f.Content()
	if err != nil {
		return nil, err
	}

	var hits []*hit
	var extra []detect.Finding
	seen := map[string]bool{}
	var cur *hit
	var args modelArgScanner
	servedModels := func(line string, n int) {
		for _, id := range args.scan(line) {
			if !seen["hf:"+id] {
				seen["hf:"+id] = true
				extra = append(extra, hubModelFinding(id, n))
			}
		}
	}

	for i, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// A MODEL_ID env var names a served model regardless of the service's
		// image, so it is scanned on every line — not attributed to a hit.
		if v, ok := envModelID(strings.TrimSpace(strings.TrimPrefix(line, "-"))); ok {
			extra = append(extra, modelEnvFinding(v, i+1))
		}
		if ref, ok := composeImage(line); ok {
			// Any image line opens a new service: stop attributing ports/env to
			// the prior service, whether or not this image is a recognized AI
			// one. Otherwise an unrelated later service's port/env leaks onto an
			// earlier AI hit. (Phase 10 review, detectors finding.)
			cur = nil
			tool, kind, prov, ok := matchImage(ref)
			args.setImage(tool)
			if ok && !seen[tool] {
				seen[tool] = true
				cur = newHit(tool, kind, prov, i+1, 0.75)
				hits = append(hits, cur)
			}
			continue
		}
		// Flow-style service maps — `llm: {image: "ollama/ollama:0.1.20"}` — are
		// valid compose and common in compact files. A flow map carries its
		// ports and env inline, so unlike a block-style image it opens nothing
		// for later lines to attribute to: cur stays nil.
		if flows := composeFlowServices(line); len(flows) > 0 {
			cur = nil
			for _, fs := range flows {
				tool, kind, prov, ok := matchImage(fs.image)
				args.setImage(tool)
				servedModels(line, i+1)
				if !ok || seen[tool] {
					continue
				}
				seen[tool] = true
				h := newHit(tool, kind, prov, i+1, 0.75)
				h.endpoint = fs.port
				hits = append(hits, h)
			}
			args.setImage("") // a flow map ends on its own line
			continue
		}
		servedModels(line, i+1)
		if cur == nil {
			continue
		}
		if p := composePort(line); p != "" {
			if cur.endpoint == "" {
				cur.endpoint = p
			}
			continue
		}
		cur.addEnv(line)
	}

	return append(findings(hits), extra...), nil
}

// composeImage returns the value of an `image:` key, if the line is one.
func composeImage(line string) (string, bool) {
	rest, ok := strings.CutPrefix(line, "image:")
	if !ok {
		return "", false
	}
	return strings.Trim(strings.TrimSpace(rest), `"'`), true
}

// flowService is one service declared inside a flow-style map on a single line.
type flowService struct {
	image string
	port  string // host port, when the map also declares ports inline
}

// composeFlowServices returns every service declared in a flow-style map on
// this line. `image:` counts only in KEY position — directly after `{` or `,` —
// so a value that merely contains the word, as in
// `command: ["--image: ollama/ollama:9.9.9"]`, is not mistaken for a service.
//
// This stays a line scan, like the rest of this detector: it reads one flow map
// per `{`, which covers the compact forms people actually write, and does not
// attempt nested or multi-line flow collections.
func composeFlowServices(line string) []flowService {
	var out []flowService
	for i := 0; i < len(line); i++ {
		if line[i] != '{' && line[i] != ',' {
			continue
		}
		j := i + 1
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		rest, ok := strings.CutPrefix(line[j:], "image:")
		if !ok {
			continue
		}
		val := rest
		if k := strings.IndexAny(val, ",}"); k >= 0 {
			val = val[:k]
		}
		img := strings.Trim(strings.TrimSpace(val), `"'`)
		if img == "" {
			continue
		}
		out = append(out, flowService{image: img, port: flowPort(line[i:])})
	}
	return out
}

// flowPort reads the first host port from an inline `ports: [...]` in the same
// flow map, so a flow-style service keeps the endpoint its block-style
// equivalent would have carried.
func flowPort(seg string) string {
	k := strings.Index(seg, "ports:")
	if k < 0 {
		return ""
	}
	v := seg[k+len("ports:"):]
	if b := strings.IndexByte(v, '['); b >= 0 {
		v = v[b+1:]
	}
	if e := strings.IndexAny(v, "]},"); e >= 0 {
		v = v[:e]
	}
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if v == "" || v[0] < '0' || v[0] > '9' {
		return ""
	}
	host, _, _ := strings.Cut(v, ":")
	return digitsBefore(host, '/')
}

// composePort extracts the host port from a ports list item such as
// `- "11434:11434"` or `- 8000:8000/tcp`. Only entries whose value begins
// with a digit are treated as ports, so image and env lines never match.
func composePort(line string) string {
	item, ok := strings.CutPrefix(line, "-")
	if !ok {
		return ""
	}
	item = strings.Trim(strings.TrimSpace(item), `"'`)
	if item == "" || item[0] < '0' || item[0] > '9' {
		return ""
	}
	host, _, _ := strings.Cut(item, ":")
	return digitsBefore(host, '/')
}
