package infra

import (
	"regexp"
	"strings"

	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
)

// A Hugging Face Hub URL that addresses a weights file names a model, and a
// Dockerfile is where that form shows up most: `ADD https://…/resolve/…`,
// `RUN curl -L https://…/resolve/… -o /models/…`, an ARG default holding the
// same URL. The rule packs cannot reach any of it — a rule declares the source
// languages it applies to, and a Dockerfile is not one of them — so the model
// a container bakes in was invisible while the identical string in a .py file
// was found.
//
// The repo id is one or two path segments (`bert-base-uncased`,
// `meta-llama/Llama-2-7b-hf`), which is also exactly the shape of
// huggingface.co/datasets/… and /spaces/…. The weights EXTENSION is what
// separates them: a .safetensors or .gguf is a model file whatever namespace
// it sits in, and a dataset's .parquet never matches. That keeps the detector
// from claiming a dataset as a model, which would be worse than missing it.
//
// Kind and provider match rules/models/huggingface.yaml deliberately, so a
// model both pulled in the image and loaded in code folds into ONE component
// with two occurrences rather than appearing twice.
var hubWeightsURL = regexp.MustCompile(
	`https?://(?:www\.)?huggingface\.co/([\w.\-]+(?:/[\w.\-]+)?)/resolve/[\w.\-/]+\.(?:safetensors|gguf|bin|onnx|pt|pth|h5|tflite|msgpack)`,
)

// hubModelURLs returns the repo ids of every Hub weights URL on a line. A
// single RUN can fetch several files from one repo, so ids are de-duplicated
// per line; the caller de-duplicates across the file.
func hubModelURLs(line string) []string {
	if !strings.Contains(line, "huggingface.co/") {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range hubWeightsURL.FindAllStringSubmatch(line, -1) {
		if id := m[1]; !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// hubModelFinding claims the model a Hub weights URL addresses. Confidence
// matches the rule pack's hub-url rule: the URL is explicit about which repo
// it reads, but says nothing about whether the weights are actually used.
func hubModelFinding(id string, line int) detect.Finding {
	return detect.Finding{
		Claim: detect.ComponentClaim{
			Kind:     airom.KindHostedLLM,
			Name:     id,
			Provider: "huggingface",
		},
		Occurrence: airom.Occurrence{
			Location:   airom.Location{Line: line},
			Method:     airom.MethodConfig,
			Confidence: 0.8,
		},
	}
}
