package infra

import (
	"testing"

	"github.com/airomhq/airom/pkg/airom"
)

// A model baked into an image from a Hub weights URL is as present as one
// loaded in code, but the rule packs cannot see a Dockerfile — a rule declares
// the source languages it applies to and Dockerfile is not one of them. So the
// detector has to read these itself. (Issue #34.)
func TestDockerfileHubWeightsURL(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		want    string // "" means: must not be claimed
		wantErr string
	}{
		{
			name: "ADD of a single-segment repo",
			line: "ADD https://huggingface.co/bert-base-uncased/resolve/main/pytorch_model.bin /models/bert/",
			want: "bert-base-uncased",
		},
		{
			name: "RUN curl of an org/name repo",
			line: "RUN curl -sSL https://huggingface.co/meta-llama/Llama-2-7b-hf/resolve/main/model.safetensors -o /m/w.st",
			want: "meta-llama/Llama-2-7b-hf",
		},
		{
			name: "RUN wget of a quantized GGUF",
			line: "RUN wget https://huggingface.co/TheBloke/Mistral-7B-Instruct-v0.2-GGUF/resolve/main/m.Q4_K_M.gguf",
			want: "TheBloke/Mistral-7B-Instruct-v0.2-GGUF",
		},
		{
			name: "ARG default holding the URL",
			line: "ARG WEIGHTS=https://huggingface.co/google/flan-t5-base/resolve/main/model.onnx",
			want: "google/flan-t5-base",
		},
		{
			// A dataset URL has the same path shape as a model URL. Claiming a
			// dataset as a model would be a wrong claim, which is worse than a
			// missed one, so the weights extension is what tells them apart.
			name: "a dataset's parquet is not a model",
			line: "ADD https://huggingface.co/datasets/squad/resolve/main/train.parquet /data/",
			want: "",
		},
		{
			// The Hub's own pages are not repos.
			name: "a docs page is not a model",
			line: "RUN curl https://huggingface.co/docs/transformers/index",
			want: "",
		},
		{
			// A commented-out instruction describes the past, not the image.
			name: "a commented ADD is not claimed",
			line: "# ADD https://huggingface.co/gpt2/resolve/main/model.safetensors /models/",
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runInfra(t, NewDockerfile(), "Dockerfile",
				"FROM python:3.12-slim\n"+tc.line+"\n")

			var names []string
			for _, f := range got {
				if f.Claim.Provider == "huggingface" {
					names = append(names, f.Claim.Name)
					if f.Claim.Kind != airom.KindHostedLLM {
						t.Errorf("kind = %q, want %q", f.Claim.Kind, airom.KindHostedLLM)
					}
				}
			}

			if tc.want == "" {
				if len(names) != 0 {
					t.Fatalf("claimed %v, want nothing claimed", names)
				}
				return
			}
			if len(names) != 1 || names[0] != tc.want {
				t.Fatalf("claimed %v, want exactly [%s]", names, tc.want)
			}
		})
	}
}

// One repo fetched twice in one image is one component, not two.
func TestDockerfileHubWeightsURLDeduplicates(t *testing.T) {
	content := "FROM python:3.12-slim\n" +
		"ADD https://huggingface.co/gpt2/resolve/main/model.safetensors /m/\n" +
		"RUN wget https://huggingface.co/gpt2/resolve/main/tokenizer.bin\n"

	n := 0
	for _, f := range runInfra(t, NewDockerfile(), "Dockerfile", content) {
		if f.Claim.Provider == "huggingface" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("got %d huggingface findings, want 1", n)
	}
}
