package infra

import (
	"slices"
	"testing"

	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
)

func hubModels(t *testing.T, got []detect.Finding) []string {
	t.Helper()
	var names []string
	for _, f := range got {
		if f.Claim.Kind == airom.KindHubModel {
			if f.Claim.Provider != "huggingface" {
				t.Errorf("%s: provider = %q, want huggingface", f.Claim.Name, f.Claim.Provider)
			}
			names = append(names, f.Claim.Name)
		}
	}
	return names
}

func TestDockerfileServedModelArg(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"exec-form CMD", "FROM vllm/vllm-openai:latest\nCMD [\"--model\", \"org/m\"]\n", []string{"org/m"}},
		{"equals form", "FROM vllm/vllm-openai\nCMD [\"--model=org/m\"]\n", []string{"org/m"}},
		{"TGI model-id", "FROM ghcr.io/huggingface/text-generation-inference:2\nCMD --model-id org/m --port 80\n", []string{"org/m"}},
		{"launcher on a plain image", "FROM python:3.12\nCMD vllm serve org/m --port 8000\n", []string{"org/m"}},
		{"exec-form vllm serve", "FROM python:3.12\nCMD [\"vllm\", \"serve\", \"org/m\"]\n", []string{"org/m"}},
		{"continuation lines", "FROM python:3.12\nCMD python -m vllm.entrypoints.openai.api_server \\\n  --model \\\n  org/m\n", []string{"org/m"}},
		{"repeated id", "FROM vllm/vllm-openai\nRUN fetch --model org/m\nCMD --model org/m\n", []string{"org/m"}},
		{"same server in a second stage", "FROM vllm/vllm-openai AS a\nFROM vllm/vllm-openai\nCMD --model org/m\n", []string{"org/m"}},

		{"--model for an unrelated tool", "FROM python:3.12\nCMD [\"app\", \"--model\", \"org/m\"]\n", nil},
		{"earlier stage does not leak", "FROM vllm/vllm-openai AS a\nFROM python:3.12\nCMD app --model org/m\n", nil},
		{"launcher scope ends with its line", "FROM python:3.12\nRUN vllm serve --help\nCMD app --model org/m\n", nil},
		{"absolute path", "FROM vllm/vllm-openai\nCMD --model /models/llama\n", nil},
		{"relative path", "FROM vllm/vllm-openai\nCMD --model models/llama\n", nil},
		{"interpolation", "FROM vllm/vllm-openai\nCMD --model ${MODEL}\n", nil},
		{"other flag's value", "FROM vllm/vllm-openai\nCMD --chat-template org/m\n", nil},
		{"comment", "FROM vllm/vllm-openai\n# CMD --model org/m\n", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hubModels(t, runInfra(t, NewDockerfile(), "Dockerfile", tc.src))
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestComposeServedModelArg(t *testing.T) {
	const vllm = "services:\n  llm:\n    image: vllm/vllm-openai:latest\n"
	cases := []struct {
		name, src string
		want      []string
	}{
		{"string command", vllm + "    command: --model org/m --port 8000\n", []string{"org/m"}},
		{"flow sequence", vllm + "    command: [\"--model\", \"org/m\"]\n", []string{"org/m"}},
		{"block sequence", vllm + "    command:\n      - --model\n      - org/m\n", []string{"org/m"}},
		{"block sequence, equals", vllm + "    command:\n      - \"--model=org/m\"\n", []string{"org/m"}},
		{"flow service", "services:\n  llm: {image: vllm/vllm-openai, command: [\"--model\", \"org/m\"]}\n", []string{"org/m"}},

		{"next service does not inherit", vllm + "  app:\n    image: acme/app\n    command: --model org/m\n", nil},
		{"trailing comment", vllm + "    command: --port 8000 # --model org/m\n", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hubModels(t, runInfra(t, NewCompose(), "compose.yaml", tc.src))
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
