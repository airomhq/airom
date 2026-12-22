package infra

import (
	"regexp"
	"strings"
)

// Model servers take the model they serve as a command-line argument:
// `CMD ["--model", "org/name"]` on the vLLM image, `--model-id org/name` on
// TGI, `vllm serve org/name` on anything. The image reference alone says that
// something is served; this argument says what.
//
// `--model` is a common flag, so it counts only where a model server is known
// to be reading it: under a recognized serving image, or in a command that
// names the launcher itself.

// modelServers are the imageSignatures tools whose arguments name a Hub repo.
var modelServers = map[string]bool{"vllm": true, "tgi": true}

// serverLaunchers name a model server from inside a command line.
var serverLaunchers = []string{"vllm serve", "vllm.entrypoints.", "text-generation-launcher"}

// hubRepoArg accepts org/name only. Absolute paths, ${interpolations} and URLs
// all fail the character class; a bare name is indistinguishable from a local
// directory here, so it is not claimed.
var hubRepoArg = regexp.MustCompile(`^[a-zA-Z0-9][\w.\-]*/[\w.\-]+$`)

// localModelDirs are first path segments that mark a relative path, not an org.
var localModelDirs = map[string]bool{
	"model": true, "models": true, "weights": true, "checkpoints": true, "data": true,
}

// argPunct turns exec-form and flow-sequence syntax into plain whitespace, so
// `["--model", "org/name"]` and `--model org/name` tokenize alike.
var argPunct = strings.NewReplacer(`"`, " ", `'`, " ", ",", " ", "[", " ", "]", " ", "{", " ", "}", " ")

// modelArgScanner reads served-model arguments line by line. A flag and its
// value may sit on different lines (a compose list, a backslash continuation),
// so the pending flag carries over.
type modelArgScanner struct {
	image   bool // under a recognized model-server image
	command bool // inside a command that names a launcher
	pending bool // the previous token was a flag awaiting its value
}

// setImage opens a new image scope.
func (s *modelArgScanner) setImage(tool string) {
	*s = modelArgScanner{image: modelServers[tool]}
}

// scan returns the Hub repo ids a trimmed, non-comment line passes to a model
// server.
func (s *modelArgScanner) scan(line string) []string {
	text := strings.Join(strings.Fields(argPunct.Replace(line)), " ")
	for _, l := range serverLaunchers {
		if strings.Contains(text, l) {
			s.command = true
		}
	}

	var out []string
	if s.image || s.command {
		prev := ""
		for _, tok := range strings.Fields(text) {
			if strings.HasPrefix(tok, "#") {
				break // trailing comment
			}
			if tok == "-" || tok == `\` {
				continue // YAML list dash, line continuation
			}
			flag, val, inline := strings.Cut(tok, "=")
			switch {
			case flag == "--model" || flag == "--model-id":
				if inline {
					out = appendHubRepo(out, val)
				}
				s.pending = !inline
			case s.pending || prev == "vllm serve":
				out = appendHubRepo(out, tok)
				s.pending = false
			}
			if prev == "vllm" && tok == "serve" {
				prev = "vllm serve"
			} else {
				prev = tok
			}
		}
	}

	// A launcher's arguments end with its instruction; an image's last until
	// the next image.
	if !strings.HasSuffix(line, `\`) {
		s.command = false
		if !s.image {
			s.pending = false
		}
	}
	return out
}

func appendHubRepo(out []string, v string) []string {
	org, _, _ := strings.Cut(v, "/")
	if !hubRepoArg.MatchString(v) || localModelDirs[org] {
		return out
	}
	return append(out, v)
}
