package cloud

import (
	"regexp"
	"strings"

	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
)

// maxConfigSize caps the config files these detectors read. CloudFormation
// itself refuses templates over 1 MB.
const maxConfigSize = 1 << 20

const (
	confService = airom.Confidence(0.9)  // the resource type names the service
	confNamed   = airom.Confidence(0.85) // a literal name in the field that holds it
)

// service is the component a resource type stands for.
type service struct{ name, provider string }

var (
	sageMaker = service{"sagemaker", "aws-sagemaker"}
	bedrock   = service{"bedrock", "aws-bedrock"}
	vertexAI  = service{"vertex-ai", "gcp-vertex"}
	azureML   = service{"azure-ml", "azure-ml"}
	azureAI   = service{"azure-ai-services", "azure"}
)

// nameRole says what a resource's name attribute names.
type nameRole struct {
	attr string
	kind airom.ComponentKind
}

var (
	literalName = regexp.MustCompile(`^[A-Za-z0-9][\w.\- ]*$`)
	hubRepoID   = regexp.MustCompile(`^[A-Za-z0-9][\w.\-]*/[\w.\-]+$`)

	// bedrockModel accepts a model id or a foundation-model ARN. The shape
	// follows rules/models/bedrock.yaml.
	bedrockModel = regexp.MustCompile(
		`^(?:arn:aws[\w\-]*:bedrock:[\w\-]*:\d*:(?:foundation-model|inference-profile)/)?` +
			`((?:(?:us|eu|apac|global)\.)?(?:anthropic|amazon|meta|mistral|cohere|ai21|deepseek|qwen|openai|stability)\.[a-z0-9]\w*(?:[\-.]\w+)+(?::\d+)?)$`)
)

// collector accumulates findings for one file, claiming each asset once at the
// first line that names it.
type collector struct {
	seen map[string]bool
	out  []detect.Finding
}

func (c *collector) add(kind airom.ComponentKind, name, provider string, line int, conf airom.Confidence) {
	key := string(kind) + "\x00" + provider + "\x00" + name
	if c.seen[key] {
		return
	}
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	c.seen[key] = true
	c.out = append(c.out, detect.Finding{
		Claim: detect.ComponentClaim{Kind: kind, Name: name, Provider: provider},
		Occurrence: airom.Occurrence{
			Location:   airom.Location{Line: line},
			Method:     airom.MethodConfig,
			Confidence: conf,
		},
	})
}

func (c *collector) service(s service, line int) {
	c.add(airom.KindService, s.name, s.provider, line, confService)
}

func (c *collector) named(kind airom.ComponentKind, name, provider string, line int) {
	if literalName.MatchString(name) {
		c.add(kind, name, provider, line, confNamed)
	}
}

// attribute claims models from attributes that mean the same thing in
// Terraform (foundation_model) and CloudFormation (FoundationModel).
func (c *collector) attribute(s service, attr, val string, line int) {
	switch {
	case attr == "HF_MODEL_ID":
		if hubRepoID.MatchString(val) {
			c.add(airom.KindHubModel, val, "huggingface", line, confNamed)
		}
	case s == bedrock:
		if m := bedrockModel.FindStringSubmatch(val); m != nil {
			c.add(airom.KindHostedLLM, m[1], "aws-bedrock", line, confNamed)
		}
	}
}

// servicePrefix maps a resource-type prefix to its service.
type servicePrefix struct {
	prefix string
	svc    service
}

func matchService(table []servicePrefix, typ string) (service, bool) {
	for _, p := range table {
		if strings.HasPrefix(typ, p.prefix) {
			return p.svc, true
		}
	}
	return service{}, false
}
