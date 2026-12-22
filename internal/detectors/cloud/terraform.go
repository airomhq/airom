package cloud

import (
	"bytes"
	"context"
	"regexp"
	"strings"

	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
)

// Terraform detects AI services and models declared in .tf files.
type Terraform struct{}

// NewTerraform constructs the Terraform detector.
func NewTerraform() *Terraform { return &Terraform{} }

// ID is the stable detector identity (SARIF ruleId).
func (*Terraform) ID() string { return "cloud/terraform" }

// Version participates in cache keys; bump on any behavior change.
func (*Terraform) Version() int { return 1 }

// Selector routes .tf files.
func (*Terraform) Selector() detect.Selector {
	return detect.Selector{Extensions: []string{".tf"}, MaxSize: maxConfigSize, Need: detect.NeedContent}
}

var tfServices = []servicePrefix{
	{"aws_sagemaker_", sageMaker},
	{"aws_bedrock", bedrock}, // aws_bedrock_*, aws_bedrockagent_*, aws_bedrockagentcore_*
	{"aws_comprehend_", service{"comprehend", "aws"}},
	{"aws_rekognition_", service{"rekognition", "aws"}},
	{"aws_transcribe_", service{"transcribe", "aws"}},
	{"aws_kendra_", service{"kendra", "aws"}},
	{"aws_lexv2models_", service{"lexv2-runtime", "aws"}},
	{"google_vertex_ai_", vertexAI},
	{"google_document_ai_", service{"google-cloud-documentai", "google-cloud"}},
	{"google_dialogflow_", service{"google-cloud-dialogflow", "google-cloud"}},
	{"azurerm_machine_learning_", azureML},
	{"azurerm_ai_foundry", service{"azure-ai-foundry", "azure"}},
	{"azurerm_ai_services", azureAI},
	{"azurerm_cognitive_account", azureAI},
	{"databricks_mlflow_", service{"mlflow", "mlflow"}},
}

// tfNames lists the resources whose name identifies an AI asset. Google's
// endpoint `name` is a number, so display_name is the one people know.
var tfNames = map[string]nameRole{
	"aws_sagemaker_endpoint":            {"name", airom.KindService},
	"aws_sagemaker_model":               {"name", airom.KindRegistryModel},
	"aws_sagemaker_model_package_group": {"model_package_group_name", airom.KindRegistryModel},
	"google_vertex_ai_endpoint":         {"display_name", airom.KindService},
	"databricks_mlflow_model":           {"name", airom.KindRegistryModel},
}

var (
	tfBlock = regexp.MustCompile(`^\s*(?:resource|data)\s+"(\w+)"\s+"[^"]*"\s*\{`)
	// tfAttr matches key = "literal" and "key" = "literal", anywhere on a line
	// so that one-line blocks are read too.
	tfAttr    = regexp.MustCompile(`"?([A-Za-z_]\w*)"?\s*=\s*"([^"\n]*)"`)
	tfNested  = regexp.MustCompile(`(?:^|[{\s])([a-z_]\w*)\s*\{`)
	tfHeredoc = regexp.MustCompile(`<<-?\s*"?([A-Za-z_]\w*)"?\s*$`)
)

// DetectFile scans resource and data blocks. This is a line scan with brace
// tracking rather than an HCL parse: it needs block types, nesting depth and
// literal string attributes, and nothing that requires evaluation.
func (*Terraform) DetectFile(_ context.Context, f *detect.File) ([]detect.Finding, error) {
	content, err := f.Content()
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(content, []byte("resource")) && !bytes.Contains(content, []byte("data")) {
		return nil, nil
	}

	var (
		c         collector
		typ       string   // current resource type, "" between blocks
		svc       service  // its service, zero when it has none
		blocks    []string // open blocks, outermost first; blocks[0] is the resource
		inComment bool
		heredoc   string
	)
	for i, raw := range strings.Split(string(content), "\n") {
		n := i + 1
		if heredoc != "" {
			if strings.TrimSpace(raw) == heredoc {
				heredoc = ""
			}
			continue
		}
		line, open := stripHCLComments(raw, inComment)
		inComment = open
		if m := tfHeredoc.FindStringSubmatch(line); m != nil {
			heredoc = m[1]
		}

		if len(blocks) == 0 {
			m := tfBlock.FindStringSubmatchIndex(line)
			if m == nil {
				continue
			}
			typ = line[m[2]:m[3]]
			blocks = []string{typ}
			svc, _ = matchService(tfServices, typ)
			// An account's kind attribute says which service it is, so its
			// claim waits for that line.
			if svc != (service{}) && typ != "azurerm_cognitive_account" {
				c.service(svc, n)
			}
			// Blank the header, keeping offsets, and read the rest of the line.
			line = strings.Repeat(" ", m[1]) + line[m[1]:]
		}

		// Walk the line in order: attributes and braces interleave in
		// one-line blocks.
		masked := maskHCLStrings(line)
		attrs := tfAttr.FindAllStringSubmatchIndex(line, -1)
		nested := tfNested.FindAllStringSubmatchIndex(masked, -1)
		for pos := 0; pos < len(line) && len(blocks) > 0; pos++ {
			for _, a := range attrs {
				if a[0] == pos && svc != (service{}) || a[0] == pos && typ == "azurerm_cognitive_deployment" {
					c.tfAttribute(typ, svc, blocks, line[a[2]:a[3]], line[a[4]:a[5]], n)
				}
			}
			switch masked[pos] {
			case '{':
				name := ""
				for _, b := range nested {
					if b[1]-1 == pos {
						name = masked[b[2]:b[3]]
					}
				}
				blocks = append(blocks, name)
			case '}':
				blocks = blocks[:len(blocks)-1]
			}
		}
		if len(blocks) == 0 {
			typ, svc = "", service{}
		}
	}
	return c.out, nil
}

// tfAttribute handles one literal attribute of the current resource.
func (c *collector) tfAttribute(typ string, svc service, blocks []string, attr, val string, line int) {
	top := len(blocks) == 1
	switch typ {
	case "azurerm_cognitive_account":
		if top && attr == "kind" {
			if val == "OpenAI" {
				svc = service{"azure-openai", "azure-openai"}
			}
			c.service(svc, line)
		}
		return
	case "azurerm_cognitive_deployment":
		// The resource's own name is the deployment alias; model { name } is
		// the model behind it.
		if blocks[len(blocks)-1] == "model" && attr == "name" {
			c.named(airom.KindHostedLLM, val, "azure-openai", line)
		}
		return
	}
	if role, ok := tfNames[typ]; ok && top && attr == role.attr {
		c.named(role.kind, val, svc.provider, line)
		return
	}
	c.attribute(svc, attr, val, line)
}

// stripHCLComments removes #, // and /* */ comments outside strings. open
// reports whether a block comment continues past the line.
func stripHCLComments(line string, inComment bool) (out string, open bool) {
	var b strings.Builder
	inString := false
	for i := 0; i < len(line); i++ {
		rest := line[i:]
		switch {
		case inComment:
			if strings.HasPrefix(rest, "*/") {
				inComment = false
				i++
			}
		case inString:
			b.WriteByte(line[i])
			if line[i] == '\\' && i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			} else if line[i] == '"' {
				inString = false
			}
		case line[i] == '#' || strings.HasPrefix(rest, "//"):
			return b.String(), false
		case strings.HasPrefix(rest, "/*"):
			inComment = true
			i++
		default:
			inString = line[i] == '"'
			b.WriteByte(line[i])
		}
	}
	return b.String(), inComment
}

// maskHCLStrings blanks string contents, keeping offsets, so braces inside
// "${var.x}" do not count as blocks.
func maskHCLStrings(line string) string {
	out := []byte(line)
	inString := false
	for i := 0; i < len(out); i++ {
		switch {
		case inString && out[i] == '\\' && i+1 < len(out):
			out[i], out[i+1] = ' ', ' '
			i++
		case out[i] == '"':
			inString = !inString
		case inString:
			out[i] = ' '
		}
	}
	return string(out)
}
