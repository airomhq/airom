package cloud

import (
	"bytes"
	"context"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/airomhq/airom/pkg/airom"
	"github.com/airomhq/airom/pkg/airom/detect"
)

// walkMappings parses every document in a YAML or JSON file and calls fn on
// each mapping node. A file that stops parsing yields what came before: these
// extensions cover templated files (Helm, Jinja) that are not valid YAML, and
// that is not an error worth reporting. Aliases are not followed.
func walkMappings(content []byte, fn func(m *yaml.Node)) {
	dec := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var doc yaml.Node
		if dec.Decode(&doc) != nil {
			return
		}
		walkNode(&doc, fn)
	}
}

func walkNode(n *yaml.Node, fn func(m *yaml.Node)) {
	if n.Kind == yaml.MappingNode {
		fn(n)
	}
	for _, c := range n.Content {
		walkNode(c, fn)
	}
}

// field returns the value node of a mapping key, or nil.
func field(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// literal returns a plain scalar's text. A custom tag means an intrinsic
// (!Ref, !Sub), whose text is an expression rather than a value.
func literal(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode || strings.HasPrefix(n.Tag, "!") && !strings.HasPrefix(n.Tag, "!!") {
		return ""
	}
	return n.Value
}

// ── CloudFormation ──────────────────────────────────────────────────────────

// CFNTemplate detects AI services and models declared in CloudFormation
// and SAM templates, YAML or JSON.
type CFNTemplate struct{}

// NewCFNTemplate constructs the CloudFormation detector.
func NewCFNTemplate() *CFNTemplate { return &CFNTemplate{} }

// ID is the stable detector identity (SARIF ruleId).
func (*CFNTemplate) ID() string { return "cloud/cloudformation" }

// Version participates in cache keys; bump on any behavior change.
func (*CFNTemplate) Version() int { return 1 }

// Selector routes the template extensions; DetectFile checks for a resource
// type before parsing.
func (*CFNTemplate) Selector() detect.Selector {
	return detect.Selector{
		Extensions: []string{".yaml", ".yml", ".json", ".template"},
		MaxSize:    maxConfigSize,
		Need:       detect.NeedContent,
	}
}

var cfnServices = []servicePrefix{
	{"AWS::SageMaker::", sageMaker},
	{"AWS::Bedrock", bedrock}, // AWS::Bedrock::*, AWS::BedrockAgentCore::*
	{"AWS::Comprehend::", service{"comprehend", "aws"}},
	{"AWS::Rekognition::", service{"rekognition", "aws"}},
	{"AWS::Kendra::", service{"kendra", "aws"}},
	{"AWS::Lex::", service{"lexv2-runtime", "aws"}},
	{"AWS::Personalize::", service{"personalize-runtime", "aws"}},
}

var cfnNames = map[string]nameRole{
	"AWS::SageMaker::Endpoint":          {"EndpointName", airom.KindService},
	"AWS::SageMaker::Model":             {"ModelName", airom.KindRegistryModel},
	"AWS::SageMaker::ModelPackageGroup": {"ModelPackageGroupName", airom.KindRegistryModel},
}

// DetectFile claims every AI resource by its Type.
func (*CFNTemplate) DetectFile(_ context.Context, f *detect.File) ([]detect.Finding, error) {
	content, err := f.Content()
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(content, []byte("AWS::")) {
		return nil, nil
	}
	var c collector
	walkMappings(content, func(m *yaml.Node) {
		typNode := field(m, "Type")
		typ := literal(typNode)
		svc, ok := matchService(cfnServices, typ)
		if !ok {
			return
		}
		c.service(svc, typNode.Line)
		props := field(m, "Properties")
		if props == nil {
			return
		}
		if role, ok := cfnNames[typ]; ok {
			if v := field(props, role.attr); v != nil {
				c.named(role.kind, literal(v), svc.provider, v.Line)
			}
		}
		walkNode(props, func(p *yaml.Node) {
			for i := 0; i+1 < len(p.Content); i += 2 {
				if v := literal(p.Content[i+1]); v != "" {
					c.attribute(svc, p.Content[i].Value, v, p.Content[i+1].Line)
				}
			}
		})
	})
	return c.out, nil
}

// ── Azure ML ────────────────────────────────────────────────────────────────

// AzureML detects models referenced from Azure ML CLI v2 YAML: jobs,
// deployments, and model definitions.
type AzureML struct{}

// NewAzureML constructs the Azure ML YAML detector.
func NewAzureML() *AzureML { return &AzureML{} }

// ID is the stable detector identity (SARIF ruleId).
func (*AzureML) ID() string { return "cloud/azureml" }

// Version participates in cache keys; bump on any behavior change.
func (*AzureML) Version() int { return 1 }

// Selector routes YAML; DetectFile checks for the Azure ML schema.
func (*AzureML) Selector() detect.Selector {
	return detect.Selector{Extensions: []string{".yaml", ".yml"}, MaxSize: maxConfigSize, Need: detect.NeedContent}
}

var (
	azureMLModel    = regexp.MustCompile(`^azureml:([A-Za-z0-9][\w.\-]*)(?::\d+|@\w+)$`)
	azureMLRegistry = regexp.MustCompile(`^azureml://registries/[\w\-]+/models/([A-Za-z0-9][\w.\-]*)(?:/|$)`)
)

// azureMLModelRef reads a model name out of a reference. The short form also
// names environments and data, so isModel must say the field holds a model.
func azureMLModelRef(ref string, isModel bool) string {
	if m := azureMLRegistry.FindStringSubmatch(ref); m != nil {
		return m[1]
	}
	if m := azureMLModel.FindStringSubmatch(ref); m != nil && isModel {
		return m[1]
	}
	return ""
}

// DetectFile claims the service and every model the file refers to.
func (*AzureML) DetectFile(_ context.Context, f *detect.File) ([]detect.Finding, error) {
	content, err := f.Content()
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(content, []byte("azuremlschemas")) {
		return nil, nil
	}
	var c collector
	walkMappings(content, func(m *yaml.Node) {
		if s := field(m, "$schema"); s != nil && strings.Contains(s.Value, "azuremlschemas") {
			c.service(azureML, s.Line)
			if path.Base(s.Value) == "model.schema.json" {
				if name := field(m, "name"); name != nil {
					c.named(airom.KindRegistryModel, literal(name), azureML.provider, name.Line)
				}
			}
		}
		// An input or output typed as a model holds its reference in path.
		typed := strings.HasSuffix(literal(field(m, "type")), "_model")
		for i := 0; i+1 < len(m.Content); i += 2 {
			key, v := m.Content[i].Value, m.Content[i+1]
			if name := azureMLModelRef(literal(v), key == "model" || typed && key == "path"); name != "" {
				c.named(airom.KindRegistryModel, name, azureML.provider, v.Line)
			}
		}
	})
	return c.out, nil
}

// ── MLflow MLmodel ──────────────────────────────────────────────────────────

// MLmodel detects a model saved by MLflow: a directory described by a file
// named MLmodel.
type MLmodel struct{}

// NewMLmodel constructs the MLmodel detector.
func NewMLmodel() *MLmodel { return &MLmodel{} }

// ID is the stable detector identity (SARIF ruleId).
func (*MLmodel) ID() string { return "cloud/mlmodel" }

// Version participates in cache keys; bump on any behavior change.
func (*MLmodel) Version() int { return 1 }

// Selector routes files named MLmodel.
func (*MLmodel) Selector() detect.Selector {
	return detect.Selector{Basenames: []string{"MLmodel"}, MaxSize: maxConfigSize, Need: detect.NeedContent}
}

// DetectFile claims the saved model under its directory's path.
func (*MLmodel) DetectFile(_ context.Context, f *detect.File) ([]detect.Finding, error) {
	content, err := f.Content()
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if yaml.Unmarshal(content, &doc) != nil || len(doc.Content) == 0 {
		return nil, nil // some other file that happens to be called MLmodel
	}
	flavors := field(doc.Content[0], "flavors")
	if flavors == nil || flavors.Kind != yaml.MappingNode {
		return nil, nil
	}
	name := path.Dir(f.Ref().Path)
	if name == "." {
		name = "MLmodel"
	}
	return []detect.Finding{{
		Claim: detect.ComponentClaim{
			Kind:     airom.KindLocalModelFile,
			Name:     name,
			Provider: "local",
			Model:    &detect.ModelClaim{Format: "mlflow"},
		},
		Occurrence: airom.Occurrence{
			Location:   airom.Location{Line: flavors.Line},
			Method:     airom.MethodConfig,
			Confidence: confService,
		},
	}}, nil
}
