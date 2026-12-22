package cloud

import (
	"context"
	"testing"

	"github.com/airomhq/airom/pkg/airom/detect"
)

// FuzzDetectors holds the config detectors to the engine's contract: any
// bytes in, no panic, and every location inside the file.
func FuzzDetectors(f *testing.F) {
	for _, s := range []string{
		"resource \"aws_sagemaker_endpoint\" \"e\" { name = \"x\" }\n",
		"resource \"azurerm_cognitive_deployment\" \"d\" {\n model {\n name = \"gpt-4o\"\n }\n}\n",
		"resource \"aws_bedrock_x\" \"y\" { a = \"\\\"}\" } } {",
		"resource \"aws_bedrock_x\" \"y\" {\n z = <<EOT\n}\n",
		"Resources:\n  E:\n    Type: AWS::SageMaker::Endpoint\n    Properties: {EndpointName: x}\n",
		"a: &a [*a]\nType: AWS::Bedrock::Agent\nProperties: !Ref x\n",
		"$schema: azuremlschemas/model.schema.json\nname: m\nmodel: azureml:x:1\n",
		"flavors: {sklearn: {}}\n",
		"", "{", "/*",
	} {
		f.Add([]byte(s))
	}
	dets := []detect.FileDetector{NewTerraform(), NewCFNTemplate(), NewAzureML(), NewMLmodel()}
	f.Fuzz(func(t *testing.T, data []byte) {
		lines := 1
		for _, b := range data {
			if b == '\n' {
				lines++
			}
		}
		for _, d := range dets {
			file := detect.NewFile(
				detect.FileRef{Path: "m/MLmodel", Size: int64(len(data))},
				data[:min(len(data), 32*1024)],
				detect.FileProviders{
					Content: func() ([]byte, bool, error) { return data, false, nil },
				},
			)
			got, err := d.DetectFile(context.Background(), file)
			if err != nil {
				t.Fatalf("%T: %v", d, err)
			}
			for _, fd := range got {
				if l := fd.Occurrence.Location.Line; l < 0 || l > lines {
					t.Fatalf("%T: line %d of %d", d, l, lines)
				}
				if fd.Claim.Name == "" {
					t.Fatalf("%T: empty name", d)
				}
			}
		}
	})
}
