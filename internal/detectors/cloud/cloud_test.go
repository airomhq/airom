package cloud

import (
	"testing"

	"github.com/airomhq/airom/pkg/airom/detectortest"
)

func TestTerraform(t *testing.T) {
	detectortest.Run(t, NewTerraform(), detectortest.Fixtures{Dir: "testdata/terraform"})
}

func TestCloudFormation(t *testing.T) {
	detectortest.Run(t, NewCFNTemplate(), detectortest.Fixtures{Dir: "testdata/cloudformation"})
}

func TestAzureML(t *testing.T) {
	detectortest.Run(t, NewAzureML(), detectortest.Fixtures{Dir: "testdata/azureml"})
}

func TestMLmodel(t *testing.T) {
	detectortest.Run(t, NewMLmodel(), detectortest.Fixtures{Dir: "testdata/mlmodel"})
}

func TestBedrockModelShape(t *testing.T) {
	for val, want := range map[string]string{
		"anthropic.claude-3-haiku-20240307-v1:0":                           "anthropic.claude-3-haiku-20240307-v1:0",
		"us.meta.llama3-1-70b-instruct-v1:0":                               "us.meta.llama3-1-70b-instruct-v1:0",
		"arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-pro-v1:0": "amazon.nova-pro-v1:0",
		"${var.model}":         "",
		"amazon.com":           "",
		"arn:aws:s3:::weights": "",
		"support-agent":        "",
	} {
		got := ""
		if m := bedrockModel.FindStringSubmatch(val); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q → %q, want %q", val, got, want)
		}
	}
}
