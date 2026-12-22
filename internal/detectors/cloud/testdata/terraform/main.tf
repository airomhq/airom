resource "aws_sagemaker_model" "pricing" {
  name = "pricing-model"
  primary_container {
    environment = {
      HF_MODEL_ID = "mistralai/Mistral-7B-Instruct-v0.3"
      name        = "not-the-model-name"
    }
  }
}

resource "aws_sagemaker_endpoint" "fraud" { name = "fraud-endpoint" }

resource "aws_sagemaker_endpoint" "dynamic" {
  name = "${var.env}-endpoint" # built at plan time: not claimed
}

resource "aws_bedrockagent_agent" "support" {
  agent_name       = "support"
  foundation_model = "anthropic.claude-3-5-sonnet-20240620-v1:0"
  instruction      = <<EOT
} braces here { are prose
foundation_model = "amazon.titan-text-express-v1"
EOT
}

data "aws_bedrock_foundation_model" "haiku" {
  model_id = "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"
}

resource "azurerm_cognitive_account" "openai" {
  name = "acme"
  kind = "OpenAI"
}

resource "azurerm_cognitive_deployment" "chat" {
  name = "prod-chat"
  model {
    format = "OpenAI"
    name   = "gpt-4o"
  }
}

resource "google_vertex_ai_endpoint" "ranker" {
  name         = "1234567890"
  display_name = "ranker"
}

resource "databricks_mlflow_model" "churn" { name = "churn-model" }

/* resource "aws_sagemaker_model" "old" {
  name = "retired-model"
} */
# resource "aws_kendra_index" "docs" { name = "docs" }

resource "aws_s3_bucket" "weights" { bucket = "weights" }
