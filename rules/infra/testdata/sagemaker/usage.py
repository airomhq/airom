"""SageMaker serving fixture — positive and negative cases."""
import sagemaker  # airom: sagemaker/import
import boto3

# airom: sagemaker/runtime
rt = boto3.client("sagemaker-runtime")
resp = rt.invoke_endpoint(EndpointName="my-ep", Body=payload)  # airom: sagemaker/runtime

# airom-ok: sagemaker/import
note = "sagemaker hosts the endpoint"

# airom-ok: sagemaker/runtime
doc = "call invoke endpoint on the runtime"

# airom: sagemaker/endpoint-name
rt.invoke_endpoint(EndpointName="fraud-endpoint", Body=payload)

ENDPOINT = "churn-endpoint"
# airom: sagemaker/endpoint-name-variable
rt.invoke_endpoint(Body=payload, EndpointName=ENDPOINT)

# airom: sagemaker/model-name
js = JumpStartModel(model_id="meta-textgeneration-llama-3-8b")
# airom: sagemaker/model-name
PACKAGE = "arn:aws:sagemaker:us-east-1:123456789012:model-package/pricing/3"
# airom: sagemaker/model-name
sm.create_model(ModelName="pricing-model", ExecutionRoleArn=role)

# Comprehend endpoints use the same argument name.
# airom-ok: sagemaker/endpoint-name
comprehend.create_endpoint(EndpointName="doc-classifier")

# airom-ok: sagemaker/endpoint-name-variable
rt.invoke_endpoint(EndpointName=os.environ["ENDPOINT"], Body=payload)

# pydantic's create_model is unrelated.
# airom-ok: sagemaker/model-name
Row = pydantic.create_model("Row", ModelName=(str, ...))
