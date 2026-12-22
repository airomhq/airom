"""AWS managed AI services fixture — positive and negative cases."""
import boto3

# airom: aws-ai/boto3-client
rek = boto3.client("rekognition")
# airom: aws-ai/boto3-client
tex = session.client(service_name="textract", region_name="us-east-1")

# airom-ok: aws-ai/boto3-client
s3 = boto3.client("s3")

# airom-ok: aws-ai/boto3-client
note = "translate"
