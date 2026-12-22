"""Azure ML serving fixture — positive and negative cases."""
from azure.ai.ml import MLClient  # airom: azureml/import
import azureml.core  # airom: azureml/import

# airom: azureml/mlclient
ml_client = MLClient(credential, sub_id, rg, ws)

# airom-ok: azureml/import
note = "azureml workspace overview"

# airom-ok: azureml/mlclient
doc = "MLClient manages online endpoints"

# airom: azureml/model-reference
MODEL = "azureml:churn-model:3"
# airom: azureml/model-reference
BASE = "azureml://registries/azureml-meta/models/Llama-3-8B/versions/2"
# airom: azureml/models-get
credit = ml_client.models.get(name="credit-model", version="4")

# The same short form names environments and data.
# airom-ok: azureml/model-reference
environment = "azureml:sklearn-env:5"

# airom-ok: azureml/models-get
other = client.models.get("gpt-4o")
