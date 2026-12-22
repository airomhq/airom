"""Vertex AI serving fixture — positive and negative cases."""
from google.cloud import aiplatform  # airom: vertex/import
import vertexai  # airom: vertex/import

# airom: vertex/endpoint
ep = aiplatform.Endpoint("projects/p/locations/us/endpoints/123")

# airom-ok: vertex/import
note = "vertexai hosts the model"

# airom-ok: vertex/endpoint
doc = "aiplatform.Endpoint wraps a deployment"

# airom: vertex/model-resource
registered = aiplatform.Model("projects/p/locations/us-central1/models/tabular-churn")
# airom: vertex/model-upload
aiplatform.Model.upload(display_name="demand-forecast", artifact_uri="gs://b/m")

# Google's published models are not registry entries.
# airom-ok: vertex/model-resource
gemini = "projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro"

# airom-ok: vertex/model-upload
storage.Model.upload(display_name="not-vertex")
