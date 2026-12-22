"""Google Cloud AI APIs fixture — positive and negative cases."""
# airom: gcp-ai/import
from google.cloud import vision, language_v1
# airom: gcp-ai/import
import google.cloud.speech_v2

# airom: gcp-ai/client
annotator = vision.ImageAnnotatorClient()
# airom: gcp-ai/client
language = language_v1.LanguageServiceClient()

# airom-ok: gcp-ai/import
from google.cloud import storage
# airom-ok: gcp-ai/client
bucket = storage.Client()
