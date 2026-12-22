"""Azure AI services fixture — positive and negative cases."""
# airom: azure-ai/import
from azure.ai.textanalytics import TextAnalyticsClient
# airom: azure-ai/import
from azure.cognitiveservices.vision.computervision import ComputerVisionClient

# airom-ok: azure-ai/import
from azure.storage.blob import BlobServiceClient
# airom-ok: azure-ai/import
from azure.ai.ml import MLClient
