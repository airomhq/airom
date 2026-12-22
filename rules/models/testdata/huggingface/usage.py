"""Hugging Face transformers usage fixture — positive and negative cases."""
from transformers import AutoModelForCausalLM, pipeline
from sklearn.pipeline import Pipeline
from huggingface_hub import InferenceClient, hf_hub_download, snapshot_download

# airom: huggingface/from-pretrained
model = AutoModelForCausalLM.from_pretrained("meta-llama/Meta-Llama-3-8B-Instruct")

# airom: huggingface/pipeline
# airom: huggingface/pipeline-model
generator = pipeline("text-generation", model="distilgpt2")

# The model= argument is what the pipeline actually runs. Crediting only
# `transformers` here dropped it.
# airom: huggingface/pipeline-model
ner = pipeline("ner", model="dslim/bert-base-NER")

# Single-segment hub ids predate the org/name convention and are still common.
# airom: huggingface/from-pretrained-bare
tok = AutoModelForCausalLM.from_pretrained("bert-base-uncased")

# A model pulled through the hub helpers is as present as one loaded by
# from_pretrained; it just arrives through a different door.
# airom: huggingface/hub-download
weights = hf_hub_download(repo_id="TheBloke/Mistral-7B-Instruct-v0.2-GGUF", filename="m.Q4_K_M.gguf")

# airom: huggingface/hub-download
snap = snapshot_download(repo_id="meta-llama/Llama-2-7b-hf")

# airom: huggingface/hub-url
WEIGHTS = "https://huggingface.co/bert-base-uncased/resolve/main/pytorch_model.bin"

# repo_id is also the first positional argument.
# airom: huggingface/hub-download
snap_positional = snapshot_download("Qwen/Qwen2.5-7B-Instruct")

# airom: huggingface/pipeline-positional
embedder = pipeline("feature-extraction", "intfloat/e5-base-v2")

# airom: huggingface/inference-client-model
client = InferenceClient(model="HuggingFaceH4/zephyr-7b-beta")

# Model ids are usually kept in a constant.
MODEL_ID = "google/gemma-2-9b-it"
# airom: huggingface/model-variable
gemma = AutoModelForCausalLM.from_pretrained(MODEL_ID, device_map="auto")
# airom: huggingface/model-variable
gemma_pipe = pipeline("text-generation", model=MODEL_ID)
# airom: huggingface/model-variable
gemma_files = snapshot_download(MODEL_ID)


# Negative cases below.

# The same helpers fetch datasets, and only repo_type says so.
# airom-ok: huggingface/hub-download
corpus = snapshot_download("allenai/c4", repo_type="dataset")
CORPUS = "allenai/dolma"
# airom-ok: huggingface/model-variable
corpus_var = snapshot_download(repo_id=CORPUS, repo_type="dataset")

# A variable holding a path is not a hub id.
CHECKPOINT = "./checkpoints/run7"
# airom-ok: huggingface/model-variable
resumed = AutoModelForCausalLM.from_pretrained(CHECKPOINT)

# Two different values: which one is loaded is unknowable from the text.
CHOICE = "org/small-model"
CHOICE = "org/large-model"
# airom-ok: huggingface/model-variable
either = AutoModelForCausalLM.from_pretrained(CHOICE)

# An endpoint URL is not a model id.
# airom-ok: huggingface/inference-client-model
endpoint = InferenceClient("https://abc.endpoints.huggingface.cloud")

# Without a slash the second string is not self-evidently a model.
# airom-ok: huggingface/pipeline-positional
steps = pipeline("extract", "load")

# airom-ok: huggingface/from-pretrained
# AutoModel.from_pretrained("bigscience/bloom-560m")   (comment — never scanned)

# A local checkpoint directory is not a hub id. The character class refuses the
# leading-path forms rather than inventing one.
# airom-ok: huggingface/from-pretrained
# airom-ok: huggingface/from-pretrained-bare
local = AutoModelForCausalLM.from_pretrained("./checkpoints/run7")

# airom-ok: huggingface/pipeline
flow = Pipeline(steps=[])  # sklearn Pipeline is capitalized, keyword is lowercase

# A pipeline with no model= names a task, not a model: there is nothing to claim.
# airom-ok: huggingface/pipeline-model
default_pipe = pipeline("sentiment-analysis")

# repo_id is the argument that names a model. A filename alone does not.
# airom-ok: huggingface/hub-download
cached = hf_hub_download(filename="config.json", repo_type="dataset", revision="main")

# A dataset URL has the SAME path shape as a model URL. The weights extension
# is what tells them apart, so a .parquet must not be claimed as a model.
# airom-ok: huggingface/hub-url
DATA = "https://huggingface.co/datasets/squad/resolve/main/train.parquet"


def documented():
    """Load a checkpoint.

    The example below is documentation, not a call. Before docstrings were
    classified apart from strings, lines like this made up 42% of a scan of
    huggingface/transformers.

    >>> model = AutoModel.from_pretrained("facebook/esmfold_v1")
    """
    # airom-ok: huggingface/from-pretrained
    # airom-ok: huggingface/from-pretrained-bare
    return None


# airom: huggingface/model-id-env
hub_env = {"HF_MODEL_ID": "mistralai/Mistral-7B-Instruct-v0.3"}

# airom-ok: huggingface/model-id-env
local_env = {"HF_MODEL_ID": "/opt/ml/model"}
