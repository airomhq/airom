"""Hugging Face transformers usage fixture — positive and negative cases."""
from transformers import AutoModelForCausalLM, pipeline
from sklearn.pipeline import Pipeline
from huggingface_hub import hf_hub_download, snapshot_download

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


# Negative cases below.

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
