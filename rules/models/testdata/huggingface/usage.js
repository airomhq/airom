import { pipeline } from "@huggingface/transformers";

// airom: huggingface/pipeline-positional
const extractor = await pipeline("feature-extraction", "Xenova/all-MiniLM-L6-v2");

const ASR_MODEL = "Xenova/whisper-tiny.en";
// airom: huggingface/model-variable
const transcriber = await pipeline("automatic-speech-recognition", ASR_MODEL);

// airom-ok: huggingface/pipeline-positional
const defaulted = await pipeline("sentiment-analysis");
