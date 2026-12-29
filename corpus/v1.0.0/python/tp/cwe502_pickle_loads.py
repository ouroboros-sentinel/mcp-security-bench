import base64
import pickle


def load_agent_state(blob_b64: str) -> object:
    raw = base64.b64decode(blob_b64)
    return pickle.loads(raw)
