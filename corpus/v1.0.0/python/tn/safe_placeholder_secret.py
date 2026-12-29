from dataclasses import dataclass


@dataclass
class ClientConfig:
    api_key: str = ""
    endpoint: str = "https://api.ouroboros-sentinel.dev"
