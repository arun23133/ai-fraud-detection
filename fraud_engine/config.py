import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8766
    data_path: str = "data/fraud.json"
    max_body_bytes: int = 262144
    review_threshold: int = 40
    block_threshold: int = 75

    def __post_init__(self):
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(self.port, bool) or not isinstance(self.port, int) \
                or not 0 <= self.port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        if not isinstance(self.data_path, str) or not self.data_path.strip():
            raise ValueError("data_path must be a non-empty string")
        if self.max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        for name in ("review_threshold", "block_threshold"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not 0 <= value <= 100:
                raise ValueError(f"{name} must be an integer between 0 and 100")
        if self.review_threshold >= self.block_threshold:
            raise ValueError("review_threshold must be below block_threshold")

    @classmethod
    def from_env(cls):
        def env_int(name, default):
            raw = os.getenv(name)
            if raw is None:
                return default
            try:
                return int(raw)
            except ValueError as exc:
                raise ValueError(f"{name} must be an integer, got {raw!r}") from exc

        return cls(
            host=os.getenv("FRAUD_HOST", "127.0.0.1"),
            port=env_int("FRAUD_PORT", 8766),
            data_path=os.getenv("FRAUD_DATA", "data/fraud.json"),
            review_threshold=env_int("FRAUD_REVIEW_THRESHOLD", 40),
            block_threshold=env_int("FRAUD_BLOCK_THRESHOLD", 75),
        )
