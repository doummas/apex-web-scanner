"""Environment-based, validated configuration."""
from __future__ import annotations
import os
from pathlib import Path
from pydantic import BaseModel, Field, field_validator


class Settings(BaseModel):
    database_url: str = Field(default="sqlite:///./apex.db")
    data_dir: Path = Field(default=Path("./apex_data"))
    log_level: str = "INFO"
    user_agent: str = "APEX-Assessment/0.3 (authorized security assessment)"
    default_rps: float = 5.0
    default_max_requests_per_target: int = 2000
    request_timeout: float = 10.0
    nvd_api_key: str | None = None
    wpscan_api_token: str | None = None
    github_token: str | None = None
    intel_offline: bool = False
    local_advisory_file: Path | None = None

    @field_validator("request_timeout")
    @classmethod
    def _timeout(cls, v: float) -> float:
        if not isinstance(v, (int, float)) or isinstance(v, bool) or not v > 0:
            raise ValueError("request_timeout must be a positive number")
        return v

    @field_validator("log_level")
    @classmethod
    def _lvl(cls, v: str) -> str:
        v = v.upper()
        if v not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise ValueError("log_level must be DEBUG/INFO/WARNING/ERROR")
        return v

    @field_validator("default_rps")
    @classmethod
    def _rps(cls, v: float) -> float:
        if not 0 < v <= 50:
            raise ValueError("default_rps must be in (0, 50]; APEX does not do high-volume scanning")
        return v

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        kw: dict = {}
        mapping = {
            "APEX_DATABASE_URL": "database_url", "APEX_DATA_DIR": "data_dir",
            "APEX_LOG_LEVEL": "log_level", "APEX_DEFAULT_RPS": "default_rps", "APEX_REQUEST_TIMEOUT": "request_timeout",
            "APEX_NVD_API_KEY": "nvd_api_key", "APEX_WPSCAN_API_TOKEN": "wpscan_api_token",
            "APEX_GITHUB_TOKEN": "github_token", "APEX_INTEL_OFFLINE": "intel_offline",
            "APEX_LOCAL_ADVISORY_FILE": "local_advisory_file",
        }
        for env, field in mapping.items():
            if e(env) not in (None, ""):
                kw[field] = e(env)
        return cls(**kw)


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings.from_env()
    return _settings


def reset_settings(s: Settings | None = None) -> None:
    global _settings
    _settings = s
