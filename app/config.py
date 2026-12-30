"""Application settings loaded from environment variables or a .env file."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # GitHub
    github_token: SecretStr | None = None
    # Optional GitHub App (works for private repositories and has no paid service).
    github_app_id: str | None = None
    github_app_installation_id: int | None = None
    github_app_private_key: SecretStr | None = None
    github_app_private_key_path: str | None = None
    github_api_url: str = "https://api.github.com"
    github_timeout_seconds: float = Field(default=15.0, gt=0)
    max_changed_files: int = Field(default=100, ge=1)
    max_diff_chars: int = Field(default=500_000, ge=1)
    max_patch_chars_per_file: int = Field(default=30_000, ge=1)
    max_context_file_bytes: int = Field(default=200_000, ge=1)
    max_fetch_files: int = Field(default=40, ge=0)

    # LLM
    llm_provider: str = "auto"  # auto | ollama | openrouter | none
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5-coder:1.5b"
    ollama_timeout_seconds: float = Field(default=120.0, gt=0)
    openrouter_api_key: SecretStr | None = None
    openrouter_model: str = "openrouter/free"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_timeout_seconds: float = Field(default=90.0, gt=0)
    llm_max_files: int = Field(default=10, ge=1)
    llm_max_chars_per_file: int = Field(default=7000, ge=1)
    llm_max_findings: int = Field(default=40, ge=1)

    # Analysis
    static_rule_scan: bool = True
    run_external_tools: bool = True
    ruff_bin: str | None = None
    bandit_bin: str | None = None
    gitleaks_bin: str | None = None
    tool_timeout_seconds: float = Field(default=45.0, gt=0)
    enable_embeddings: bool = False
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    min_confidence: float = Field(default=0.5, ge=0.0, le=1.0)

    # Storage / API
    database_path: str = "data/mini_devin.db"
    rate_limit_requests: int = Field(default=10, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)

    def llm_provider_normalized(self) -> str:
        return (self.llm_provider or "auto").strip().lower()

    def github_app_configured(self) -> bool:
        has_key = bool(self.github_app_private_key or self.github_app_private_key_path)
        return bool(self.github_app_id and self.github_app_installation_id and has_key)

    def github_auth_mode(self) -> str:
        if self.github_app_configured():
            return "github_app"
        if self.github_token:
            return "token"
        return "none"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
