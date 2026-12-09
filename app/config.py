"""Runtime configuration.

All values come from the environment (see .env.example). Nothing here reads a
target, a credential or a scanner path from user input.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    database_url: str = "postgresql+psycopg://starscan:starscan@localhost:5432/starscan"
    redis_url: str = "redis://localhost:6379/0"
    queue_name: str = "starscan"

    # Every mutating request must carry this token. An empty value disables the
    # whole write surface rather than quietly allowing anonymous writes: this is
    # a security product and the audit log has to name an actor.
    operator_api_token: str = ""

    # Target verification (design doc 4.1).
    verification_ttl_days: int = 90
    verify_http_timeout_seconds: float = 10.0

    # Manual route for IP/CIDR targets: the authoriser's Ed25519 *public* key.
    # Empty closes the route rather than accepting an unchecked signature, and
    # the private key is never configured here - producing an approval must
    # require a secret this deployment does not hold.
    authorisation_public_key: str = ""

    # Hard default applied to every engagement unless explicitly raised.
    default_max_requests_per_second: int = 2

    # The ceiling is enforced for the whole engagement, not for each job. No more
    # than this many scanner processes run for one engagement at a time, and each
    # process gets ceiling // this as its own --max-rate. The cap is clamped to
    # the engagement's ceiling, so more processes than requests/second is never
    # allowed.
    max_concurrent_scans_per_engagement: int = 2

    # Scanner binaries (Phase 2). A bare name is looked up on PATH; a path is
    # used as given, which is how the container image pins testssl.sh.
    nmap_binary: str = "nmap"
    testssl_binary: str = "testssl.sh"
    # Budget for one scanner process. Also bounds the tool's own host timeout.
    scanner_timeout_seconds: int = 900
    scanner_max_output_bytes: int = 8_000_000

    # Self-hosted OAST only. The public interactsh servers leak client hostnames
    # and callback tokens to a third party (design doc 4.5), so no public
    # default is offered here.
    interactsh_server: str = ""

    # "redis" is the supported deployment: web tier enqueues, worker executes.
    # "inline" runs each job in a background thread of the API process. It is
    # for single-node installs and CI where Redis is not available; it loses the
    # queue's durability and at-most-once semantics, so the README says so.
    execution_mode: str = "redis"

    log_level: str = "INFO"

    @property
    def scanner_binaries(self) -> dict[str, str]:
        return {"nmap": self.nmap_binary, "testssl": self.testssl_binary}

    @property
    def writes_enabled(self) -> bool:
        return bool(self.operator_api_token)


@lru_cache
def get_settings() -> Settings:
    return Settings()
