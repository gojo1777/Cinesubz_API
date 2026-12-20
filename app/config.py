from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    base_url: str = os.getenv("CINESUBZ_BASE_URL", "https://cinesubz.net").rstrip("/")
    user_agent: str = os.getenv(
        "CINESUBZ_USER_AGENT",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    )
    default_hmac_key: str = os.getenv("CINESUBZ_HMAC_KEY", "9VZpSzA")
    default_aes_key: str = os.getenv("CINESUBZ_AES_KEY", "7kcvRxIJpbCiXOKhp3jOxQDWtr")
    direct_ttl: int = int(os.getenv("CINESUBZ_DIRECT_TTL", str(11 * 3600)))
    browser_concurrency: int = int(os.getenv("CINESUBZ_BROWSER_CONCURRENCY", "1"))


settings = Settings()
