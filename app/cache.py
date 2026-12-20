from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse


class TTLCache:
    def __init__(self) -> None:
        self._data: dict[str, tuple[float, Any]] = {}
        self._inflight: dict[str, asyncio.Task[Any]] = {}
        self._guard = asyncio.Lock()

    def get(self, key: str) -> Any | None:
        entry = self._data.get(key)
        if not entry:
            return None
        expires_at, value = entry
        if expires_at < time.time():
            self._data.pop(key, None)
            return None
        return value

    def set(self, key: str, value: Any, ttl: float) -> None:
        self._data[key] = (time.time() + ttl, value)

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def sweep(self) -> None:
        now = time.time()
        expired = [k for k, (exp, _) in self._data.items() if exp < now]
        for k in expired:
            self._data.pop(k, None)

    async def get_or_compute(
        self, key: str, ttl: float, factory: Callable[[], Awaitable[Any]]
    ) -> tuple[Any, bool]:
        cached = self.get(key)
        if cached is not None:
            return cached, True

        async with self._guard:
            cached = self.get(key)
            if cached is not None:
                return cached, True

            task = self._inflight.get(key)
            if task is None:
                task = asyncio.create_task(factory())
                self._inflight[key] = task

        try:
            value = await task
            self.set(key, value, ttl)
            self.sweep()
            return value, False
        finally:
            async with self._guard:
                if self._inflight.get(key) is task:
                    self._inflight.pop(key, None)


def source_cache_key(source_url: str) -> str:
    parsed = urlparse(source_url)
    slug = parsed.path.strip("/").split("/")[-1] or "link"
    digest = hashlib.sha1(source_url.encode()).hexdigest()[:10]
    return f"dl:{slug}:{digest}"
