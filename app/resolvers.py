from __future__ import annotations

import asyncio
import base64
import logging
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException

from app.config import settings
from app.crypto import (
    aes_decrypt,
    extract_hex_blobs,
    extract_key_candidates,
    make_probe,
    pb_first_field,
    split_extras,
    unmangle,
)

log = logging.getLogger("cinesubz.resolvers")
_BROWSER_SEM = asyncio.Semaphore(max(1, settings.browser_concurrency))


class ResolverKeys:
    def __init__(self, hmac_key: str, aes_key: str) -> None:
        self.hmac = hmac_key
        self.aes = aes_key
        self.lock = asyncio.Lock()

    def snapshot(self) -> dict[str, str]:
        return {"hmac": self.hmac, "aes": self.aes}


async def resolve_via_http(
    client: httpx.AsyncClient,
    base_url: str,
    drive_url: str,
    keys: ResolverKeys,
) -> dict[str, Any]:
    resp = await client.get(drive_url, headers={"Referer": base_url + "/"})
    if resp.status_code != 200:
        raise HTTPException(502, f"drive page fetch failed ({resp.status_code})")

    body = resp.text
    blobs = extract_hex_blobs(body)
    if not blobs:
        raise HTTPException(502, "no download payloads on drive page")

    parsed = urlparse(drive_url)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else base_url
    headers = {
        "Content-Type": "text/plain",
        "Referer": drive_url,
        "Origin": origin,
    }

    candidates = extract_key_candidates(body)
    hmac_keys = list(dict.fromkeys([keys.hmac, *candidates]))
    aes_keys = list(dict.fromkeys([keys.aes, *candidates]))

    async with keys.lock:
        good_hmac: str | None = None
        first_response: httpx.Response | None = None

        for hk in hmac_keys:
            r = await client.post(
                drive_url,
                content=bytes.fromhex(blobs[0]),
                headers={**headers, "X-CS-T": make_probe(hk)},
            )
            if r.status_code == 401:
                raise HTTPException(401, "page token expired - retry")
            if r.status_code == 403:
                try:
                    err = r.json()
                except Exception:
                    err = {}
                if err.get("e") == "list":
                    raise HTTPException(403, "network blocked by origin")
                if err.get("e") == "rate":
                    retry_after = min(int(err.get("retryAfter", 10)), 15)
                    raise HTTPException(429, f"rate limited; retry after {retry_after}s")
                continue
            if r.status_code == 200:
                good_hmac = hk
                first_response = r
                break

        if not good_hmac or first_response is None:
            raise HTTPException(502, "no valid X-CS-T key found")
        keys.hmac = good_hmac

    for idx, blob in enumerate(blobs):
        r = first_response if idx == 0 else await client.post(
            drive_url,
            content=bytes.fromhex(blob),
            headers={**headers, "X-CS-T": make_probe(keys.hmac)},
        )
        if r.status_code != 200:
            continue
        try:
            inner = unmangle(pb_first_field(r.content).decode())
        except Exception:
            continue

        for ak in aes_keys:
            try:
                url = base64.b64decode(aes_decrypt(inner, ak)).decode()
            except Exception:
                continue
            if url.startswith("http"):
                async with keys.lock:
                    keys.aes = ak
                return split_extras(url)

    raise HTTPException(502, "could not decode a direct link")


def _browser_sync(drive_url: str, user_agent: str) -> dict[str, Any]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"],
        )
        ctx = browser.new_context(
            user_agent=user_agent,
            viewport={"width": 1366, "height": 900},
            locale="en-US",
        )
        ctx.add_init_script(
            "Object.defineProperty(navigator,'webdriver',{get:()=>undefined});"
            "window.__o=[];const _o=window.open;"
            "window.open=function(u,t,f){window.__o.push(u);return _o.call(window,u,t,f)};"
        )
        page = ctx.new_page()
        urls: list[str] = []
        try:
            page.goto(drive_url, wait_until="domcontentloaded", timeout=45000)
            page.wait_for_selector("button.direct-download", timeout=20000)
            page.click("button.direct-download", timeout=15000)
            page.wait_for_timeout(3500)
            urls = page.evaluate("window.__o") or []
        finally:
            ctx.close()
            browser.close()

    if not urls:
        raise HTTPException(502, "browser fallback got no link")
    return split_extras(urls[-1])


async def resolve_via_browser(drive_url: str, user_agent: str) -> dict[str, Any]:
    async with _BROWSER_SEM:
        return await asyncio.to_thread(_browser_sync, drive_url, user_agent)
