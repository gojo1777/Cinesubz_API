from __future__ import annotations

import asyncio
import logging
import re
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Query

from app.cache import TTLCache, source_cache_key
from app.config import settings
from app.resolvers import ResolverKeys, resolve_via_browser, resolve_via_http
from app.scraper import (
    normalize_search_query,
    parse_cards,
    parse_movie_details,
    parse_search_payload,
    rewrite_drive_url,
)

log = logging.getLogger("cinesubz")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

cache = TTLCache()
keys = ResolverKeys(settings.default_hmac_key, settings.default_aes_key)
_client: httpx.AsyncClient | None = None
_ALLOWED_DRIVE_HOSTS = ("csplayer2.space",)


def _is_allowed_drive_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host == "drive3.csplayer2.space" or any(
        host.endswith("." + h) for h in _ALLOWED_DRIVE_HOSTS
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _client
    _client = httpx.AsyncClient(
        timeout=30.0,
        follow_redirects=True,
        headers={"User-Agent": settings.user_agent, "Accept-Language": "en-US,en;q=0.9"},
    )
    yield
    await _client.aclose()


app = FastAPI(title="CineSubz API", version="1.4", lifespan=lifespan)


def http() -> httpx.AsyncClient:
    assert _client is not None
    return _client


async def get_text(url: str, referer: str | None = None, tries: int = 3) -> str:
    headers = {"Referer": referer} if referer else {}
    last_status = ""
    for i in range(tries):
        resp = await http().get(url, headers=headers)
        if resp.status_code == 200:
            return resp.text
        last_status = str(resp.status_code)
        if resp.status_code in (429, 502, 503, 504):
            await asyncio.sleep(1.5 * (i + 1))
            continue
        break
    raise HTTPException(502, f"fetch failed ({last_status}): {url}")


async def get_nonce() -> str:
    cached = cache.get("nonce")
    if cached:
        return cached
    page = await get_text(settings.base_url + "/")
    match = re.search(r'"nonce":"([A-Za-z0-9]{6,20})"', page)
    if not match:
        raise HTTPException(502, "could not obtain nonce")
    nonce = match.group(1)
    cache.set("nonce", nonce, 600)
    return nonce


@app.get("/")
async def root():
    return {
        "ok": True,
        "endpoints": ["/health", "/latest", "/search", "/movie", "/download", "/docs"],
    }


@app.get("/health")
async def health():
    return {"ok": True, "keys": keys.snapshot()}


@app.get("/search")
async def search(q: str = Query(..., min_length=2), page: int = 1):
    queries = normalize_search_query(q)
    last_error = "no results"

    for candidate_q in queries:
        nonce = await get_nonce()
        resp = await http().get(
            f"{settings.base_url}/wp-json/zetaflix/search/",
            params={"keyword": candidate_q, "nonce": nonce},
        )
        if resp.status_code == 403:
            cache.delete("nonce")
            nonce = await get_nonce()
            resp = await http().get(
                f"{settings.base_url}/wp-json/zetaflix/search/",
                params={"keyword": candidate_q, "nonce": nonce},
            )

        if resp.status_code != 200:
            last_error = f"search failed ({resp.status_code})"
            continue

        try:
            data = resp.json()
        except ValueError:
            last_error = "invalid json from search endpoint"
            continue

        if isinstance(data, dict) and data.get("error"):
            cache.delete("nonce")
            last_error = str(data["error"])
            continue

        items = parse_search_payload(data, q)
        if items:
            return {
                "query": q,
                "matched_query": candidate_q,
                "page": page,
                "count": len(items),
                "results": items,
            }

    if last_error.startswith("search failed"):
        raise HTTPException(502, last_error)
    return {
        "query": q,
        "matched_query": queries[-1],
        "page": page,
        "count": 0,
        "results": [],
    }


@app.get("/latest")
async def latest(page: int = Query(1, ge=1, le=500)):
    url = f"{settings.base_url}/movies/" if page == 1 else f"{settings.base_url}/movies/page/{page}/"
    body = await get_text(url)
    return {"page": page, "results": parse_cards(body)}


@app.get("/movie")
async def movie(url: str):
    if not url.startswith(settings.base_url + "/"):
        raise HTTPException(400, "url must be a cinesubz.net movie url")
    body = await get_text(url)
    return parse_movie_details(settings.base_url, url, body)


async def zt_to_drive(zt_url: str) -> str:
    body = await get_text(zt_url)
    match = re.search(r'id="link"[^>]*href="([^"]+)"', body)
    if not match:
        raise HTTPException(502, "no link on zt page (page layout changed?)")
    return rewrite_drive_url(match.group(1), body)


@app.get("/download")
async def download(
    zt: str | None = None,
    drive: str | None = None,
    movie: str | None = None,
    quality: str | None = None,
    strategy: str = Query("auto", pattern="^(auto|http|browser)$"),
):
    if not any((zt, drive, movie)):
        raise HTTPException(
            400,
            "give ?zt=<zt-links url>, ?drive=<drive url>, or ?movie=<movie url>&quality=1080p",
        )

    resolved_zt: str | None = None
    direct_drive: str | None = None
    fallback_telegram: list[str] = []

    if zt:
        if not zt.startswith(settings.base_url + "/zt-links/"):
            raise HTTPException(400, "zt must be a cinesubz.net/zt-links/ url")
        resolved_zt = zt
    elif drive:
        if not _is_allowed_drive_url(drive):
            raise HTTPException(400, "drive must be a valid csplayer2.space url")
        direct_drive = drive
    else:
        assert movie is not None
        if not movie.startswith(settings.base_url + "/"):
            raise HTTPException(400, "movie must be a cinesubz.net url")
        body = await get_text(movie)
        details = parse_movie_details(settings.base_url, movie, body)
        fallback_telegram = details.get("telegram_links") or []

        wanted = (quality or "").strip().lower()
        hit = next(
            (
                item["zt"]
                for item in details["links"]
                if wanted
                and (
                    wanted == (item.get("quality") or "").lower()
                    or wanted in item["label"].lower()
                )
            ),
            None,
        )
        if not hit and details["links"]:
            hit = details["links"][0]["zt"]
        if not hit:
            if fallback_telegram:
                return {
                    "kind": "telegram",
                    "url": fallback_telegram[0],
                    "telegram_links": fallback_telegram,
                    "cached": False,
                }
            raise HTTPException(404, "no download links found on that movie page")
        resolved_zt = hit

    cache_target = resolved_zt or direct_drive
    assert cache_target is not None
    cache_key = source_cache_key(cache_target)

    async def compute_download() -> dict[str, Any]:
        if direct_drive:
            drive_url = direct_drive
        else:
            assert resolved_zt is not None
            drive_url = await zt_to_drive(resolved_zt)

        if drive_url.startswith("https://t.me/") or "telegram" in drive_url:
            return {"kind": "telegram", "url": drive_url}

        order = {"http": ["http"], "browser": ["browser"], "auto": ["http", "browser"]}[strategy]
        errors: list[str] = []

        for mode in order:
            try:
                if mode == "http":
                    resolved = await resolve_via_http(http(), settings.base_url, drive_url, keys)
                else:
                    resolved = await resolve_via_browser(drive_url, settings.user_agent)
                return {
                    **resolved,
                    "kind": "direct",
                    "via": mode,
                    "expires_in": settings.direct_ttl,
                    "source_page": drive_url,
                }
            except HTTPException as exc:
                errors.append(f"{mode}: {exc.detail}")
                log.warning("strategy %s failed for %s -> %s", mode, drive_url, exc.detail)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{mode}: {type(exc).__name__}: {exc}")
                log.exception("strategy %s crashed", mode)

        if fallback_telegram:
            return {
                "kind": "telegram",
                "url": fallback_telegram[0],
                "telegram_links": fallback_telegram,
                "errors": errors,
            }
        raise HTTPException(502, {"errors": errors})

    result, was_cached = await cache.get_or_compute(cache_key, settings.direct_ttl, compute_download)
    return {**result, "cached": was_cached}
