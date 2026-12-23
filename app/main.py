"""
CineSubz API (v2.1) — cinesubz.lk /movie -> /zt-link -> csplayer2.space -> direct/CF link
  GET /dl?movie=<movie url>[&quality=1080p]
  GET /download?movie=... | ?zt=... | ?drive=...
  GET /debug?url=<movie/zt/drive url>
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html as htmlmod
import logging
import os
import random
import re
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from urllib.parse import urljoin, urlparse

import httpx
from Crypto.Cipher import AES
from fastapi import FastAPI, HTTPException, Query

BASE = os.getenv("CINESUBZ_BASE_URL", "https://cinesubz.lk").rstrip("/")
UA = os.getenv(
    "CINESUBZ_USER_AGENT",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)
HMAC_KEY = os.getenv("CINESUBZ_HMAC_KEY", "9VZpSzA")
AES_KEY = os.getenv("CINESUBZ_AES_KEY", "7kcvRxIJpbCiXOKhp3jOxQDWtr")
DIRECT_TTL = int(os.getenv("CINESUBZ_DIRECT_TTL", str(11 * 3600)))
BROWSER = os.getenv("ENABLE_BROWSER", "0") == "1"
ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
DEBUG_HOSTS = ("cinesubz.lk", "cinesubz.net", "csplayer2.space")
QUALITIES = ("2160p", "1080p", "720p", "480p", "360p")

log = logging.getLogger("cinesubz")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

_NAV = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,"
              "image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Upgrade-Insecure-Requests": "1",
    "sec-ch-ua": '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-dest": "document",
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "cross-site",
    "sec-fetch-user": "?1",
}
_XHR = {
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
    "sec-ch-ua": _NAV["sec-ch-ua"],
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "cross-site",
}


class TTLCache:
    def __init__(self) -> None:
        self._d: dict[str, tuple[float, Any]] = {}

    def get(self, k: str) -> Any | None:
        v = self._d.get(k)
        if not v or v[0] < time.time():
            self._d.pop(k, None)
            return None
        return v[1]

    def set(self, k: str, v: Any, ttl: float) -> None:
        self._d[k] = (time.time() + ttl, v)

    def drop(self, k: str) -> None:
        self._d.pop(k, None)

    def sweep(self) -> None:
        now = time.time()
        for k in [k for k, v in self._d.items() if v[0] < now]:
            self._d.pop(k, None)


cache = TTLCache()
_client: httpx.AsyncClient | None = None
_keys = {"hmac": HMAC_KEY, "aes": AES_KEY}
_keys_lock = asyncio.Lock()


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _client
    _client = httpx.AsyncClient(
        timeout=httpx.Timeout(30.0, connect=15.0),
        follow_redirects=True,
        http2=True,
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        headers={"User-Agent": UA},
    )
    try:
        await _client.get(BASE + "/", headers=_NAV)
    except Exception:  # noqa: BLE001
        log.warning("warmup failed")
    yield
    await _client.aclose()


app = FastAPI(title="CineSubz API", version="2.1", lifespan=lifespan)


def http() -> httpx.AsyncClient:
    assert _client is not None
    return _client


def _host_ok(url: str, allowed: tuple[str, ...]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in allowed)


async def get_page(url: str, referer: str | None = None, tries: int = 3) -> tuple[str, str]:
    hdrs = dict(_NAV)
    if referer:
        hdrs["Referer"] = referer
    last = ""
    for i in range(tries):
        r = await http().get(url, headers=hdrs)
        if r.status_code == 200:
            return str(r.url), r.text
        last = str(r.status_code)
        if r.status_code in (403, 429, 502, 503, 504):
            await asyncio.sleep(1.2 * (i + 1))
            continue
        break
    raise HTTPException(502, f"fetch failed ({last}): {url}")


async def get_text(url: str, referer: str | None = None, tries: int = 3) -> str:
    _, body = await get_page(url, referer=referer, tries=tries)
    return body


# --------------------------------------------------------------- crypto
def evp(pw: bytes, salt: bytes, n: int = 48) -> bytes:
    out, prev = b"", b""
    while len(out) < n:
        prev = hashlib.md5(prev + pw + salt).digest()
        out += prev
    return out[:n]


def aes_decrypt(blob_b64: str, passphrase: str) -> str:
    raw = base64.b64decode(blob_b64)
    if raw[:8] != b"Salted__":
        raise ValueError("not openssl blob")
    kv = evp(passphrase.encode(), raw[8:16])
    pt = AES.new(kv[:32], AES.MODE_CBC, kv[32:]).decrypt(raw[16:])
    pad = pt[-1]
    if not 1 <= pad <= 16:
        raise ValueError("bad padding")
    return pt[:-pad].decode()


def unmangle(text: str) -> str:
    t = text[::-1]
    t = "".join(c for i, c in enumerate(t) if i % 4 != 3)
    t = "".join(ALPHA[(ALPHA.index(c) - 26) % 65] if c in ALPHA else c for c in t)
    a = list(t)
    for i in range(0, len(a) - 1, 2):
        a[i], a[i + 1] = a[i + 1], a[i]
    return "".join(a)


async def pb_fields(buf: bytes) -> AsyncIterator[bytes]:
    i, n = 0, len(buf)
    while i < n:
        tag, sh = 0, 0
        while i < n:
            b = buf[i]; i += 1
            tag |= (b & 0x7F) << sh; sh += 7
            if not b & 0x80:
                break
        wt = tag & 7
        if wt == 2:
            ln, sh = 0, 0
            while i < n:
                b = buf[i]; i += 1
                ln |= (b & 0x7F) << sh; sh += 7
                if not b & 0x80:
                    break
            yield buf[i:i + ln]
            i += ln
        elif wt == 0:
            while i < n and buf[i] & 0x80:
                i += 1
            i += 1
        elif wt == 5:
            i += 4
        elif wt == 1:
            i += 8
        else:
            return


def probe(key: str, bits: int = 0x80) -> str:
    msg = f"{bits}.{random.randint(400, 4000)}"
    return msg + "." + hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()[:20]


def key_candidates(js: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"'([A-Za-z0-9._]{8,32})'", js)))


def blobs_of(body: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"(0a91[0-9a-f]{200,})", body)))


def split_extras(url: str) -> dict[str, Any]:
    mirrors, safe = [], None
    m = re.search(r"#m=([^#]*)$", url)
    if m:
        mirrors = [x for x in m.group(1).split(",") if x]
        url = url[: m.start()]
    s = re.search(r"#s=([^#]*)$", url)
    if s:
        safe = s.group(1)
        url = url[: s.start()]
    return {"url": url, "mirrors": mirrors, "safe_url": safe}


# --------------------------------------------------------------- scrape
_CARD = re.compile(r'<a\s[^>]*?href="(https?://[^"]*/movies?/(?!feed/)[^"/]+/)"[^>]*>(.*?)</a>', re.S | re.I)
_ZT_A = re.compile(r'href="([^"]*/zt-links?[^"]*)"[^>]*>(.*?)</a>', re.S | re.I)
_ZT_ANY = re.compile(r'href="([^"]*/zt-links?[^"]*)"', re.I)
_TGO = re.compile(r'href="([^"]*(?:/tgo/|t\.me/|telegram\.me/)[^"]*)"', re.I)
_DIRECT_CAND = re.compile(
    r'https?://[^\s"\'<>]*(?:r2\.dev|cloudflarestorage|workers\.dev|csplayer2\.space|download|stream)[^\s"\'<>]*\.(?:mp4|mkv|zip)[^\s"\'<>]*',
    re.I,
)


def _decode_tgo(href: str) -> str:
    href = htmlmod.unescape(href)
    t = re.search(r"/tgo/([A-Za-z0-9+/=_-]+)", href)
    if t:
        p = t.group(1).replace("-", "+").replace("_", "/")
        p += "=" * (-len(p) % 4)
        try:
            d = base64.b64decode(p).decode("utf-8", "ignore").strip()
            if d.startswith("http"):
                return d
        except Exception:  # noqa: BLE001
            pass
    return href


def cards(page: str) -> list[dict[str, Any]]:
    out, seen = [], set()
    for m in _CARD.finditer(page):
        url = htmlmod.unescape(m.group(1))
        if url in seen:
            continue
        seen.add(url)
        title = re.sub(r"\s+", " ", htmlmod.unescape(re.sub(r"<[^>]+>", " ", m.group(2)))).strip()
        w = page[m.end(): m.end() + 1200]
        attr = re.search(r'\stitle="([^"]+)"', m.group(0).split(">", 1)[0])
        if attr:
            title = htmlmod.unescape(attr.group(1)).strip()
        p = re.search(r'src="([^"]*/wp-content/uploads/[^"]+)"', w)
        im = re.search(r'imdb-score[^>]*>\s*([\d.]+)', w) or re.search(r"★\s*([\d.]+)", w)
        q = re.search(r'(?:data-quality|badge-quality)[^>]*>\s*([^<]{2,12})<', w)
        y = re.search(r"\((\d{4})\)", title)
        out.append({
            "title": title or url.rstrip("/").rsplit("/", 1)[-1],
            "url": url,
            "slug": url.rstrip("/").rsplit("/", 1)[-1],
            "poster": p.group(1) if p else None,
            "imdb": float(im.group(1)) if im else None,
            "quality": q.group(1).strip() if q else None,
            "year": int(y.group(1)) if y else None,
        })
    return out


def movie_links(base_url: str, body: str) -> list[dict[str, Any]]:
    out, seen = [], set()
    for m in _ZT_A.finditer(body):
        zt = urljoin(base_url + "/", htmlmod.unescape(m.group(1)))
        if zt in seen:
            continue
        seen.add(zt)
        win = body[max(0, m.start() - 250): min(len(body), m.end() + 450)]
        meta = re.sub(r"\s+", " ", htmlmod.unescape(re.sub(r"<[^>]+>", " ", m.group(2)))).strip()
        txt = f"{meta} {re.sub(r'<[^>]+>', ' ', win)}"
        q = next((x for x in QUALITIES if x in txt.lower()), None)
        size = re.search(r"([\d.]+\s*(?:GB|MB))", txt, re.I)
        out.append({
            "zt": zt,
            "quality": q,
            "size": size.group(1) if size else None,
            "label": meta or zt.rsplit("/", 1)[-1],
        })
    if not out:
        for m in _ZT_ANY.finditer(body):
            zt = urljoin(base_url + "/", htmlmod.unescape(m.group(1)))
            if zt in seen:
                continue
            seen.add(zt)
            win = body[max(0, m.start() - 200): min(len(body), m.end() + 200)]
            q = next((x for x in QUALITIES if x in win.lower()), None)
            out.append({"zt": zt, "quality": q, "size": None, "label": q or zt})
    return out


def telegram_links(body: str) -> list[str]:
    out: list[str] = []
    for m in _TGO.finditer(body):
        href = _decode_tgo(m.group(1))
        if href not in out:
            out.append(href)
    return out


def extract_player_targets(page_url: str, body: str) -> dict[str, Any]:
    hrefs: list[str] = []
    for m in re.finditer(
        r'(?:href|data-url|data-href|data-link|action)=["\']([^"\']+)["\']',
        body,
        re.I,
    ):
        u = urljoin(page_url, htmlmod.unescape(m.group(1)))
        if any(k in u.lower() for k in ("csplayer2", "r2.dev", "cloudflare", "download", "ext=", "code=")):
            if u not in hrefs:
                hrefs.append(u)

    raw_urls = list(dict.fromkeys(_DIRECT_CAND.findall(body)))
    meta_ref = None
    mr = re.search(r'http-equiv=["\']refresh["\'][^>]*content=["\'][^"\']*url=([^"\']+)', body, re.I)
    if mr:
        meta_ref = urljoin(page_url, htmlmod.unescape(mr.group(1)))

    return {
        "final_page": page_url,
        "meta_refresh": meta_ref,
        "candidates": hrefs[:20],
        "direct_matches": raw_urls[:10],
    }


async def zt_to_drive(zt: str) -> dict[str, Any]:
    final_url, body = await get_page(zt, referer=BASE + "/")
    m = re.search(r'id=["\']link["\'][^>]*href=["\']([^"\']+)["\']', body, re.I)
    if m:
        target = urljoin(final_url, htmlmod.unescape(m.group(1)))
        return {"url": target, "via": "id_link", "html": body}

    for pat in (
        r'href=["\']([^"\']*csplayer2\.space[^"\']*)["\']',
        r'window\.location(?:\.href)?\s*=\s*["\']([^"\']+)["\']',
    ):
        rm = re.search(pat, body, re.I)
        if rm:
            target = urljoin(final_url, htmlmod.unescape(rm.group(1)))
            return {"url": target, "via": "redirect_match", "html": body}

    if _host_ok(final_url, ("csplayer2.space",)):
        return {"url": final_url, "via": "zt_redirected_to_player", "html": body}

    raise HTTPException(502, "no drive/player link on zt page")


# --------------------------------------------------------------- resolvers
async def resolve_http(drive_url: str, body_hint: str | None = None, diag: dict | None = None) -> dict[str, Any]:
    if body_hint is None:
        drive_url, body = await get_page(drive_url, referer=BASE + "/")
    else:
        body = body_hint

    blobs = blobs_of(body)
    cands = key_candidates(body)
    player = extract_player_targets(drive_url, body)
    if diag is not None:
        diag.update(blobs=len(blobs), candidates=len(cands), keys=sorted(cands), player=player)

    if player["direct_matches"]:
        return {**split_extras(player["direct_matches"][0]), "candidates": player["candidates"]}

    if not blobs:
        raise HTTPException(502, {"reason": "no_blobs_or_direct_url", "player": player})

    parsed = urlparse(drive_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    hdrs = {**_XHR, "Content-Type": "text/plain", "Referer": drive_url, "Origin": origin}

    async def post(blob: str, key: str, bits: int = 0x80) -> httpx.Response:
        return await http().post(drive_url, content=bytes.fromhex(blob),
                                 headers={**hdrs, "X-CS-T": probe(key, bits)})

    async with _keys_lock:
        good = None
        first = None
        for hk in dict.fromkeys([_keys["hmac"], *cands]):
            for bits in (0x80, 0x00):
                r = await post(blobs[0], hk, bits)
                if diag is not None and first is None:
                    diag.update(first_status=r.status_code, first_body=r.text[:400])
                if r.status_code == 401:
                    raise HTTPException(401, "token expired - retry")
                if r.status_code == 200:
                    good, first = hk, r
                    break
                if r.status_code == 403:
                    try:
                        e = r.json()
                    except Exception:  # noqa: BLE001
                        e = {}
                    if e.get("e") == "list":
                        raise HTTPException(403, "network blocked by origin")
                    if e.get("e") == "rate":
                        await asyncio.sleep(min(int(e.get("retryAfter", 10)), 12))
                    continue
                break
        if not good or first is None:
            raise HTTPException(502, "no valid X-CS-T key")
        _keys["hmac"] = good

    aes_keys = list(dict.fromkeys([_keys["aes"], *cands]))
    for idx, blob in enumerate(blobs):
        r = first if idx == 0 else await post(blob, good)
        if r.status_code != 200:
            continue
        async for field in pb_fields(r.content):
            try:
                inner = unmangle(field.decode())
            except Exception:  # noqa: BLE001
                continue
            for ak in aes_keys:
                try:
                    url = base64.b64decode(aes_decrypt(inner, ak)).decode()
                except Exception:  # noqa: BLE001
                    continue
                if url.startswith("http"):
                    _keys["aes"] = ak
                    return {**split_extras(url), "candidates": player["candidates"]}
    raise HTTPException(502, "could not decode a direct link")


# --------------------------------------------------------------- endpoints
@app.get("/")
async def root():
    return {
        "ok": True,
        "base": BASE,
        "browser": BROWSER,
        "endpoints": ["/health", "/latest", "/search", "/movie", "/dl", "/download", "/debug"],
    }


@app.get("/health")
async def health():
    return {"ok": True, "base": BASE, "browser": BROWSER, "keys": dict(_keys)}


@app.get("/latest")
async def latest(page: int = Query(1, ge=1, le=500)):
    url = f"{BASE}/movies/" if page == 1 else f"{BASE}/movies/page/{page}/"
    try:
        _, body = await get_page(url)
    except HTTPException:
        url = f"{BASE}/movie/" if page == 1 else f"{BASE}/movie/page/{page}/"
        _, body = await get_page(url)
    return {"page": page, "results": cards(body)}


@app.get("/search")
async def search(q: str = Query(..., min_length=2), page: int = 1):
    n = cache.get("nonce")
    if not n:
        _, page_html = await get_page(BASE + "/")
        m = re.search(r'"nonce":"([A-Za-z0-9]{6,20})"', page_html)
        if not m:
            raise HTTPException(502, "no nonce")
        n = m.group(1)
        cache.set("nonce", n, 600)
    r = await http().get(f"{BASE}/wp-json/zetaflix/search/", params={"keyword": q, "nonce": n})
    if r.status_code == 403:
        cache.drop("nonce")
        raise HTTPException(502, "nonce rejected - retry")
    if r.status_code != 200:
        raise HTTPException(502, f"search failed ({r.status_code})")
    data = r.json()
    if isinstance(data, dict) and data.get("error"):
        cache.drop("nonce")
        raise HTTPException(502, str(data["error"]))
    items = []
    for pid, it in (data.items() if isinstance(data, dict) else []):
        ex = it.get("extra") or {}
        items.append({
            "id": int(pid) if str(pid).isdigit() else pid,
            "title": htmlmod.unescape(it.get("title", "")),
            "url": it.get("url"),
            "poster": it.get("img"),
            "year": int(ex["date"]) if str(ex.get("date", "")).isdigit() else None,
            "imdb": ex.get("imdb"),
            "runtime": ex.get("runtime"),
            "genres": ex.get("genres"),
        })
    return {"page": page, "count": len(items), "results": items}


@app.get("/movie")
async def movie(url: str):
    if not _host_ok(url, ("cinesubz.lk", "cinesubz.net")):
        raise HTTPException(400, "must be a cinesubz movie url")
    final_url, body = await get_page(url)
    t = (re.search(r'<meta property="og:title" content="([^"]*)"', body)
         or re.search(r"<h3>(.*?)</h3>", body, re.S))
    return {
        "url": final_url,
        "title": htmlmod.unescape(re.sub(r"<[^>]+>", "", t.group(1)).strip()) if t else None,
        "links": movie_links(BASE, body),
        "telegram_links": telegram_links(body),
    }


async def _resolve(zt: str, drive: str | None, strategy: str) -> dict[str, Any]:
    body_hint: str | None = None
    if drive:
        drive_url = drive
    else:
        info = await zt_to_drive(zt)
        drive_url = info["url"]
        body_hint = info.get("html") if _host_ok(drive_url, ("csplayer2.space",)) else None

    if "t.me/" in drive_url or "telegram" in drive_url:
        return {"kind": "telegram", "url": drive_url}

    try:
        res = await resolve_http(drive_url, body_hint=body_hint)
        return {**res, "kind": "direct", "via": "http", "expires_in": DIRECT_TTL, "source_page": drive_url}
    except HTTPException as e:
        detail = e.detail if isinstance(e.detail, dict) else {"error": e.detail}
        player = detail.get("player") or {}
        if player.get("candidates"):
            return {
                "kind": "player_page",
                "url": player.get("final_page") or drive_url,
                "candidates": player["candidates"],
                "via": "http_fallback",
                "source_page": drive_url,
            }
        raise


@app.get("/dl")
async def dl(
    movie: str,
    quality: str | None = None,
    strategy: str = Query("auto", pattern="^(auto|http|browser)$"),
):
    if not _host_ok(movie, ("cinesubz.lk", "cinesubz.net")):
        raise HTTPException(400, "must be a cinesubz movie url")
    final_url, body = await get_page(movie)
    links = [x for x in movie_links(BASE, body) if x["zt"]]
    if not links:
        tg = telegram_links(body)
        if tg:
            return {"kind": "telegram", "url": tg[0], "telegram_links": tg}
        raise HTTPException(404, "no links on that page")

    want = (quality or "").lower()
    if want:
        links.sort(key=lambda x: want not in (x["quality"] or "").lower())
    else:
        rank = {q: i for i, q in enumerate(QUALITIES)}
        links.sort(key=lambda x: rank.get(x["quality"] or "", 99))

    last: Exception | None = None
    for cand in links:
        key = "dl:" + re.sub(r"\W+", "", cand["zt"])[-24:]
        hit = cache.get(key)
        if hit:
            return {**hit, "cached": True}
        try:
            res = await _resolve(cand["zt"], None, strategy)
        except HTTPException as e:
            last = e
            continue
        out = {
            **res,
            "quality": cand["quality"],
            "size": cand["size"],
            "label": cand["label"],
            "movie": final_url,
            "cached": False,
        }
        cache.set(key, out, DIRECT_TTL)
        cache.sweep()
        return out
    if isinstance(last, HTTPException):
        raise last
    raise HTTPException(502, "all qualities failed")


@app.get("/download")
async def download(
    zt: str | None = None,
    drive: str | None = None,
    movie: str | None = None,
    quality: str | None = None,
    strategy: str = Query("auto", pattern="^(auto|http|browser)$"),
):
    if movie and not zt and not drive:
        return await dl(movie=movie, quality=quality, strategy=strategy)
    if zt:
        if "/zt-link" not in zt:
            raise HTTPException(400, "bad zt url")
        target = zt
    elif drive:
        if not _host_ok(drive, ("csplayer2.space",)):
            raise HTTPException(400, "bad drive url")
        target = drive
    else:
        raise HTTPException(400, "give ?movie=, ?zt= or ?drive=")

    key = "dl:" + re.sub(r"\W+", "", target)[-24:]
    hit = cache.get(key)
    if hit:
        return {**hit, "cached": True}
    res = await _resolve(zt or "", drive, strategy)
    cache.set(key, res, DIRECT_TTL)
    return {**res, "cached": False}


@app.get("/debug")
async def debug(url: str):
    if not _host_ok(url, DEBUG_HOSTS):
        raise HTTPException(400, "must be a cinesubz or csplayer2 url")
    final_url, body = await get_page(url, referer=BASE + "/")
    diag: dict[str, Any] = {
        "input": url,
        "final_url": final_url,
        "html_len": len(body),
        "zt_links": movie_links(BASE, body),
        "telegram_links": telegram_links(body),
        "player": extract_player_targets(final_url, body),
    }
    if _host_ok(final_url, ("csplayer2.space",)):
        try:
            diag["resolved"] = await resolve_http(final_url, body_hint=body, diag=diag)
        except HTTPException as e:
            diag["resolve_error"] = e.detail
    return diag
