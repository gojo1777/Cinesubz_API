"""
CineSubz API — search / latest / movie / direct download
  GET /dl?movie=<movie url>[&quality=1080p]     <-- එකම call එකෙන් ලින්ක් එක
  GET /download?movie=... | ?zt=... | ?drive=...
  GET /debug?drive=...                          <-- fail වෙනවා නම් හේතුව පෙන්නනවා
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
from urllib.parse import urlparse

import httpx
from Crypto.Cipher import AES
from fastapi import FastAPI, HTTPException, Query

BASE = os.getenv("CINESUBZ_BASE_URL", "https://cinesubz.net").rstrip("/")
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
    "sec-fetch-site": "same-origin",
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
    "sec-fetch-site": "same-origin",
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
        await _client.get(BASE + "/", headers=_NAV)   # warm cookies
    except Exception:                                  # noqa: BLE001
        log.warning("warmup failed")
    yield
    await _client.aclose()


app = FastAPI(title="CineSubz API", version="2.0", lifespan=lifespan)


def http() -> httpx.AsyncClient:
    assert _client is not None
    return _client


async def get_text(url: str, referer: str | None = None, tries: int = 3) -> str:
    hdrs = dict(_NAV)
    if referer:
        hdrs["Referer"] = referer
    last = ""
    for i in range(tries):
        r = await http().get(url, headers=hdrs)
        if r.status_code == 200:
            return r.text
        last = str(r.status_code)
        if r.status_code in (403, 429, 502, 503, 504):
            await asyncio.sleep(1.2 * (i + 1))
            continue
        break
    raise HTTPException(502, f"fetch failed ({last}): {url}")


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
    """yield every length-delimited field of a protobuf message"""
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
_CARD = re.compile(r'href="(https://cinesubz\.net/movies/[^"/]+/)"\s+title="([^"]*)"', re.S)
_ZT = re.compile(r'(/zt-links/[A-Za-z0-9_-]+/)"[^>]*>(.*?)</a>', re.S)
_TGO = re.compile(r'href="([^"]*(?:/tgo/|t\.me/|telegram\.me/)[^"]*)"', re.I)


def cards(page: str) -> list[dict[str, Any]]:
    out, seen = [], set()
    for m in _CARD.finditer(page):
        url = m.group(1)
        if url in seen:
            continue
        seen.add(url)
        title = htmlmod.unescape(m.group(2))
        w = page[m.end(): m.end() + 1200]
        p = re.search(r'src="(https://cinesubz\.net/wp-content/uploads/[^"]+)"', w)
        im = re.search(r'imdb-score[^>]*>\s*([\d.]+)', w) or re.search(r"★\s*([\d.]+)", w)
        q = re.search(r'(?:data-quality|badge-quality)[^>]*>\s*([^<]{2,12})<', w)
        y = re.search(r"\((\d{4})\)", title)
        out.append({
            "title": title, "url": url,
            "slug": url.rstrip("/").rsplit("/", 1)[-1],
            "poster": p.group(1) if p else None,
            "imdb": float(im.group(1)) if im else None,
            "quality": q.group(1).strip() if q else None,
            "year": int(y.group(1)) if y else None,
        })
    return out


def movie_links(body: str) -> list[dict[str, Any]]:
    out, seen = [], set()
    for m in _ZT.finditer(body):
        zt = BASE + m.group(1)
        if zt in seen:
            continue
        seen.add(zt)
        meta = re.sub(r"\s+", " ", htmlmod.unescape(re.sub(r"<[^>]+>", " ", m.group(2)))).strip()
        q = next((x for x in QUALITIES if x in meta.lower()), None)
        size = re.search(r"([\d.]+\s*(?:GB|MB))", meta, re.I)
        out.append({"zt": zt, "quality": q, "size": size.group(1) if size else None,
                    "label": meta})
    return out


def telegram_links(body: str) -> list[str]:
    out = []
    for m in _TGO.finditer(body):
        href = htmlmod.unescape(m.group(1))
        t = re.search(r"/tgo/([A-Za-z0-9+/=_-]+)", href)
        if t:
            p = t.group(1).replace("-", "+").replace("_", "/")
            p += "=" * (-len(p) % 4)
            try:
                d = base64.b64decode(p).decode("utf-8", "ignore").strip()
                if d.startswith("http"):
                    href = d
            except Exception:                                  # noqa: BLE001
                pass
        if href not in out:
            out.append(href)
    return out


_SRV = {f"https://google.com/server{n}/1:/": f"https://drive3.csplayer2.space/server{n}/"
        for n in range(1, 6)}
_SRV["https://google.com/server6/"] = "https://drive3.csplayer2.space/server6/"
_SRV["https://google.com/server7/"] = "https://drive3.csplayer2.space/server7/"


def rewrite_drive(url: str, js: str) -> str:
    pairs: dict[str, str] = {}
    for m in re.finditer(r'search:\[([^\]]*)\]\s*,\s*replace:"([^"]+)"', js):
        for s in re.findall(r'"([^"]+)"', m.group(1)):
            pairs[s] = m.group(2)
    for a, b in (pairs or _SRV).items():
        if url.startswith(a):
            url = b + url[len(a):]
            break
    else:
        url = url.replace("srilank222", "srilanka2222").replace(
            "https://tsadsdaas.me/", "http://tdsdfasdaddd.me/")
    for ext in ("mp4", "mkv"):
        mk = f".{ext}?bot=cscloud2bot&code="
        if mk in url:
            return url.replace(mk, f"?ext={ext}&bot=cscloud2bot&code=")
        if f".{ext}" in url:
            return url.replace(f".{ext}", f"?ext={ext}", 1)
    return url.replace(".zip", "?ext=zip", 1)


async def zt_to_drive(zt: str) -> str:
    body = await get_text(zt, referer=BASE + "/")
    m = re.search(r'id="link"[^>]*href="([^"]+)"', body)
    if not m:
        raise HTTPException(502, "no link on zt page")
    return rewrite_drive(m.group(1), body)


# --------------------------------------------------------------- resolvers
async def resolve_http(drive_url: str, diag: dict | None = None) -> dict[str, Any]:
    body = await get_text(drive_url, referer=BASE + "/")
    blobs = blobs_of(body)
    cands = key_candidates(body)
    if diag is not None:
        diag.update(blobs=len(blobs), candidates=len(cands), keys=sorted(cands))
    if not blobs:
        raise HTTPException(502, "no download payloads (page changed or blocked)")

    origin = "{0.scheme}://{0.netloc}".format(urlparse(drive_url))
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
                    except Exception:                          # noqa: BLE001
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
            except Exception:                                  # noqa: BLE001
                continue
            for ak in aes_keys:
                try:
                    url = base64.b64decode(aes_decrypt(inner, ak)).decode()
                except Exception:                              # noqa: BLE001
                    continue
                if url.startswith("http"):
                    _keys["aes"] = ak
                    return split_extras(url)
    raise HTTPException(502, "could not decode a direct link")


def _browser_sync(drive_url: str) -> dict[str, Any]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        b = p.chromium.launch(headless=True,
                              args=["--disable-blink-features=AutomationControlled",
                                    "--disable-dev-shm-usage", "--no-sandbox"])
        ctx = b.new_context(user_agent=UA, viewport={"width": 1366, "height": 900},
                            locale="en-US")
        ctx.add_init_script(
            "Object.defineProperty(navigator,'webdriver',{get:()=>undefined});"
            "window.__o=[];const _o=window.open;"
            "window.open=function(u,t,f){window.__o.push(u);return _o.call(window,u,t,f)};"
        )
        pg = ctx.new_page()
        try:
            pg.goto(drive_url, wait_until="domcontentloaded", timeout=45000)
            pg.wait_for_selector("button.direct-download", timeout=20000)
            pg.click("button.direct-download", timeout=15000)
            pg.wait_for_timeout(3500)
            urls = pg.evaluate("window.__o") or []
        finally:
            ctx.close()
            b.close()
    if not urls:
        raise HTTPException(502, "browser got no link")
    return split_extras(urls[-1])


async def resolve_browser(drive_url: str) -> dict[str, Any]:
    return await asyncio.to_thread(_browser_sync, drive_url)


# --------------------------------------------------------------- endpoints
@app.get("/")
async def root():
    return {"ok": True, "browser": BROWSER,
            "endpoints": ["/search", "/latest", "/movie", "/dl", "/download", "/debug"]}


@app.get("/health")
async def health():
    return {"ok": True, "browser": BROWSER, "keys": dict(_keys)}


@app.get("/search")
async def search(q: str = Query(..., min_length=2), page: int = 1):
    n = cache.get("nonce")
    if not n:
        page_html = await get_text(BASE + "/")
        m = re.search(r'"nonce":"([A-Za-z0-9]{6,20})"', page_html)
        if not m:
            raise HTTPException(502, "no nonce")
        n = m.group(1)
        cache.set("nonce", n, 600)
    r = await http().get(f"{BASE}/wp-json/zetaflix/search/",
                         params={"keyword": q, "nonce": n})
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
    for pid, it in data.items():
        ex = it.get("extra") or {}
        items.append({
            "id": int(pid), "title": htmlmod.unescape(it.get("title", "")),
            "url": it.get("url"), "poster": it.get("img"),
            "year": int(ex["date"]) if str(ex.get("date", "")).isdigit() else None,
            "imdb": ex.get("imdb"), "runtime": ex.get("runtime"),
            "genres": ex.get("genres"),
        })
    return {"page": page, "count": len(items), "results": items}


@app.get("/latest")
async def latest(page: int = Query(1, ge=1, le=500)):
    url = f"{BASE}/movies/" if page == 1 else f"{BASE}/movies/page/{page}/"
    return {"page": page, "results": cards(await get_text(url))}


@app.get("/movie")
async def movie(url: str):
    if not url.startswith(BASE + "/"):
        raise HTTPException(400, "must be a cinesubz.net movie url")
    body = await get_text(url)
    t = re.search(r"<h3>(.*?)</h3>", body, re.S) or re.search(r"<h1[^>]*>(.*?)</h1>", body, re.S)
    return {
        "url": url,
        "title": htmlmod.unescape(re.sub(r"<[^>]+>", "", t.group(1)).strip()) if t else None,
        "links": movie_links(body),
        "telegram_links": telegram_links(body),
    }


async def _resolve(zt: str, drive: str | None, strategy: str) -> dict[str, Any]:
    drive_url = drive or await zt_to_drive(zt)
    if drive_url.startswith("https://t.me/") or "telegram" in drive_url:
        return {"kind": "telegram", "url": drive_url}

    order = {"http": ["http"], "browser": ["browser"],
             "auto": ["http", "browser"] if BROWSER else ["http"]}[strategy]
    errors: list[str] = []
    for mode in order:
        try:
            res = await (resolve_http(drive_url) if mode == "http"
                         else resolve_browser(drive_url))
            return {**res, "kind": "direct", "via": mode,
                    "expires_in": DIRECT_TTL, "source_page": drive_url}
        except HTTPException as e:
            errors.append(f"{mode}: {e.detail}")
            log.warning("%s failed %s -> %s", mode, drive_url, e.detail)
        except Exception as e:                                  # noqa: BLE001
            errors.append(f"{mode}: {type(e).__name__}: {e}")
            log.exception("%s crashed", mode)
    raise HTTPException(502, {"errors": errors})


@app.get("/dl")
async def dl(
    movie: str,
    quality: str | None = None,
    strategy: str = Query("auto", pattern="^(auto|http|browser)$"),
):
    """movie url එකක් දුන්නම කෙළින්ම ඩවුන්ලෝඩ් ලින්ක් එක."""
    if not movie.startswith(BASE + "/"):
        raise HTTPException(400, "must be a cinesubz.net movie url")
    body = await get_text(movie)
    links = [x for x in movie_links(body) if x["zt"]]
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

    key = "dl:" + links[0]["zt"].rsplit("/", 2)[-2]
    hit = cache.get(key)
    if hit:
        return {**hit, "cached": True}

    last: Exception | None = None
    for cand in links:
        try:
            res = await _resolve(cand["zt"], None, strategy)
        except HTTPException as e:
            last = e
            continue
        out = {**res, "quality": cand["quality"], "size": cand["size"],
               "label": cand["label"], "movie": movie, "cached": False}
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
        if not zt.startswith(BASE + "/zt-links/"):
            raise HTTPException(400, "bad zt url")
        target = zt
    elif drive:
        if not (urlparse(drive).hostname or "").endswith("csplayer2.space"):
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
async def debug(drive: str):
    """fail වෙනවා නම් මොකද වෙන්නේ කියලා පෙන්නනවා."""
    if not (urlparse(drive).hostname or "").endswith("csplayer2.space"):
        raise HTTPException(400, "bad drive url")
    diag: dict[str, Any] = {"drive": drive}
    try:
        r = await http().get(drive, headers={**_NAV, "Referer": BASE + "/"})
        diag["status"] = r.status_code
        diag["server"] = r.headers.get("server")
        diag["cf_ray"] = r.headers.get("cf-ray")
        diag["html_len"] = len(r.text)
        diag["blobs"] = len(blobs_of(r.text))
        diag["buttons"] = len(re.findall(r"direct-download", r.text))
        diag["has_link_id"] = 'id="link"' in r.text
        try:
            diag["resolved"] = await resolve_http(drive, diag)
        except HTTPException as e:
            diag["resolve_error"] = e.detail
    except Exception as e:                                     # noqa: BLE001
        diag["fatal"] = f"{type(e).__name__}: {e}"
    return diag
