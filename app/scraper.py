from __future__ import annotations

import base64
import html as htmlmod
import re
from typing import Any

QUALITIES = ("2160p", "1080p", "720p", "480p", "360p")

_CARD_RE = re.compile(
    r'href="(https://cinesubz\.net/movies/[^"/]+/)"\s+title="([^"]*)"', re.S
)
_ZT_META_RE = re.compile(
    r'href="(?:https://cinesubz\.net)?(/zt-links/[A-Za-z0-9_-]+/?)"[^>]*>(.*?)</a>',
    re.S | re.I,
)
_ZT_ANY_RE = re.compile(
    r'href="(?:https://cinesubz\.net)?(/zt-links/[A-Za-z0-9_-]+/?)"',
    re.I,
)
_TGO_RE = re.compile(r'href="([^"]*(?:/tgo/|t\.me/|telegram\.me/)[^"]*)"', re.I)


def _decode_tgo(url: str) -> str:
    m = re.search(r"/tgo/([A-Za-z0-9+/=_-]+)", url)
    if not m:
        return url
    payload = m.group(1).replace("-", "+").replace("_", "/")
    payload += "=" * (-len(payload) % 4)
    try:
        decoded = base64.b64decode(payload).decode("utf-8", errors="ignore").strip()
        return decoded if decoded.startswith("http") else url
    except Exception:
        return url


def normalize_search_query(q: str) -> list[str]:
    cleaned = re.sub(r"\s+", " ", q).strip()
    stripped = re.sub(
        r"\b(sinhala|subtitles?|sub|cam|hdrip|web-?dl|bluray|\d{3,4}p)\b",
        " ",
        cleaned,
        flags=re.I,
    )
    stripped = re.sub(r"\(\d{4}\)", " ", stripped)
    stripped = re.sub(r"\s+", " ", stripped).strip(" -_/")

    candidates = [cleaned]
    if stripped and stripped.lower() != cleaned.lower():
        candidates.append(stripped)
    return list(dict.fromkeys(c for c in candidates if len(c) >= 2))


def parse_search_payload(data: Any, query: str) -> list[dict[str, Any]]:
    entries: list[tuple[str, dict[str, Any]]] = []

    if isinstance(data, dict):
        if isinstance(data.get("results"), list):
            for idx, item in enumerate(data["results"]):
                if isinstance(item, dict):
                    entries.append((str(item.get("id", idx)), item))
        else:
            for pid, item in data.items():
                if isinstance(item, dict) and str(pid).isdigit():
                    entries.append((str(pid), item))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            if isinstance(item, dict):
                entries.append((str(item.get("id", idx)), item))

    q_tokens = [t for t in re.findall(r"[a-z0-9]+", query.lower()) if len(t) > 1]
    items: list[dict[str, Any]] = []

    for pid, item in entries:
        extra = item.get("extra") or {}
        url = str(item.get("url") or "")
        title = htmlmod.unescape(str(item.get("title") or "")).strip()
        slug = url.rstrip("/").rsplit("/", 1)[-1] if url else ""

        raw_imdb = str(extra.get("imdb", "")).strip()
        try:
            imdb = float(raw_imdb) if raw_imdb else None
        except ValueError:
            imdb = None

        raw_year = str(extra.get("date", "")).strip()
        year_m = re.search(r"\d{4}", raw_year)
        year = int(year_m.group(0)) if year_m else None

        haystack = f"{title} {slug}".lower()
        score = sum(1 for tok in q_tokens if tok in haystack)

        items.append({
            "id": int(pid) if pid.isdigit() else pid,
            "title": title,
            "url": url,
            "slug": slug,
            "poster": item.get("img") or item.get("poster"),
            "year": year,
            "imdb": imdb,
            "runtime": extra.get("runtime"),
            "genres": extra.get("genres"),
            "_score": score,
        })

    items.sort(key=lambda x: x["_score"], reverse=True)
    for it in items:
        it.pop("_score", None)
    return items


def parse_cards(page: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in _CARD_RE.finditer(page):
        url = match.group(1)
        if url in seen:
            continue
        seen.add(url)
        title = htmlmod.unescape(match.group(2))
        window = page[match.end() : match.end() + 1500]
        poster = re.search(r'src="(https://cinesubz\.net/wp-content/uploads/[^"]+)"', window)
        imdb = re.search(r'imdb-score[^>]*>\s*([\d.]+)', window) or re.search(r"★\s*([\d.]+)", window)
        qual = re.search(r'(?:data-quality|badge-quality)[^>]*>\s*([^<]{2,12})<', window)
        year = re.search(r"\((\d{4})\)", title)
        results.append({
            "title": title,
            "url": url,
            "slug": url.rstrip("/").rsplit("/", 1)[-1],
            "poster": poster.group(1) if poster else None,
            "imdb": float(imdb.group(1)) if imdb else None,
            "quality": qual.group(1).strip() if qual else None,
            "year": int(year.group(1)) if year else None,
        })
    return results


def parse_movie_details(base_url: str, movie_url: str, body: str) -> dict[str, Any]:
    title_m = re.search(r"<h1[^>]*>(.*?)</h1>", body, re.S) or re.search(
        r"<h3>(.*?)</h3>", body, re.S
    )
    desc_m = re.search(
        r'<div[^>]*class="[^"]*details-desc[^"]*"[^>]*>(.*?)</div>', body, re.S
    )
    poster_m = re.search(
        r'class="[^"]*poster-img[^"]*"[^>]*src="([^"]+)"', body
    ) or re.search(
        r'src="(https://cinesubz\.net/wp-content/uploads/[^"]+)"', body
    )

    links: list[dict[str, Any]] = []
    seen_zt: set[str] = set()

    for match in _ZT_META_RE.finditer(body):
        path = match.group(1)
        if not path.endswith("/"):
            path += "/"
        zt_url = base_url + path
        if zt_url in seen_zt:
            continue
        seen_zt.add(zt_url)

        window = body[max(0, match.start() - 250) : min(len(body), match.end() + 450)]
        raw_label = htmlmod.unescape(re.sub(r"<[^>]+>", " ", match.group(2)))
        meta = re.sub(r"\s+", " ", raw_label).strip()
        if not meta:
            win_txt = htmlmod.unescape(re.sub(r"<[^>]+>", " ", window))
            meta = re.sub(r"\s+", " ", win_txt).strip()[:120]

        quality = next((q for q in QUALITIES if q in f"{meta} {window}".lower()), None)
        size_m = re.search(r"([\d.]+\s*(?:GB|MB))", f"{meta} {window}", re.I)
        links.append({
            "zt": zt_url,
            "quality": quality,
            "size": size_m.group(1) if size_m else None,
            "label": meta or path,
        })

    if not links:
        for match in _ZT_ANY_RE.finditer(body):
            path = match.group(1)
            if not path.endswith("/"):
                path += "/"
            zt_url = base_url + path
            if zt_url in seen_zt:
                continue
            seen_zt.add(zt_url)
            window = body[max(0, match.start() - 200) : min(len(body), match.end() + 200)]
            quality = next((q for q in QUALITIES if q in window.lower()), None)
            links.append({
                "zt": zt_url,
                "quality": quality,
                "size": None,
                "label": quality or path,
            })

    telegram_links: list[str] = []
    seen_tg: set[str] = set()
    for match in _TGO_RE.finditer(body):
        raw_href = htmlmod.unescape(match.group(1))
        decoded = _decode_tgo(raw_href)
        if decoded not in seen_tg:
            seen_tg.add(decoded)
            telegram_links.append(decoded)

    return {
        "url": movie_url,
        "title": htmlmod.unescape(re.sub(r"<[^>]+>", "", title_m.group(1)).strip())
        if title_m
        else None,
        "poster": poster_m.group(1) if poster_m else None,
        "description": htmlmod.unescape(re.sub(r"<[^>]+>", "", desc_m.group(1))).strip()
        if desc_m
        else None,
        "links": links,
        "telegram_links": telegram_links,
    }


def parse_server_map(js: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for match in re.finditer(r'search:\[([^\]]*)\]\s*,\s*replace:"([^"]+)"', js):
        for src in re.findall(r'"([^"]+)"', match.group(1)):
            pairs[src] = match.group(2)
    return pairs


def rewrite_drive_url(url: str, js: str) -> str:
    for src, dst in parse_server_map(js).items():
        if url.startswith(src):
            url = dst + url[len(src) :]
            break
    else:
        url = url.replace("srilank222", "srilanka2222")
        url = url.replace("https://tsadsdaas.me/", "http://tdsdfasdaddd.me/")

    for ext in ("mp4", "mkv"):
        marker = f".{ext}?bot=cscloud2bot&code="
        if marker in url:
            return url.replace(marker, f"?ext={ext}&bot=cscloud2bot&code=")
        if f".{ext}" in url:
            return url.replace(f".{ext}", f"?ext={ext}", 1)
    return url.replace(".zip", "?ext=zip", 1)
