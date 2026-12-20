# CineSubz API (Unofficial)

FastAPI scraper and resolver for CineSubz listings and download links with TTL caching, single-flight deduplication, exact query matching, HTTP decode, and a bounded Playwright browser fallback.

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium
cp .env.example .env
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

## Endpoints

- `GET /health`
- `GET /search?q=ramayana&page=1`
- `GET /latest?page=1`
- `GET /movie?url=https://cinesubz.net/movies/.../`
- `GET /download?zt=https://cinesubz.net/zt-links/.../&strategy=auto`
- `GET /download?drive=https://drive3.csplayer2.space/...&strategy=http`
- `GET /download?movie=https://cinesubz.net/movies/.../&quality=1080p&strategy=auto`
