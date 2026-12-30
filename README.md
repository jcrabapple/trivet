# Trivet

[![ci](https://github.com/jcrabapple/trivet/actions/workflows/ci.yml/badge.svg)](https://github.com/jcrabapple/trivet/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A search engine for humans, backed by agentic search APIs.

![Trivet search results](docs/screenshot-results.png)

SearXNG's shape, not SearXNG's engines. Instead of scraping seventy HTML front ends, each
query fans out to a few independent commercial indexes — Keenable, Exa, Brave, Tavily,
Google via Serper, Linkup, Firecrawl, Parallel, Perplexity, Valyu — and the results are fused
into one ranked list you can actually read.

It is deliberately not a tool for AI agents: no function-calling schema, no raw JSON blob
for a model to chew on. It is a page with a search box, server-rendered, that works with
JavaScript off.

## Why bother

Those APIs each rank on their own scale. Exa returns a similarity float, Valyu a relevance
score, Keenable nothing at all, Serper a Google position. Averaging them is meaningless.
Trivet fuses on **ranks** with Reciprocal Rank Fusion:

```
score(url) = Σ_engines 1 / (60 + rank_in_engine)
```

A URL four engines agree on beats a single engine's rank-1 hit, because four independent
crawls agreeing is stronger evidence than any one vendor's confidence score.

Then a second stage re-ranks locally with signals no vendor exposes:

- **Intent** — "best browser" wants current options; "asyncio create_task" wants the docs,
  however old they are.
- **Staleness** — pages older than 18 months lose points, older than three years lose
  more. A year in the title or the URL slug counts as a claim about when it was written.
- **SEO listicles** — penalised by *shape × (1 − publisher trust)*, so "the 9 best Android
  browsers, tested" from a reputable tech site survives and the same listicle on an unknown
  host does not.
- **Page type over domain** — a GitHub repo is reference material, a GitHub *issue* is a
  forum post. Scoring them the same put an issue thread above the actual Chrome Web Store
  listings for "bookmark sync extension".
- **Domain reputation** — optional AdGuard Home filter lists plus a local seed list, shown
  as a badge rather than hidden: a blocklist hit is evidence about the host, not a verdict
  on the page.

## Quickstart

Python 3.10+.

```bash
git clone https://github.com/jcrabapple/trivet && cd trivet
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env      # edit it
python3 app.py --port 8952
```

### Docker

A published image is built for `linux/amd64` and `linux/arm64` — the arm64 build is
there for the Raspberry Pi and similar boxes people actually self-host on.

```bash
docker run -d --name trivet -p 8952:8952 \
  -v trivet-data:/data \
  -e TRIVET_USER=admin \
  -e TRIVET_PASS=change-me \
  -e TRIVET_SECRET_KEY="$(docker run --rm python:3.12-slim python -c 'import secrets;print(secrets.token_urlsafe(48))')" \
  ghcr.io/jcrabapple/trivet:latest
```

Or with Compose, which reads `.env` if you have one:

```bash
cp .env.example .env      # add credentials and keys
docker compose up -d
```

Tags: `latest` and `X.Y.Z` on releases, `edge` on every push to `main`.

**Everything lives in `/data`** (`HOME` is set to it inside the image): the SQLite
database, the encrypted key store, the generated session secret and the downloaded
datasets. Mounting that volume is what makes `docker compose down && docker compose up`
non-destructive. Without `TRIVET_USER` and `TRIVET_PASS` the container deliberately
refuses to start, because it binds `0.0.0.0` and every search costs the operator money.

The image runs as uid `10001` and needs nothing else — no build tools, no external
services. `/healthz` is unauthenticated so container healthchecks work.

Open <http://127.0.0.1:8952>. With no keys configured the page still loads and tells you
that no engines are available.

## API keys

Every backend needs its own key. Two ways in; the web UI is the intended one.

**In the browser** — `/settings/keys` on your own instance. Paste a key, press Save. It is encrypted with
AES-256-GCM under a key derived from `TRIVET_SECRET_KEY`, stored in the local SQLite
database, and afterwards shown only as `···abcd`. The engine appears in Preferences the
moment its key is saved, no restart.

Set a secret first, or storage refuses to accept keys rather than falling back to
plaintext:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

**In the environment** — for containers and unattended installs set the variable directly.
Precedence: `.env` file → keys stored in the web UI → exported environment variables, so an
explicit export always wins.

| Engine | Variable | Tier | What it gives you |
|---|---|---|---|
| Keenable | `KEENABLE_API_KEY` | fast | agent-first index |
| Exa | `EXA_API_KEY` | fast | neural index with page text |
| Brave | `BRAVE_API_KEY` | fast | independent crawl (free plan is 1 req/s, paced automatically) |
| Tavily | `TAVILY_API_KEY` | fast | index tuned for RAG |
| Serper | `SERPER_API_KEY` | fast | real Google results |
| Linkup | `LINKUP_API_KEY` | fast | EU-hosted index |
| Firecrawl | `FIRECRAWL_API_KEY` | fast | crawl-and-extract index |
| Valyu | `VALYU_API_KEY` | deep | agentic retrieval, full page text, 5–6s cold |
| Parallel | `PARALLEL_API_KEY` | fast | objective-driven search |
| Perplexity | `PERPLEXITY_API_KEY` | fast | real-time web index |

Adding an engine is one adapter plus one `Spec` in `providers.py`, which declares the env
var that holds its key, its tier, and which query options it honours.

### Which set to run

Measured on 26 labelled queries (2026-11-23) with weighted RRF:

| Set | nDCG@10 | Holdout | MRR | mean wall time | p95 wall time |
|---|---|---|---|---|---|
| **Keenable + Brave + Serper + Parallel + Perplexity** | **0.788** | 0.774 | **0.756** | 1.2s | 2.9s |
| Keenable + Brave + Serper + Parallel | 0.773 | 0.702 | 0.731 | 1.2s | 2.9s |
| Brave + Serper + Parallel | 0.768 | 0.772 | 0.745 | 1.2s | 2.9s |
| Brave + Parallel | 0.760 | **0.787** | 0.732 | **0.7s** | **0.9s** |
| Keenable + Exa + Brave + Serper *(previous default)* | 0.731 | 0.600 | 0.684 | 1.3s | 3.0s |

The default is **Keenable + Brave + Serper + Parallel + Perplexity**: with per-engine RRF weights
in `ranking.py` (`brave=1.05`, `serper/parallel/exa=1.00`, `keenable/perplexity=0.75`), Keenable
and Perplexity contribute fast recall and recency (~220–260ms) without diluting consensus from
Brave, Serper, and Parallel — lifting nDCG@10 to 0.788 at the same ~1.2s wall time. For a
sub-second budget (~0.7s mean, <0.9s p95), **Brave + Parallel** drops Serper's occasional 2–3s
tail while keeping 0.760 nDCG.

Deep engines are opt-in twice: tick them in Preferences, and by default they only run when a
fast engine failed or the merged set could not fill a page.

## Security

A public instance must have credentials: the process refuses to start on a non-loopback
address without them, because every search spends the operator's API budget. Keys are
encrypted at rest and write-only in the UI. Every response carries a CSP, and only
`http(s)` URLs ever become links.

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md). The full pre-release
review and what was changed in response are in `docs/SECURITY-REVIEW.md`.

## Configuration

Environment variables, read at startup.

| Variable | Default | Purpose |
|---|---|---|
| `TRIVET_USER` / `TRIVET_PASS` | unset | HTTP Basic credentials. **Unset means no auth** — fine on localhost, not on the internet |
| `TRIVET_SECRET_KEY` | unset | encryption key for API keys stored in the UI |
| `TRIVET_SESSION_SECRET` | random per boot | signs session cookies; set it or logins do not survive a restart |
| `TRIVET_SESSION_DAYS` | 90 | session lifetime |
| `TRIVET_DB` | `~/.cache/trivet/cache.db` | cache, feedback log, reputation cache, stored keys |
| `TRIVET_CACHE_TTL` | 900 | seconds a query result stays cached |
| `TRIVET_ADGUARD_URL` | unset | AdGuard Home base URL for domain reputation |
| `TRIVET_ADGUARD_PASSWORD_FILE` | `~/.config/trivet/adguard-password` | AdGuard admin password |
| `TRIVET_QUOTAS` | built-in defaults | optional JSON map of monthly call quotas per engine (e.g. `{"brave":2000,"serper":2500}`) |
| `TRIVET_INFISICAL_PROJECT` / `TRIVET_INFISICAL_TOKEN_FILE` | unset | optional: also read keys from an Infisical vault |

A public instance needs auth. Every query spends real money against at least one paid API,
so an open instance is somebody else's free search engine.

## Features

- **Server-rendered** — no build step, no framework in the browser, works with JS off.
- **Normalized search operators** — `site:`, `-site:`, `after:YYYY[-MM[-DD]]`,
  `before:YYYY[-MM[-DD]]`, and `"exact phrases"` are parsed once, translated to native
  provider domain/date filters (Exa, Tavily, Linkup, Parallel, Perplexity) or compact
  query-string clauses (Brave, Serper, Firecrawl, Keenable, Valyu), and enforced locally
  during ranking so no engine can silently ignore an exclusion or phrase.
- **Live autocomplete & local bang suggestions** — accessible, keyboard-driven completions
  supporting Google (Serper) and Brave through `/api/suggest`, falling back to local query
  history from the SQLite cache if an upstream fails. Typing `!` in the search box
  autocompletes both custom bangs and the Kagi bang dataset locally via `/api/bangs` at
  zero API cost.
- **Custom bangs** — manage personal `!bang` shortcuts at `/settings/bangs` (SQLite-backed,
  supporting `%s` or `{{{s}}}` placeholders), overriding Kagi's 13,600-bang dataset.
- **Quick answers (non-blocking & on-demand)** — end a Web query with `?` (when enabled in
  Preferences) or click the **Quick answer** button on any Web results page to generate one
  cited answer above the results via Exa, Perplexity, Tavily, Keenable, Linkup, Parallel,
  or Valyu. Uncached `?` searches render web results immediately and load the answer
  asynchronously through `/api/answer` (with a zero-JS `&answer=1` fallback that reuses the
  SQLite search cache). Answers persist in SQLite (`quick_answers`, 15-minute TTL, bounded
  to 256 rows) so they survive restarts; `nocache=1` bypasses the cache. Inline citations
  and source links are sanitized on the server rather than rendered as vendor HTML.
- **News search** — `/search?q=…&tab=news` fuses Exa, Brave, Tavily, Google (Serper) and
  Firecrawl news indexes, normalises four vendor date formats into one recency curve
  (36h half-life blended with RRF consensus), and expires cache rows in 5 minutes instead
  of 15.
- **Image search with proxied thumbnails, size filter & lightbox** — `/search?q=…&tab=images`
  fuses Brave, Google (Serper) and Firecrawl image indexes, serving thumbnails through a signed
  same-origin proxy (`/img`) so `img-src 'self' data:` stays intact and client IPs are not leaked
  to third-party hosts. Filter by size/aspect (`large`, `wide`, `portrait`, `square`) and preview
  full thumbnails in a progressive `<dialog>` lightbox (falls back to direct page links with JS off).
- **Zero-cost instant widgets** — pure-Python local answers (safe AST calculator &
  percentages, unit conversions, world clock/timezones, Unix epoch timestamps, color swatch
  with WCAG contrast, CIDR/IP subnet calculator, HTTP status codes, cron schedule explainer,
  base/base64/URL/hash/UUID helpers). Unambiguous utility queries answer immediately with
  zero paid API calls and include a one-click *Search web engines anyway* link (`&web=1`).
- **Capsules** — bookmarkable search scopes (`/search?q=…&capsule=…`) including built-in
  **Indie Web** (personal blogs and independent websites from the Indie Web directory),
  **Discussions**, **Docs & Code**, and **Academic**, plus user-defined custom capsules
  managed at `/settings/capsules` with included/excluded domains, extra keywords, and
  optional default time ranges.
- **Personal domain controls** — block, lower, raise, or pin domains directly from any
  result's `···` menu or at `/settings/domains` (SQLite-backed, with JSON and uBlacklist
  import/export). Rules apply during ranking, so changes take effect immediately on cached
  queries.
- **Bookmarkable everything** — query, tab, capsule, page, engines, time filter, safe search,
  results per page are all in the URL.
- **Reading & navigation polish** — server-side query-term highlighting in snippets, keyboard
  shortcuts (`/` focus search, `j`/`k` move between results, `Enter`/`o` open, `1`/`2`/`3`
  switch Web/Images/News tabs), and a **Wayback Machine** snapshot link inside every result's
  `···` menu.
- **Synced preferences** — engines by tier, theme, safe search, results per page, open-in-new-tab,
  live autocomplete, quick answer and its provider, deep-engine policy, and personal click affinity
  persist in SQLite so new browsers inherit your defaults while per-browser cookies still override.
- **Query cache** in SQLite keyed on query + engines + filters + fetch depth. A repeat is
  instant, and a ranking change still applies immediately because candidates are cached,
  not the ordering.
- **Cost, quota & circuit breaker** — per-engine timing on every result page, `/stats` with
  24h/7d p50/p95 latency plus monthly call breakdowns, estimated spend, and quota progress bars;
  automatic per-engine cooldown on HTTP 401/402/403 or repeated 429/5xx/timeouts; and a live
  **Test** button + 24h health badge for every engine on `/settings/keys`.
- **Feedback loop & eval workbench** — `/stats/feedback` surfaces CTR by position, per-domain
  smoothed CTR, zero-click queries (linked straight to `/debug/rank`), opt-in **personal click
  affinity** boosting, and one-click **Save to eval set** bookmarks from `/debug/rank` with
  `queries.json` export at `/debug/eval/export`.
- **Bangs** — `!w query` jumps straight to a site, using the Kagi bang dataset.
- **Small-web prior** — curated independent sites get a boost.
- **OpenSearch** descriptor, so the browser can add Trivet as a search engine.
- **One-click bad-result reports** — the link under each result set opens a GitHub issue
  prefilled with the query, the engine timings and a JSON dump of what was shown, shrinking
  the dump if the URL would get too long. Point it elsewhere with `TRIVET_REPO=owner/name`.

## Deployment

Tested shape: one systemd user service on localhost behind a Cloudflare tunnel. Any reverse
proxy works the same way — the app only needs to believe it is behind TLS
(`X-Forwarded-Proto`) so it can mark cookies `Secure`.

```ini
# ~/.config/systemd/user/trivet.service
[Service]
WorkingDirectory=%h/projects/trivet
EnvironmentFile=%h/.config/trivet/trivet.env
ExecStart=/usr/bin/python3 %h/projects/trivet/app.py --host 127.0.0.1 --port 8952
Restart=on-failure
ReadWritePaths=%h/.cache/trivet
```

```bash
systemctl --user enable --now trivet.service
cloudflared tunnel create trivet
cloudflared tunnel route dns trivet trivet.example.com
```

## How it is built

| File | Role |
|---|---|
| `providers.py` | one adapter per vendor, key resolution, tiering, throttles |
| `merge.py` | URL canonicalisation and RRF fusion |
| `ranking.py` | intent detection, scoring, penalties, diversification |
| `quality.py` | listicle detection by shape and publisher trust |
| `reputation.py` | AdGuard lookups, local lists, host heuristics |
| `render.py` | all HTML and CSS, server-side |
| `thumb_proxy.py` | HMAC-signed, SSRF-checked raster thumbnail proxy (`/img`) |
| `app.py` | routes, auth, cache, request pipeline |
| `secrets_store.py` | encrypted API-key storage for the web UI |
| `query_parser.py` | normalized `site:`, `-site:`, `after:`, `before:`, and `"exact phrase"` operators |
| `instant.py` | zero-cost local instant widgets (math, units, timezones, CIDR, cron, colors, dev utils) |
| `domains.py`, `capsules.py` | SQLite personal domain rules and built-in/custom Capsules |
| `cache.py`, `feedback.py`, `stats.py` | SQLite: cache, impressions/clicks, timing history |
| `eval/` | labelled queries, nDCG harness, engine-set benchmark |

`docs/NOTES.md` carries the longer engineering log: measured numbers, dead ends, and the
reasoning behind each weight.

## Evaluation

The numbers above come from 26 labelled queries (22 tuning, 4 holdout) scored with nDCG@10
and recall@20 against expected URLs.

```bash
python3 eval_rank.py --save-snapshot eval/snapshot.json   # fetch once
python3 eval_rank.py --snapshot eval/snapshot.json        # score offline
python3 eval/combo_bench.py --fetch                       # engine-set comparison
```

Two rules, learned the hard way: never compare weightings against a live refetch (engine
drift moves nDCG by 0.2 between identical runs), and never judge an engine with a harness
that bypasses its rate limit — that measures your own burst rate.

## Development

```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

The suite covers the parts where a regression is a security problem: the startup
credential guard, URL scheme filtering, `?next=` handling, key encryption and its
binding to a key name, cache-key completeness, session expiry and rate limiting. CI runs
it on Python 3.10, 3.12 and 3.13.

## Licence

MIT. See [LICENSE](LICENSE).
