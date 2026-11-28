# Skyfall — OSINT Helper

> “Skyfall, when it crumbles...”
> — Adele

**Skyfall** is a local OSINT tool for collecting and analysing public data by
username, email address, or domain. Collection runs on your machine and the
LLM stage can use either a local model through [Ollama](https://ollama.com/) or
a cloud provider (OpenAI / OpenRouter).

![Skyfall web interface](docs/screenshots/webui.png)

![Relationship graph](docs/screenshots/graph.png)

<sub>Screenshots are illustrative and use fictional data.</sub>

---

## Features

- **Username** — Sherlock + Maigret + WhatsMyName: 3000+ sites from Sherlock
  and Maigret, plus the independent WhatsMyName (`wmn-data.json`) dataset.
  The three sources run in parallel; their hits are merged and deduplicated by
  URL, while bios, full names, followers, and creation dates are preserved.
- **Email** — Holehe; if Holehe finds nothing, Diablinda is used as a fallback
  to recover usernames, avatars, bios, and profile links. EmailRep adds an
  independent reputation verdict (`suspicious`, `malicious`, or `safe`).
- **Domain** — theHarvester: emails, subdomains, hosts, and IPs; automatic IOC
  lookup in ThreatFox.
- **Reverse image search** — upload an avatar or screenshot and find pages
  where it appears. Yandex Images CBIR is the primary provider; Google Lens is
  an optional fallback. Results are returned as URL cards and as
  `image_match` connections.
- **AI Dorking** — the LLM generates 5–10 advanced Google Dorks for the target;
  DuckDuckGo runs them (via `ddgs`) and the top unique hits are added to
  observations for the analysis stage.
- **Proxy rotation** — optionally route Sherlock and Holehe through tested
  free HTTP/SOCKS5 proxies or a custom `PROXY_LIST`. A dead proxy falls back to
  a direct connection instead of failing the investigation.
- **Image Geolocation Helper** — extracts EXIF/GPS, camera/date fields, and
  OCR text; optionally uses geolens for structured EXIF hints. It never guesses
  the location from pixels; shadows require manual measurements.
- **Batch mode with auto-detection** — CLI `--batch FILE` and Web/API batch
  upload detect email/username/domain per line, clean `@`/`t.me/`/URLs, and
  skip unknown lines with a warning.
- **Browser extension** — a Manifest V3 Chrome/Firefox extension in
  `extension/` with a right-click “Investigate with Skyfall” item and a popup.
- **Interactive installer** — `python setup.py` detects the OS, installs
  Python deps and external tools, prints every command, and reports what is
  available/skipped.
- **Scan profiles** — `deep` (all tools + LLM), `fast` (Sherlock + Maigret),
  and `passive` (no active requests to target sites).
- **Correlation rules** — YAML rules in `rules/` match site/email/IP patterns
  and add `[CORRELATION]` observations before the LLM stage.
- **Leakcheck** — Hudson Rock infostealer lookup adds `[LEAK]` observations
  with service/machine and year.
- **Fake Profile Detection** — a deterministic Content Asymmetry Index (CAI)
  plus graph-theoretic pruning scores every found profile. The report gets
  `authenticity_score`, `is_fake`, and human-readable reasons; the LLM can add
  its own per-profile verdict.
- **Raw Mode** — skip LLM filtering and analysis entirely (web checkbox or
  `--no-ai` in the CLI). Collection still runs and raw data is returned.
- **LLM filtering and analysis** — remove noise before analysis, then extract
  entities, connection hypotheses, contradictions, uncertainties, and a
  reasoning tree.
- **Cloud LLMs** — OpenAI and OpenRouter (`gpt-4o-mini`,
  `anthropic/claude-3.5-sonnet`, and any compatible model).
- **Web-managed LLM settings** — switch provider, enter an API key, set a base
  URL, and choose a model directly in the browser; no file editing required.
- **Resilient by design** — if the LLM is unavailable or exceeds its timeout,
  Skyfall falls back to raw results instead of failing the investigation.
- **Live investigation graph** — Obsidian-style cards with a number, type,
  label, and colour; curved edges, zoom, pan, drag, and manual layouts.
- **Sequential investigations** — run a username search, then an email search,
  and merge the second result into the first graph.
- **Custom nodes and manual links** — create your own node with a source link,
  then connect it to any existing node.
- **Notes and sources** — every node and every edge can carry a note and a
  source URL.
- **Full HTML snapshots** — save the complete analysis page to `saved_pages/`.
- **End-to-end logging** — CLI, API, and every external tool write to
  `~/osint_helper/logs/`; the latest log can be downloaded from the web UI.
- **Two interfaces** — CLI (`main.py`) and FastAPI + HTML/JS (`app.py`).
- **Localisation** — English and Russian UI for both the CLI and the web
  interface (`--lang en|ru`, `OSINT_LANG`). The whole web UI is translated,
  including dynamic toasts, modals, graph panels, and LLM settings.

---

## Recent updates

### AI Dorking

- The LLM generates 5–10 advanced Google Dorks through
  [`build_dork_prompt()`](config.py).
- [`tools/dork_runner.py`](tools/dork_runner.py) executes them through
  DuckDuckGo (`ddgs`) and returns up to 10 unique results with title, URL and
  snippet.
- Results are added to `observations` as `Google Dork Found: <url>` and stored
  in `analysis.dorks` / `raw_data.dorks`.
- Enable it with `"use_dorks": true` in `/api/investigate` or `--dorks` in the
  CLI. It requires AI mode.

See the [AI Dorking](#ai-dorking) section and the
[API example](#run-an-investigation).

### Proxy rotation

- Optional tested free HTTP/SOCKS5 proxies for Sherlock and Holehe.
- Custom proxies via `PROXY_LIST` are preferred; dead/failed proxies fall back
  to a direct connection.
- See [Proxy rotation](#proxy-rotation) and the configuration table.

### Image Geolocation Helper

- New `POST /api/geolocate-image` endpoint and **📍 Геосинт по фото** button.
- Extracts EXIF/GPS, camera/date, and Tesseract OCR text; optionally uses
  geolens for structured EXIF hints.
- Never guesses a location and shows the warning: “Это помощник. Точное место
  определяет человек. Тени требуют ручного измерения.”
- See [Geolocate an image](#geolocate-an-image).

### Batch auto-detection

- CLI `--batch FILE` no longer requires `--type`; each line is detected as
  email/username/domain and cleaned.
- New `POST /api/investigate-batch` and **📄 Пакетный поиск** in the Web UI.
- Per-line output: `[1/5] value -> Определено как: email`; unknown lines are
  skipped with a warning.

### Browser extension

- New `extension/` folder: Manifest V3, context menu, popup, dark Skyfall CSS.
- Load it with Chrome’s **Load unpacked** or Firefox’s temporary add-on flow.
- See [extension/README.md](extension/README.md).

### Interactive installer

- New `setup.py`: OS detection, numbered menu, pipx/npm/git/Ollama steps,
  visible commands, skip-on-error, final PATH report.
- Install with `python setup.py`.

### Correlation, profiles, leakcheck

- `correlation.py` + `rules/*.yaml`: YAML rules applied before the LLM.
- `SCAN_PROFILE` / `--profile` / `scan_profile`: `fast`, `deep`, `passive`.
- `tools/leakcheck.py`: Hudson Rock email leak lookup with `[LEAK]`
  observations.

---

## Architecture

```mermaid
flowchart LR
    U[User] -->|CLI| M[main.py]
    U -->|Web| A[FastAPI app.py]
    M --> C[Collection]
    A --> C
    C --> S[Sherlock / Maigret]
    C --> W[WhatsMyName dataset]
    C --> H[Holehe]
    C --> D[Diablinda fallback]
    C --> ER[EmailRep reputation]
    C --> T[theHarvester]
    T --> TF[ThreatFox IOC]
    C --> PX[Proxy manager]
    PX --> S
    PX --> H
    A --> IR[Reverse image search]
    IR --> YI[Yandex CBIR / Google Lens]
    A --> IG[Image geolocation helper]
    IG --> EX[EXIF / OCR / geolens]
    C --> N[Normalisation]
    N --> DK[AI Dorking]
    DK --> DD[DuckDuckGo]
    N --> F[LLM filtering]
    F --> L[LLM analysis]
    L --> FD[CAI + graph-pruning fake detector]
    L --> R[JSON report + graph data]
    L --> P[Pivot: email / Telegram]
    P --> C
```

### Components

| Layer | Technology | Purpose |
|---|---|---|
| Web UI | FastAPI, Jinja2, HTML/CSS/JS | Form, progress, report, graph, LLM settings |
| CLI | Python 3.10+ | Interactive menu, terminal report, recursive pivot |
| Collection | Sherlock, Maigret, WhatsMyName, Holehe, Diablinda, theHarvester | Profiles, email accounts, domain infrastructure |
| Enrichment | EmailRep, ThreatFox (abuse.ch) | Email reputation; malware/C2 checks for domains and IPs |
| Detection | `tools/profile_detector.py` | CAI + graph-theoretic pruning for fake profiles |
| Image search | Yandex CBIR, Google Lens (optional Playwright) | Reverse image lookup for uploaded avatars/screenshots |
| Dorking | LLM + ddgs/DuckDuckGo | Generate and run advanced search queries |
| Proxy rotation | `utils/proxy_manager.py` | Free/custom HTTP(S)/SOCKS5 proxies, liveness checks, direct fallback |
| Image geolocation | Pillow, Tesseract, optional geolens | EXIF/GPS, OCR text, manual shadow workflow |
| Analysis | Ollama / OpenAI / OpenRouter | Noise filtering and OSINT analysis (or Raw Mode) |
| Graph storage | JSON in `investigations/` | Nodes, edges, notes, card positions |
| Visualisation | networkx + matplotlib | Dark PNG graph via `graph.py` |

---

## Requirements

- Python **3.10+**
- A running local **Ollama** server, or an OpenAI/OpenRouter API key
- Network access for WhatsMyName checks, the EmailRep API, reverse image
  search (Yandex / Google Lens), DuckDuckGo dork checks, and (optionally)
  free-proxy lists
- Optional local binaries for the geolocation helper: **Tesseract** (OCR) and
  **geolens** (EXIF/shadow hints)
- External OSINT tools installed separately (see below)
- For local LLMs: enough RAM/VRAM for the chosen model. A 7B Q4 model needs
  roughly 5–6 GB of free memory; context size also consumes memory.

> **CPU-only performance warning.** A 7B model on a 4-core CPU with 8 GB RAM
> can take minutes to load and several minutes to generate a response. Skyfall
> uses compact prompts, output caps, and Raw fallback to stay usable, but cloud
> LLMs or smaller local models are strongly recommended for interactive use.

---

## Installation

```bash
python setup.py
```

Run the interactive installer from the project root. On first launch it asks
**«Выберите язык / Choose language (ru/en)»**; pass `--lang ru` / `--lang en`
or set `OSINT_LANG` to skip the prompt. Commands themselves stay in English.

The installer detects the operating system (Debian/Ubuntu, Arch, macOS, or
Windows) and offers:

1. **Python dependencies** — always selected; creates/uses `venv` and installs
   `requirements.txt`.
2. **Sherlock + Maigret + Holehe** — installs via `pipx` (installs `pipx` first
   if needed).
3. **Diablinda** — installs through npm; falls back to the existing `npx`
   wrapper if a global install is not possible.
4. **theHarvester** — clones the repository and installs its Python
   dependencies in `~/theHarvester/.venv`.
5. **Ollama** — runs the official install script (or downloads the Windows
   installer), checks `systemctl status ollama`, and offers to pull
   `qwen2.5:7b`.

Every command is printed before execution:

```text
Выполняю: sudo apt install -y pipx
```

The installer checks whether a binary is already present with `shutil.which`
and skips it. If a command fails (wrong sudo password, no network, missing
package manager), it prints a clear error and offers to skip that step and
continue.

At the end it prints a report of everything found in `PATH` and what was
skipped. If Diablinda is unavailable, Skyfall falls back to Holehe for email
collection; the report calls this out explicitly.

After installation, restart the terminal once so `pipx`/npm update `PATH`.
Optional extras such as Tesseract, geolens, and Playwright are not installed by
`setup.py`; see the image geolocation and reverse-image sections below.

## Running

### Web interface

```bash
source venv/bin/activate

python app.py                 # Russian UI (default)
python app.py --lang en       # English UI
python app.py --lang en --port 8000

# Or with an environment variable:
OSINT_LANG=en python app.py
```

Open <http://127.0.0.1:8000>. Interactive API documentation is available at
<http://127.0.0.1:8000/docs>.

The language is **server-wide**: one running process renders one language.
When using the uvicorn CLI directly, pass the language through the environment
because uvicorn does not know Skyfall's `--lang` flag:

```bash
OSINT_LANG=en uvicorn app:app --host 127.0.0.1 --port 8000
```

For development with auto-reload:

```bash
uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

> After updating Skyfall, restart the backend. A process started before the
> update still serves the old API (for example, `/api/settings/llm` returns
> 404) even though static HTML/CSS/JS files are read from disk on each request.

### CLI

```bash
source venv/bin/activate
python main.py
python main.py --lang en
python main.py --no-ai
```

`--no-ai` enables Raw Mode for that CLI run. The same effect is available
globally with `OSINT_USE_AI=0`.

On startup, the CLI clears the terminal screen and scrollback so the Skyfall
banner appears on a clean screen. This only happens in an interactive terminal:
output redirected to a pipe or file is left untouched. Set `OSINT_NO_CLEAR=1`
to disable clearing.

---

## Web UI guide

1. Choose **Username**, **Email**, or **Domain**.
2. Enter the value. The progress message is type-aware:
   - username → **Sherlock + Maigret + WhatsMyName** (parallel, URL-deduplicated);
   - email → **Holehe + EmailRep**, then **Diablinda** if Holehe finds nothing;
   - domain → **theHarvester + ThreatFox**.
3. Choose a **Scan profile**: `deep`, `fast`, or `passive`.
   Optional: enable **No AI mode** to skip LLM filtering and analysis.
   AI Dorking is available through the API via `"use_dorks": true` (or the CLI
   `--dorks` flag); it requires AI mode.
4. Click **Investigate**.
5. Review the summary, entities, connections, filtering results, and graph.
   Flagged profiles show a red **⚠️ Возможен фейк** badge.
6. Use **🖼️ Поиск по картинке** next to the value field to upload an avatar or
   screenshot; the modal shows upload progress and URL result cards.
   **📍 Геосинт по фото** opens the EXIF/OCR/geolens helper with an explicit
   warning: a human determines the exact location.
   **📄 Пакетный поиск** opens a file upload; each line is detected and
   processed separately.
7. Click a graph card to open a small panel with:
   - description and source URL;
   - a note field (saved automatically);
   - **Link**, **Edit**, and **Delete** actions.
8. To continue an investigation:
   - select a previous investigation under **Where to add the result**;
   - optionally choose an existing node under **Link the new request to a node**;
   - run the next search.
9. Use **＋ Node** to create a custom node and **🔗 Link** to connect two nodes.
   Drag cards, pan the background, and use the mouse wheel to zoom.
10. **💾 Save page** writes a complete static HTML snapshot (inline CSS and the
   graph) to `saved_pages/`. Saved pages are listed under **📂 Investigations**.
11. **⚙️ LLM** opens provider settings. **📥 Download logs** in the footer
    downloads the latest log file.

---

## CLI guide

```text
1 — Username (Sherlock + Maigret + WhatsMyName)
2 — Email (Holehe + EmailRep + Diablinda fallback)
3 — Domain (theHarvester + ThreatFox)
```

Pass `--dorks` to enable AI Dorking for the initial cycle and all pivots:

```bash
python main.py --dorks
```

Choose a scan profile for the current run:

```bash
python main.py --profile fast      # Sherlock + Maigret only
python main.py --profile passive   # no active requests to target sites
python main.py --profile deep      # all tools + LLM (default)
```

Batch mode reads a text file and detects the type of every line automatically:

```bash
python main.py --batch targets.txt
# force one type for every line:
python main.py --batch targets.txt --type email
```

`--type` is optional (`auto` by default). Blank lines and lines starting with
`#` are ignored. Unknown values are logged and skipped. The output shows the
detection for every line:

```text
[1/3] alice -> Определено как: username
[2/3] user@example.com -> Определено как: email
[3/3] example.com -> Определено как: domain
```

After the report, Skyfall offers recursive pivoting:

```text
🔄 New entities found (email, Telegram channels):
   1. alice@example.com
   2. Telegram: @alice_wonder
Continue investigation on them? (y/n):
```

Pivot depth is limited to 3. Each JSON report records its place in the chain:

```json
{
  "depth": 2,
  "parent_report": "/path/to/output/report_alice_20261118_171000.json",
  "mode": "ai",
  "llm_provider": "ollama"
}
```

The CLI prints the log file path on startup.

---

## Raw Mode

Raw Mode skips `filter_sites()` and `analyze_filtered()`. It returns:

- `filtered.kept` — every collected site;
- `filtered.dropped` — empty;
- `analysis.summary` — `"Режим без AI (Raw Mode)"`;
- deterministic `entities`, `connections`, and `tree`, so the graph still works.

Enable it:

- Web: **No AI mode** checkbox;
- API: `"use_ai": false`;
- CLI: `--no-ai`;
- global default: `OSINT_USE_AI=0`.

If the AI stage fails or times out while Raw Mode is off, Skyfall automatically
performs a **Raw fallback** (`mode = "raw_fallback"`), filling the graph with
deterministic entities and connections.

---

## Fake Profile Detection (CAI)

Every kept profile is scored by `tools/profile_detector.py`:

```python
from tools.profile_detector import analyze_profile_authenticity

result = analyze_profile_authenticity({
    "bio": "",
    "followers": 50000,
    "following": 4000,
    "posts": 0,
    "creation_date": "2026-11-01",
    "has_avatar": False,
})
# {"is_fake": True, "confidence": 79, "reasons": ["..."]}
```

The verdict is deterministic and does not call an external service. It combines:

- **Content Asymmetry Index (CAI)** —
  `log2((followers + 1) / (posts + 1))`, account age vs. follower growth, and
  the follower/following ratio.
- **Graph-theoretic pruning** — when the profile carries `edges`,
  `connections`, or follower/following samples, nodes of degree ≤ 1 are
  iteratively removed (2-core). A network that almost completely disappears is
  a sign of one-way or purchased followers.
- **Weak signals** — empty/template bio, missing/default avatar,
  autogenerated username.
- **Coverage scaling** — missing fields lower confidence instead of being
  treated as fraud. Unambiguous combinations (e.g. 10 000 followers and zero
  posts) have explicit floors.

`confidence` is an integer `0..100`; `is_fake` is `true` at `confidence >= 70`
(`FAKE_CONFIDENCE_THRESHOLD`). The CLI prints a red
`⚠️ Возможен фейк` badge, the web UI renders a red plaque next to the profile,
and the JSON report contains:

```json
{
  "filtered": {
    "kept": [{
      "site": "TikTok",
      "url": "https://www.tiktok.com/@user",
      "authenticity": {
        "is_fake": true,
        "confidence": 79,
        "reasons": ["CAI=15.6: ...", "Нет постов, но 4000 подписок ..."],
        "source": "detector"
      },
      "authenticity_score": 79,
      "is_fake": true
    }]
  },
  "analysis": {
    "profiles": [{
      "site": "TikTok",
      "is_fake": true,
      "confidence": 79,
      "authenticity_score": 79,
      "reasons": ["..."],
      "source": "detector"
    }]
  }
}
```

The analysis prompt also asks the LLM for its own per-profile verdict. When the
LLM returns one, its `confidence` becomes `authenticity_score`; the
deterministic score is preserved in `authenticity_detector`, and both reason
sets are merged.

---

## AI Dorking

AI Dorking turns the target into advanced search queries, runs them, and feeds
the hits into the normal analysis flow.

1. `config.build_dork_prompt(username, email, domain)` asks the LLM for 5–10
   Google Dorks and a strict JSON response:
   `{"dorks": ["site:pastebin.com alice", "intitle:index of example.com"]}`.
2. `tools/dork_runner.run_dorks()` executes them through DuckDuckGo using
   `ddgs` (no Google scraping, lower ban risk).
3. Up to `DORK_MAX_RESULTS` unique results are kept. Each has
   `title`, `url`, `snippet`, and the source `dork`.
4. Results are added to `normalized["observations"]` as
   `Google Dork Found: <url> — <title>` and exposed to the analysis prompt as
   `dork_queries` / `dork_results`.
5. The final report contains an `analysis.dorks` payload:

```json
{
  "analysis": {
    "dorks": {
      "queries": ["site:pastebin.com alice"],
      "results": [
        {
          "title": "Paste",
          "url": "https://pastebin.com/abc",
          "snippet": "...",
          "dork": "site:pastebin.com alice"
        }
      ],
      "error": null
    }
  }
}
```

Enable it per request with `"use_dorks": true` or from the CLI with
`--dorks`. It requires AI mode; Raw Mode skips the stage. `ddgs` is included
in `requirements.txt` (`pip install -r requirements.txt`).

---

## Proxy rotation

Sherlock and Holehe can use tested proxies to reduce rate-limit bans. The
feature is off by default because free proxies are untrusted and unstable.

```bash
export USE_PROXY=1
# Optional: your own reliable proxies (tested first)
export PROXY_LIST="http://user:pass@1.2.3.4:8080,socks5://5.6.7.8:1080"

python main.py
```

How it works:

- `utils/proxy_manager.py` downloads free lists from free-proxy-list.net,
  TheSpeedX, and Proxifly (HTTP/SOCKS5), normalises and deduplicates them.
- `test_proxy()` checks a proxy against `PROXY_TEST_URL`.
- `get_working_proxy()` tests custom entries first, then a shuffled batch of
  free candidates (up to `PROXY_MAX_CANDIDATES`), and caches working proxies
  for `PROXY_CACHE_TTL`.
- Sherlock receives both `--proxy <url>` and the proxy environment variables.
- Holehe has no `--proxy` flag, so it receives `HTTP_PROXY`, `HTTPS_PROXY`,
  and `ALL_PROXY`.
- If no working proxy is found, or a proxied call fails, the tool logs the
  problem and retries **directly** (fallback).

SOCKS5 support requires `PySocks`, which is included in `requirements.txt`.

---

## Scan profiles

`SCAN_PROFILE` (default `deep`) controls how active the collection stage is.
It can be overridden per run with `--profile` or per API request with
`scan_profile`.

| Profile | Behaviour |
|---|---|
| `deep` | All collectors: Sherlock, Maigret, WhatsMyName, Holehe/Diablinda, theHarvester, ThreatFox, EmailRep, leakcheck; LLM stages enabled. |
| `fast` | Username: Sherlock + Maigret only. Email: skips Holehe/Diablinda, still runs passive EmailRep/leakcheck. Domain: skips theHarvester and ThreatFox. |
| `passive` | No active checks against target sites. Email: EmailRep + leakcheck. Domain: ThreatFox only. Username: active collectors skipped. |

`fast` and `passive` still use the LLM unless `use_ai=false` / `--no-ai` is set.

```bash
python main.py --profile fast
```

---

## Correlation rules

`correlation.py` loads YAML rules from `rules/` and evaluates them against
normalized sites, emails, IPs, nicks, observations, and the input value. It runs
before the LLM stage and adds `[CORRELATION]` observations.

Example rule:

```yaml
version: 1
rules:
  - id: github-twitter
    description: "GitHub and Twitter profiles"
    when:
      all:
        - field: site
          operator: equals
          value: github.com
        - field: site
          operator: equals
          value: twitter.com
    then:
      confidence: medium
      reason: "Cross-platform developer footprint."
```

Supported fields: `site`, `email`, `ip`, `nick`, `observation`, `input_type`,
`input_value`. Operators: `equals`/`eq`, `not_equals`, `contains`, `in`,
`regex`, `exists`. See [`rules/README.md`](rules/README.md).

Correlations are included as `analysis.rule_correlations` and in the prompt.

---

## Leakcheck (Hudson Rock)

Email collection calls the free Hudson Rock Cavalier endpoint:

```text
https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email
```

`tools/leakcheck.py` normalizes infostealer records to `service` + `year` (plus
date/machine/OS when available). Leaks are added to observations with a
`[LEAK]` prefix:

```text
[LEAK] DESKTOP-ABC (2024) — обнаружено в утечке/стелере Hudson Rock
```

The check is passive and runs even in `fast`/`passive` profiles when
`LEAKCHECK_ENABLED=1`. Rate limits/errors are logged and do not stop the
investigation. Results also appear in `analysis.leaks` and `raw_data.leaks`.

---

## Web localisation

The web UI supports Russian and English through a server-wide language
setting:

```bash
python app.py --lang en    # English UI
python app.py --lang ru    # Russian UI
OSINT_LANG=en python app.py
```

How it works:

- static HTML is rendered server-side with Jinja `wt()` translations;
- dynamic JavaScript messages use `tr()` / `tf()` and a translation map
  injected into the page;
- the `<html lang>` attribute, date formatting, buttons, modals, graph panels,
  progress messages, and LLM settings are all localized;
- compact LLM prompts switch to English when the UI language is English, so
  filtering and analysis summaries come back in English;
- raw-mode and local fallback messages are localized as well.

User-supplied data (nicknames, notes, URLs) and external OSINT content are
never translated. A single server process uses a single language; start
another process on a different port if you need both languages at once.

---

## Configuration reference

All variables are optional. Values managed by the web UI are stored in
`llm_settings.json` and take precedence over environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `OSINT_USE_AI` | `1` | `0` disables AI globally (Raw Mode) |
| `OLLAMA_URL` | `http://localhost:11434/api/generate` | Ollama generate endpoint |
| `OLLAMA_MODEL` | `qwen2.5:7b` | Local model name |
| `OLLAMA_NUM_CTX` | `4096` | Context window; lower = less RAM |
| `OLLAMA_NUM_PREDICT` | `1200` | Generic output-token cap |
| `OLLAMA_FILTER_NUM_PREDICT` | `200` | Output cap for filtering |
| `OLLAMA_ANALYZE_NUM_PREDICT` | `450` | Output cap for analysis |
| `OLLAMA_KEEP_ALIVE` | `15m` | How long Ollama keeps the model loaded |
| `OLLAMA_FILTER_TIMEOUT` | `300` | Filter timeout, seconds |
| `OLLAMA_ANALYZE_TIMEOUT` | `420` | Analysis timeout, seconds |
| `LLM_PROVIDER` | `ollama` | `ollama`, `openai`, or `openrouter` |
| `OPENAI_API_KEY` | — | OpenAI key (or OpenRouter-compatible key) |
| `OPENROUTER_API_KEY` | — | Alternative to `OPENAI_API_KEY` |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Cloud API base URL |
| `OPENAI_MODEL` | `gpt-4o-mini` | Cloud model |
| `OPENAI_FILTER_TIMEOUT` | `120` | Cloud filter timeout, seconds |
| `OPENAI_ANALYZE_TIMEOUT` | `180` | Cloud analysis timeout, seconds |
| `OSINT_MAX_FILTER_SITES` | `20` | Max sites sent to the filtering LLM |
| `OSINT_MAX_ANALYZE_SITES` | `15` | Max sites sent to the analysis LLM |
| `OSINT_MAX_OBSERVATIONS` | `15` | Max observation lines sent to the LLM |
| `WMN_ENABLED` | `1` | Enable WhatsMyName username checks |
| `WMN_DATA_URL` | official raw GitHub URL | Where to download `wmn-data.json` |
| `WMN_DATA_PATH` | `./output/wmn-data.json` | Local WhatsMyName dataset / cache |
| `WMN_TIMEOUT` | `8` | Per-site WhatsMyName timeout, seconds |
| `WMN_MAX_WORKERS` | `24` | Concurrent WhatsMyName checks |
| `WMN_MAX_SITES` | `0` | `0` = all WMN sites; positive value caps a run |
| `WMN_SKIP_PROTECTED` | `0` | `1` skips entries with anti-automation protection |
| `EMAILREP_ENABLED` | `1` | Enable EmailRep reputation checks |
| `EMAILREP_API_KEY` | — | Optional EmailRep key for higher limits |
| `EMAILREP_URL` | `https://emailrep.io` | EmailRep API base URL |
| `EMAILREP_TIMEOUT` | `15` | EmailRep request timeout, seconds |
| `IMAGE_SEARCH_ENABLED` | `1` | Enable `POST /api/reverse-image` |
| `IMAGE_SEARCH_PROVIDER` | `auto` | `auto`, `yandex`, or `google` |
| `IMAGE_SEARCH_TIMEOUT` | `45` | Yandex/Lens request timeout, seconds |
| `IMAGE_SEARCH_MAX_RESULTS` | `25` | Maximum returned image-match URLs |
| `IMAGE_SEARCH_MAX_BYTES` | `10485760` | Upload size limit (10 MB) |
| `YANDEX_IMAGE_SEARCH_URL` | Yandex Images | Yandex CBIR endpoint |
| `GOOGLE_LENS_UPLOAD_URL` | Lens upload URL | Google Lens fallback endpoint |
| `DORKS_ENABLED` | `1` | Enable AI Dorking globally |
| `DORK_MAX_RESULTS` | `10` | Maximum unique dork results returned |
| `DORK_RESULTS_PER_QUERY` | `5` | Results requested per dork |
| `DORK_SEARCH_DELAY` | `1.2` | Delay between DuckDuckGo queries, seconds |
| `OLLAMA_DORK_NUM_PREDICT` | `400` | Output-token cap for the dork prompt |
| `USE_PROXY` | `0` | `1` routes Sherlock/Holehe through a tested proxy |
| `PROXY_LIST` | `[]` | Custom proxies (comma-separated env or Python list) |
| `PROXY_TEST_URL` | `http://httpbin.org/ip` | Liveness-check endpoint |
| `PROXY_TEST_TIMEOUT` | `5` | Per-proxy test timeout, seconds |
| `PROXY_FETCH_TIMEOUT` | `15` | Free-proxy list download timeout, seconds |
| `PROXY_MAX_CANDIDATES` | `30` | Free proxies tested per selection |
| `PROXY_TEST_WORKERS` | `10` | Concurrent proxy tests |
| `PROXY_CACHE_TTL` | `300` | Cache lifetime for working proxies, seconds |
| `PROXY_LIST_TTL` | `600` | Cache lifetime for downloaded lists, seconds |
| `PROXY_MAX_FREE` | `1000` | Max parsed free-proxy candidates |
| `BATCH_MAX_LINES` | `0` | Max lines per batch; `0` = unlimited |
| `BATCH_MAX_BYTES` | `1048576` | Max batch file size (1 MB) |
| `SCAN_PROFILE` | `deep` | Default scan profile: fast / deep / passive |
| `CORRELATION_ENABLED` | `1` | Enable YAML correlation rules |
| `CORRELATION_RULES_DIR` | `./rules` | Directory with `*.yaml` rules |
| `LEAKCHECK_ENABLED` | `1` | Enable Hudson Rock email leakcheck |
| `HUDSONROCK_EMAIL_URL` | Hudson Rock endpoint | Leakcheck API URL |
| `LEAKCHECK_TIMEOUT` | `20` | Leakcheck timeout, seconds |
| `TESSERACT_BIN` | `tesseract` | Tesseract binary for OCR |
| `TESSERACT_LANG` | `eng` | OCR languages (`eng+rus`, etc.) |
| `TESSERACT_TIMEOUT` | `30` | OCR timeout, seconds |
| `TESSERACT_MAX_CHARS` | `20000` | OCR output character cap |
| `GEOLENS_BIN` | `geolens` | Optional geolens binary |
| `GEOLENS_TIMEOUT` | `60` | geolens timeout, seconds |
| `OSINT_OUTPUT_DIR` | `./output` | JSON report directory |
| `OSINT_INVESTIGATIONS_DIR` | `./investigations` | Graph storage |
| `OSINT_SAVED_PAGES_DIR` | `./saved_pages` | HTML snapshots |
| `OSINT_SETTINGS_FILE` | `./llm_settings.json` | Web-managed LLM settings |
| `OSINT_LOG_DIR` | `~/osint_helper/logs` | Log directory |
| `OSINT_LOG_LEVEL` | `INFO` | Log level (`DEBUG`, `INFO`, `WARNING`, ...) |
| `OSINT_NO_CLEAR` | — | `1` disables terminal clearing on CLI startup |
| `THREATFOX_KEY` | — | ThreatFox Auth-Key |
| `THREATFOX_URL` | `https://threatfox-api.abuse.ch/api/v1/` | ThreatFox endpoint |
| `THEHARVESTER_BIN` | auto-detect | Path to theHarvester |
| `DIABLINDA_BIN` | `npx --yes diablinda` | Path to Diablinda |
| `OSINT_LANG` | auto-detect | Interface language: `ru` or `en` |

Example `.env`:

```bash
OSINT_USE_AI=1

OLLAMA_URL=http://localhost:11434/api/generate
OLLAMA_MODEL=qwen2.5:7b
OLLAMA_NUM_CTX=4096
OLLAMA_FILTER_TIMEOUT=300
OLLAMA_ANALYZE_TIMEOUT=420

LLM_PROVIDER=ollama
# OPENAI_API_KEY=
# OPENROUTER_API_KEY=
# OPENAI_BASE_URL=https://api.openai.com/v1
# OPENAI_MODEL=gpt-4o-mini

OSINT_OUTPUT_DIR=./output
OSINT_INVESTIGATIONS_DIR=./investigations
OSINT_SAVED_PAGES_DIR=./saved_pages

WMN_ENABLED=1
# WMN_MAX_SITES=0
# EMAILREP_API_KEY=

IMAGE_SEARCH_ENABLED=1
# IMAGE_SEARCH_PROVIDER=auto
# IMAGE_SEARCH_MAX_RESULTS=25

DORKS_ENABLED=1
# DORK_MAX_RESULTS=10
# DORK_RESULTS_PER_QUERY=5
# DORK_SEARCH_DELAY=1.2

SCAN_PROFILE=deep
# CORRELATION_ENABLED=1
# CORRELATION_RULES_DIR=./rules
# LEAKCHECK_ENABLED=1
# LEAKCHECK_TIMEOUT=20

USE_PROXY=0
# PROXY_LIST=http://1.2.3.4:8080,socks5://5.6.7.8:1080
# PROXY_TEST_TIMEOUT=5
# PROXY_MAX_CANDIDATES=30

# TESSERACT_BIN=tesseract
# TESSERACT_LANG=eng
# GEOLENS_BIN=geolens

# BATCH_MAX_LINES=0
# BATCH_MAX_BYTES=1048576

THREATFOX_KEY=
```

Skyfall does **not** load `.env` automatically. Export the variables in your
shell (`source .env`) or use a service manager such as systemd
`EnvironmentFile=`.

---

## LLM performance tuning

The original filtering request asked the model for a full JSON object for every
site. On a 7B CPU-only model, a 16–86-site result could exceed ten minutes and
hit the request timeout. Skyfall now uses a compact protocol:

- the filter receives numbered sites and returns **only index numbers**:
  `{"keep": [1, 2, 5], "thinking": "..."}`;
- full site objects, URLs, and metadata are reconstructed from the original
  data in Python;
- priority order is: sites with metadata first, then STRONG, MEDIUM, unknown;
- only 20 candidates go to the filter and 15 to the analysis by default;
- observations and metadata values are trimmed;
- context defaults to 4096 instead of 8192;
- output tokens are capped per stage;
- STRONG/MEDIUM sites and sites with metadata cannot be lost even if the model
  drops them;
- on timeout/error, the investigation falls back to deterministic raw results.

Recommended tuning:

| Situation | Recommendation |
|---|---|
| 8 GB RAM, CPU only | `OLLAMA_NUM_CTX=2048`–`4096`, a 3B/7B Q4 model, or Raw Mode |
| 16 GB RAM, CPU only | 7B Q4 is usable, but expect minutes per AI stage |
| GPU with 8 GB+ VRAM | 7B–8B Q4 models are comfortable |
| Large result sets (50+ sites) | Lower `OSINT_MAX_FILTER_SITES` / `OSINT_MAX_ANALYZE_SITES` |
| Repeated searches | Keep `OLLAMA_KEEP_ALIVE=15m` or higher to avoid reloading |
| Interactive work | Use a cloud provider or Raw Mode |

Useful knobs:

```bash
export OLLAMA_NUM_CTX=2048
export OLLAMA_FILTER_NUM_PREDICT=200
export OLLAMA_ANALYZE_NUM_PREDICT=450
export OLLAMA_FILTER_TIMEOUT=300
export OLLAMA_ANALYZE_TIMEOUT=420
export OSINT_MAX_FILTER_SITES=20
export OSINT_MAX_ANALYZE_SITES=15
```

If your machine still times out, set `OSINT_USE_AI=0` or use the web
**No AI mode**. Raw Mode is always faster because it only runs the collection
tools.

### Why a long timeout may still be acceptable

Model loading itself can take minutes on a slow disk. The first request after a
cold start is the slowest. `keep_alive=15m` avoids reloading the model between
filtering and analysis and between nearby searches. A timeout does not discard
the investigation: the API returns `mode="raw_fallback"` with collected data.

---

## Reports and storage

| Path | Contents |
|---|---|
| `output/report_<value>_<timestamp>.json` | Full report for one search |
| `output/maigret_<username>/` | Maigret Markdown/HTML reports |
| `investigations/<id>.json` | Live investigation: nodes, edges, notes, positions, searches |
| `saved_pages/<name>_<timestamp>.html` | Static HTML snapshot of the analysis page |
| `llm_settings.json` | Web-managed LLM settings (may contain an API key) |
| `~/osint_helper/logs/skyfall_*.log` | Rotating logs |

All runtime data directories are ignored by Git. The API key file is created
with mode `600`; never commit it.

---

## Logging and diagnostics

- Logs are written to `~/osint_helper/logs/skyfall_YYYYMMDD_HHMMSS.log`
  (override with `OSINT_LOG_DIR`).
- Rotation: 10 MB per file, at most 5 files (current + 4 backups).
- Format:

```text
2026-11-19 14:00:00,123 [INFO] main: Investigation start: type=username value=alice ...
```

- Logged events: investigation start/finish, each tool start/finish and counts,
  errors with tracebacks, LLM provider/model, prompt and response previews
  (500 chars each), generation time, fallback reason, report path.
- If the home directory is not writable, the logger automatically falls back to
  a temporary directory.
- Web: **📥 Download logs** in the footer, or `GET /api/logs`.
- CLI: the active log path is printed at startup.

For debugging, set `OSINT_LOG_LEVEL=DEBUG`.

---

## API reference

```http
GET    /api/health
POST   /api/investigate
POST   /api/reverse-image
POST   /api/geolocate-image
POST   /api/investigate-batch
GET    /api/logs

GET    /api/settings/llm
POST   /api/settings/llm
POST   /api/settings/llm/test

GET    /api/investigations
POST   /api/investigations
GET    /api/investigations/{id}
PATCH  /api/investigations/{id}
DELETE /api/investigations/{id}

POST   /api/investigations/{id}/nodes
PATCH  /api/investigations/{id}/nodes/{node_id}
DELETE /api/investigations/{id}/nodes/{node_id}

POST   /api/investigations/{id}/edges
PATCH  /api/investigations/{id}/edges/{edge_id}
DELETE /api/investigations/{id}/edges/{edge_id}

POST   /api/investigations/{id}/import
POST   /api/investigations/{id}/positions
POST   /api/investigations/{id}/save-page
POST   /api/investigations/{id}/import-report
GET    /api/reports
GET    /api/pages
GET    /pages/{filename}
```

### Run an investigation

```bash
curl -X POST http://127.0.0.1:8000/api/investigate \
  -H "Content-Type: application/json" \
  -d '{"input_type": "username", "value": "alice_wonder", "language": "ru", "use_ai": true, "scan_profile": "deep"}'
```

Enable AI Dorking:

```bash
curl -X POST http://127.0.0.1:8000/api/investigate \
  -H "Content-Type: application/json" \
  -d '{"input_type": "username", "value": "alice_wonder", "language": "ru", "use_ai": true, "use_dorks": true}'
```

Raw Mode:

```bash
curl -X POST http://127.0.0.1:8000/api/investigate \
  -H "Content-Type: application/json" \
  -d '{"input_type": "email", "value": "alice@example.com", "use_ai": false}'
```

### Reverse image search

```bash
curl -X POST http://127.0.0.1:8000/api/reverse-image \
  -F "file=@avatar.png"
```

The endpoint accepts JPG, PNG, WEBP, GIF, BMP, and TIFF files up to 10 MB
(`IMAGE_SEARCH_MAX_BYTES`), stores the upload in a temporary directory, and
deletes it after the search. Response:

```json
{
  "ok": true,
  "image": "avatar.png",
  "provider": "auto",
  "count": 2,
  "urls": ["https://example.com/page", "https://example.org/post"],
  "connections": [
    {
      "type": "image_match",
      "entity_a": "avatar.png",
      "entity_b": "https://example.com/page",
      "confidence": "medium",
      "evidence": "https://example.com/page",
      "reasoning": "The image was found in reverse-image search results"
    }
  ],
  "error": null
}
```

If both providers fail, `urls` is empty and `error` explains why. A valid search
with zero matches returns `ok: true`, `count: 0`, `error: null`.

### Geolocate an image

```bash
curl -X POST http://127.0.0.1:8000/api/geolocate-image \
  -F "file=@photo.jpg"
```

The endpoint extracts EXIF/GPS and camera/date fields, runs local Tesseract OCR
if available, and optionally invokes geolens for structured EXIF hints. It does
**not** guess a location and does not call an LLM. Response:

```json
{
  "ok": true,
  "image": "photo.jpg",
  "exif": {
    "available": true,
    "gps": {"lat": 55.75, "lon": 37.61, "map_url": "https://www.openstreetmap.org/..."},
    "datetime": "2024:06:21 12:34:56",
    "make": "Canon",
    "model": "EOS"
  },
  "shadow_analysis": {
    "available": false,
    "reason": "Анализ теней недоступен",
    "manual_measurement_required": true
  },
  "ocr_text": "Harbor sign 42",
  "disclaimer": "Это помощник. Точное место определяет человек. Тени требуют ручного измерения."
}
```

The web modal shows the same warning and renders EXIF, shadow availability, and
OCR text. If Tesseract/geolens is absent, those sections explain why.

### Batch investigation

```bash
curl -X POST http://127.0.0.1:8000/api/investigate-batch \
  -F "file=@targets.txt" \
  -F "input_type=auto" \
  -F "language=ru" \
  -F "use_ai=true" \
  -F "scan_profile=deep"
```

`input_type` is optional; `auto` (the default) detects each line independently.
A concrete `username`, `email`, or `domain` value can be forced for the whole
file. The response includes a per-line `message`, detected `input_type`, cleaned
`value`, status, and the normal investigation result. Unknown lines are
returned with `status="unknown"` and are not processed.

### Change the LLM from the API

```bash
curl -X POST http://127.0.0.1:8000/api/settings/llm \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "openrouter",
    "api_key": "sk-or-...",
    "base_url": "https://openrouter.ai/api/v1",
    "model": "anthropic/claude-3.5-sonnet"
  }'
```

`api_key` may be omitted or empty to keep the existing key. Use
`"clear_api_key": true` to remove it. The response masks the key.

Test the active provider:

```bash
curl -X POST http://127.0.0.1:8000/api/settings/llm/test
```

### Health response

`GET /api/health` returns:

```json
{
  "status": "ok",
  "ollama_model": "qwen2.5:7b",
  "ollama_available": true,
  "llm_provider": "ollama",
  "llm_model": "qwen2.5:7b",
  "llm_available": true,
  "use_ai": true
}
```

---

## Tests

```bash
source venv/bin/activate
python -m unittest \
  tests.test_skyfall tests.test_investigations \
  tests.test_ai_modes tests.test_profile_detector \
  tests.test_new_sources tests.test_reverse_image \
  tests.test_dorks tests.test_proxy_manager tests.test_image_geoloc \
  tests.test_type_detector tests.test_batch tests.test_extension \
  tests.test_correlation tests.test_leakcheck tests.test_scan_profiles \
  tests.test_installer -v
```

Tests do not access the network or run external tools: `subprocess` and
`requests` are mocked. Covered areas:

- Holehe, theHarvester, and Diablinda parsers;
- ThreatFox;
- EmailRep classification and the WhatsMyName result merge;
- fake-profile detection (CAI, graph pruning, nested site data);
- reverse image search: Yandex JSON parsing, endpoint validation, temp-file
  cleanup, and image_match connections;
- AI Dorking: prompt validation, dork extraction, DuckDuckGo result
  normalisation, pipeline stage, and the `use_dorks` API flag;
- proxy manager: parsing, liveness checks, custom/free selection, env
  propagation, and Sherlock/Holehe fallback to direct connections;
- image geolocation: EXIF/GPS conversion, OCR/geolens graceful fallback,
  endpoint validation, temp cleanup, and the manual-measurement disclaimer;
- batch mode: auto-detection, cleaning, unknown-line skipping, CLI output,
  forced types, and per-line API results;
- browser extension: Manifest V3 permissions, context-menu source, popup fields,
  theme, and installation docs;
- correlation rules: YAML loading, pair matching, operators, evidence, and
  normalize() integration;
- leakcheck: Hudson Rock response parsing, year/service extraction, rate limits,
  `[LEAK]` observations, and profile tool gating;
- scan profiles: fast/deep/passive tool selection and API propagation;
- installer: OS detection, menu parsing, visible command execution, RU/EN
  language selection, and the final fallback report;
- normalisation and empty-result protection;
- recursive pivot, `depth`, and `parent_report`;
- live investigations: nodes, edges, notes, second-search import, positions,
  HTML snapshot saving;
- Raw Mode and Raw fallback;
- OpenAI request/response shape, missing-key errors, cloud health check;
- compact filter/analysis protocols and JSON repair;
- rotating logger and LLM settings persistence.

---

## Troubleshooting

### “LLM timeout” during filtering or analysis

- This is expected on slow CPU-only machines with a 7B model.
- Skyfall returns `mode="raw_fallback"` with collected data instead of failing.
- Lower `OLLAMA_NUM_CTX`, use a smaller model (`qwen2.5:3b`), raise the timeout,
  or switch to a cloud provider / Raw Mode.
- Check the log for `eval_count`, `prompt_eval`, and `load` statistics.

### Ollama is not reachable

```bash
systemctl status ollama
ollama serve
curl http://localhost:11434/api/tags
```

The web header shows the provider/model and a red/green status dot.

### Cloud provider returns 401/403

- Verify the API key and provider selection.
- For OpenRouter, use `https://openrouter.ai/api/v1` and an OpenRouter key.
- Click **⚙️ LLM → Check**; the status line shows the error.

### `GET /api/settings/llm` returns 404

The backend is still running the old code. Restart `python app.py` or
`uvicorn app:app`.

### A tool is “not found”

- Sherlock/Maigret/Holehe must be on `PATH`.
- theHarvester can be set with `THEHARVESTER_BIN`.
- Diablinda can be set with `DIABLINDA_BIN`; without it, email fallback is
  skipped.

### WhatsMyName returns nothing / cannot download the dataset

- Check `WMN_DATA_PATH` and whether `output/wmn-data.json` exists.
- If the workstation has no internet access, download `wmn-data.json` manually
  and point `WMN_DATA_PATH` to it.
- Set `WMN_MAX_SITES=100` for a quicker partial run, or `WMN_ENABLED=0` to skip
  the source entirely.
- The upstream dataset was archived in November 2026; broken entries are
  expected over time. Entries with `"valid": false` are skipped automatically.

### Reverse image search returns no results / Yandex blocks the request

- Yandex may show a captcha or return HTML instead of JSON from some networks.
  The endpoint reports this in `error`; try again later or from another network.
- Set `IMAGE_SEARCH_PROVIDER=google` to use only the Lens fallback. Google Lens
  results are JS-rendered; install Playwright and its Chromium browser for the
  best fallback:
  `pip install playwright && playwright install chromium`.
- Check `IMAGE_SEARCH_ENABLED=1` and the upload size
  (`IMAGE_SEARCH_MAX_BYTES`, 10 MB by default).
- A `200` response with `count: 0` and `error: null` means the provider worked
  but found no matching pages.

### Correlations do not appear / profile skips expected tools

- Check that `rules/*.yaml` exists and `CORRELATION_ENABLED=1`; install
  `PyYAML` from `requirements.txt`.
- Conditions on `site` match both the display name and the URL hostname.
  Repeated `site` conditions require two distinct sites.
- `fast` skips WMN and domain collectors; `passive` skips active target-site
  checks. Use `deep` for everything.
- `--profile` / `scan_profile` override `SCAN_PROFILE` per run/request.

### Leakcheck returns nothing / 429

- The Hudson Rock free endpoint is rate-limited; retry later or set
  `LEAKCHECK_ENABLED=0`.
- No records means no **known** infostealer logs for that email, not proof of
  safety.
- Results are `service` + `year`; older/generic records may only expose
  `Hudson Rock (infostealer)`.

### Batch lines are skipped as “unknown”

- The detector accepts email (`user@example.com`), username (`alice`, `@alice`,
  `t.me/alice`), and domains (`example.com`, `https://example.com/path`).
- Short usernames (under 3 chars), bare words with spaces, and malformed emails
  are intentionally skipped. Use `--type username|email|domain` to force a type.
- Check `BATCH_MAX_LINES` / `BATCH_MAX_BYTES`; larger files are truncated or
  rejected.
- For the Web batch modal, the summary shows processed/skipped/error counts and
  the exact detected type for every line.

### Image geolocation says OCR/geolens unavailable

- Install Tesseract (`tesseract-ocr`) and/or geolens; check `TESSERACT_BIN` /
  `GEOLENS_BIN`.
- OCR languages must be installed (`tesseract-ocr-rus` for Russian); set
  `TESSERACT_LANG=eng+rus`.
- `geolens` never estimates shadows from pixels alone. Measure object height,
  shadow length/direction, and capture time, then run
  `geolens shadow --height ... --shadow ... --when ...` manually.
- EXIF/GPS can be stripped or forged. Treat all extracted fields as leads.

### Proxy rotation does not find a working proxy / tools are slow

- Free proxies are unreliable: `get_working_proxy()` tests candidates and
  returns `None` if none pass, then Sherlock/Holehe go direct.
- Add reliable custom proxies to `PROXY_LIST`; they are tested first.
- Increase `PROXY_MAX_CANDIDATES` / `PROXY_TEST_TIMEOUT` for a broader search,
  or lower them for a faster fallback.
- SOCKS5 needs `PySocks` (`requests[socks]`); install `requirements.txt`.
- Free proxies can inspect or modify traffic. Prefer trusted proxies and avoid
  sensitive sessions.

### AI Dorking returns no results / ddgs is missing

- Install the search backend: `pip install -r requirements.txt` (it includes
  `ddgs`).
- DuckDuckGo may rate-limit repeated queries. Increase `DORK_SEARCH_DELAY`,
  reduce `DORK_RESULTS_PER_QUERY`, or retry later.
- If the LLM did not return valid JSON, the stage is skipped and the error is
  written to the log and the report’s `analysis.dorks.error`.
- AI Dorking is skipped when AI mode is off (`--no-ai`, `use_ai=false`).

### EmailRep returns 429 / 401

Anonymous EmailRep requests are heavily rate-limited and the provider may
require a key. Set `EMAILREP_API_KEY` or `EMAILREP_ENABLED=0`; the email
investigation continues with Holehe/Diablinda data either way.

### Holehe finds no sites

Holehe is often rate-limited. Skyfall then tries Diablinda. If both return
nothing, the investigation stops with a clear message instead of sending empty
data to the LLM. EmailRep can still make the result usable on its own.

### Logs are not in `~/osint_helper/logs`

`OSINT_LOG_DIR` may be overriding the path, or the home directory may not be
writable. The CLI prints the actual path; the fallback is a temporary
directory.

### The model keeps reloading

Increase `OLLAMA_KEEP_ALIVE` (for example `30m`) and keep `OLLAMA_NUM_CTX`
modest. On memory-constrained machines Ollama may evict the model under
pressure.

---

## Limitations and ethics

- Skyfall is a **local** tool for analysing **public** sources. Use it only for
  lawful checks of your own data or data you are authorised to analyse.
- Holehe/Diablinda do not notify the account owner, but websites may log
  requests. Avoid aggressive or repeated querying.
- Rate limits are normal. Skyfall reports them honestly and does not send empty
  data to the LLM.
- ThreatFox is a public IOC database. A match indicates previously reported
  malicious infrastructure, not proof that a domain owner is responsible.
- EmailRep aggregates third-party reputation data. `suspicious` or `malicious`
  means "worth checking", not proof of wrongdoing.
- WhatsMyName hits indicate that a profile URL responded like an existing
  account. False positives happen, especially as sites change; the dataset has
  been unmaintained since November 2026.
- Fake Profile Detection is heuristic. `is_fake`/`confidence` are evidence
  summaries, not an accusation; review the listed reasons.
- Reverse image search results can include visually similar images, not only
  exact copies. Yandex/Google may throttle or captcha automated queries, and
  the uploaded image is sent to the selected third-party provider.
- AI Dorking queries are generated by an LLM. Review them before reuse; they
  can be too broad, irrelevant, or noisy. DuckDuckGo may rate-limit repeated
  automated queries.
- Free proxies are untrusted third parties. They can log, inject, or modify
  traffic. Use proxy rotation only with trusted endpoints, keep TLS
  verification enabled, and never send credentials through an unknown proxy.
- Correlation rules are heuristics. A match is a lead, not proof that two
  accounts belong to the same person.
- Hudson Rock results indicate infostealer records, not every possible breach.
  Absence of records is not proof that the email is safe.
- The image geolocation helper is a human-in-the-loop aid. It does not guess
  locations from pixels. EXIF can be stripped/forged, OCR can be wrong, and
  shadow analysis requires manual measurements and known capture time.
- LLM output is a hypothesis, not a verdict. Verify every claim against primary
  sources.
- Cloud providers receive the filtered data you send them. Do not use a cloud
  provider with data you are not allowed to share. Raw Mode and local Ollama
  keep data on your machine.

---

## Project structure

```text
skyfall/
├── main.py                  # CLI: collect → normalise → LLM → report → pivot
├── app.py                   # FastAPI app and API
├── logger.py                # Rotating file logging
├── investigations.py        # Live investigation storage, import, HTML saving
├── api_models.py            # Pydantic request/response models
├── config.py                # Settings, prompts, runtime LLM configuration
├── web_i18n.py              # English translations for the web UI
├── i18n.py                  # CLI localisation
├── site_weights.py          # STRONG/MEDIUM/WEAK site knowledge base
├── setup.py                 # interactive OS/install selector
├── correlation.py            # YAML correlation engine
├── graph.py                 # PNG graph (networkx + matplotlib)
├── banner.py                # ASCII banner
├── locales/
│   ├── ru.json
│   └── en.json
├── rules/
│   ├── README.md
│   └── example.yaml          # site pair / email / IP rules
├── utils/
│   ├── proxy_manager.py      # free/custom proxy discovery and validation
│   └── type_detector.py      # email / username / domain auto-detection
├── tools/
│   ├── sherlock.py
│   ├── maigret.py
│   ├── whatsmyname.py        # WhatsMyName dataset (wmn-data.json)
│   ├── holehe.py
│   ├── diablinda.py
│   ├── emailrep.py           # EmailRep reputation API
│   ├── image_search.py       # Yandex CBIR / Google Lens reverse search
│   ├── image_geoloc.py       # EXIF/GPS, OCR, optional geolens helper
│   ├── leakcheck.py          # Hudson Rock email leak lookup
│   ├── dork_runner.py        # DuckDuckGo runner for AI-generated dorks
│   ├── theharvester.py
│   ├── threatfox.py
│   └── profile_detector.py   # CAI + graph-pruning fake-profile detector
├── templates/index.html
├── static/style.css
├── static/app.js
├── static/i18n.js
├── tests/
│   ├── test_skyfall.py
│   ├── test_investigations.py
│   ├── test_ai_modes.py
│   ├── test_new_sources.py
│   ├── test_profile_detector.py
│   ├── test_reverse_image.py
│   ├── test_dorks.py
│   ├── test_proxy_manager.py
│   ├── test_image_geoloc.py
│   ├── test_type_detector.py
│   ├── test_batch.py
│   ├── test_extension.py
│   ├── test_correlation.py
│   ├── test_leakcheck.py
│   ├── test_scan_profiles.py
│   └── test_installer.py
├── extension/               # Manifest V3 Chrome/Firefox extension
│   ├── manifest.json
│   ├── manifest.firefox.json
│   ├── background.js
│   ├── popup.html
│   ├── popup.js
│   ├── popup.css
│   ├── icons/
│   └── README.md
├── investigations/          # graph JSON (gitignored)
├── saved_pages/             # HTML snapshots (gitignored)
├── docs/screenshots/
│   ├── webui.png
│   └── graph.png
├── output/                  # JSON reports (gitignored)
├── requirements.txt
└── .gitignore
```

---

## License and third-party tools

Skyfall uses third-party tools and data under their own licenses: Sherlock,
Maigret, the WhatsMyName dataset (CC BY-SA 4.0), Holehe, Diablinda, the
EmailRep API, theHarvester, the ThreatFox API, Ollama, FastAPI, and
matplotlib/networkx.

Use Skyfall and its outputs responsibly and in accordance with applicable law.
