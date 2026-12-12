# gong

[![CI](https://github.com/umutguvenxyz/gong/actions/workflows/ci.yml/badge.svg)](https://github.com/umutguvenxyz/gong/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/umutguvenxyz/gong.svg)](https://pkg.go.dev/github.com/umutguvenxyz/gong)

**JavaScript reconnaissance for bug bounty and authorized penetration testing.**
`gong` crawls your targets, downloads their JavaScript (including source maps) and extracts the
attack surface — with low noise and without ever sending a request to an out-of-scope host.

> 🇹🇷 Türkçe: [README.tr.md](README.tr.md)

| What | Example |
|---|---|
| **Secrets / tokens** | ~50 known formats (AWS, Azure, Google, GitHub/GitLab, Slack, Stripe, OpenAI/Anthropic, SendGrid, Twilio, npm, credentialed connection strings, JWT, PEM/PGP …); base64-encoded (`atob(…)`, `Basic …`) and split (`"AK"+"IA…"`) keys; `name: "value"` assignments scored by name **and** value, tagged with the service (`algoliaAdminKey` → `[algolia]`) |
| **Endpoints** | API paths, relative paths, in-scope absolute URLs, WebSockets; AST marks real requests (`fetch`, `axios`, `xhr.open`, `new Request`, `location.href = …` …) and resolves constants (`BASE + "/users"`) |
| **Routes** | app pages from React / Vue / Angular route tables and the Next.js build manifest (`[rota]`) |
| **GraphQL** | query / mutation / subscription names (text and compiled `graphql-tag` form) |
| **Cloud services** | Firebase, S3, Azure Blob, GCS … (kept even when out of scope) |
| **Sensitive file references** | `.env`, `backup.zip`, `.sql`, `.pem`, `.git/config` … (optionally verified) |
| **Source maps** | discovered via header / comment / inline / guess; original sources go through the same analysis |
| **Inline scripts** | `<script>` blocks and embedded JSON (`__NEXT_DATA__`, `window.__CONFIG__` …) of the crawled pages — no extra request |

Output: a human-readable report (`result.txt`), a machine-readable one (`result.json`) and optionally SARIF
(`result.sarif`).

> Only use gong against targets you are allowed to test (bug bounty scope / your own systems).

## Install

```sh
go install github.com/umutguvenxyz/gong/cmd/gong@latest
```

A single static binary; no `katana`, `curl`, `jq` or `python3` required (katana is used as a library).
For `-w` (archive sources) `gau` or `waybackurls` are used when present, otherwise a built-in
Wayback Machine client.

## Usage

```sh
gong target.com                           # single target
gong domains.txt -w -l -o result.txt      # list file + archive sources + log file
subfinder -d target.com | gong            # targets from stdin
DEPTH=3 KTIME=10m gong domains.txt -l     # deeper / longer crawl (defaults: DEPTH=2, KTIME=2m)
KTIME=0 gong target.com                   # no crawl time limit
gong target.com/assets/app.js             # a single JS file: no crawl, scan just that file
VERIFY=1 gong target.com                  # check sensitive file references (HEAD + Range 0-2047)
gong target.com --diff yesterday.json     # mark findings that are new since the last scan
gong target.com --sarif                   # also write result.sarif (GitHub code scanning / CI)
gong -h                                   # every flag and setting
```

Positional arguments may be targets, list files or `-` (stdin), mixed. A missing `*.txt/.lst/.list/.csv`
file is an error (a typo is not scanned as a host).

| Flag | Env equivalent | Meaning |
|---|---|---|
| `-o, --output F` | | report file (default `gong_<date>.txt`; JSON next to it) |
| `-l, --log` | | also write `<name>.log` (why each JS was taken/skipped, per-file counts) |
| `-v, --verbose` / `-q, --quiet` | | every crawled URL / only step headers and summary |
| `-w, --passive` | `PASSIVE=1` | archive sources (gau / waybackurls / built-in Wayback), in parallel with the crawl |
| `--noise` | `GURULTU=1` | show noise-labelled findings in the text report too |
| `--verify` | `VERIFY=1` | verify sensitive file references (in-scope only) |
| `--keep-js` / `--no-json` | `KEEP_JS=1` / `JSON=0` | keep downloaded JS / skip JSON |
| `--map-guess` / `--no-ast` | `MAP_GUESS=1` / `AST=0` | try `<js>.map` / disable the AST layer |
| `--depth N` / `--rate N` | `DEPTH` / `RATE` | crawl depth / max requests per second |
| `--no-inline` | `INLINE=0` | don't scan inline `<script>` / embedded JSON of crawled pages |
| `--sarif` | `SARIF=1` | also write `<name>.sarif` (secrets, sensitive files, cloud, GraphQL, source maps; endpoints are not alerts) |
| `--diff F` | `DIFF=F` | previous JSON report: findings missing from it are tagged `[yeni]` (JSON `"new": true`, `summary.new`) |
| `--ignore F` | `IGNORE_FILE=F` | suppression rules (default `./.gongignore`; `""` disables) |

All environment variables of the bash version work with the **same name and meaning**
(`DEPTH CONC KPAR KTIME DL_JOBS KEEP_JS VENDOR_RE VENDOR_PATH_RE INFRA_RE GURULTU KATLA_ESIK KATLA_ORNEK
PASSIVE P_MAXTIME SCOPE_ONLY CLOUD_RE STRICT MODULE_NS_RE SECRET_ROOTS SECRET_NAME_DENY SENS_RE SENS_DOCS
MIN_JS_SIZE MAX_JS_SIZE MAP_GUESS MAP_SKIP_VENDOR MAX_MAP_SIZE JSON VERIFY VERIFY_MAX VERIFY_RATE API_RE
NOISE_RE SECRET_RE SECRET_ASSIGN_RE UA`). Rules: a value starting with `+` **appends** to the default
list, `""` **disables** the rule (where the bash version did, i.e. `${X-default}` variables), anything else
replaces it. `BEAUTIFY`/`BEAUTIFY_MAX` are accepted and ignored (results never depended on beautifying).
New: `RATE` (requests/second for crawl + downloads), `AST`, `AST_MAX`, `INLINE`, `SARIF`, `DIFF`, `IGNORE_FILE`.
Every variable is listed in `gong -h`.

### `.gongignore`

Silences known false positives without deleting them: a matching finding gets the noise label `gongignore`
(hidden in the text report, visible with `--noise`, kept in JSON). One rule per line, `#` comments:

```
^/static/                         # any type: Go regex on the value
endpoint: ^/assets/
secret: AKIAIOSFODNN7EXAMPLE      # only secrets
secret/atama: ^recaptcha          # only secrets of category "atama"
```

Types: `secret endpoint websocket cloud sensitive_file graphql`. Suppressed sensitive files are never verified.

## Report

```
## 1) OLASI SECRET / TOKEN
  [yuksek][aws-key] AKIAIOSFODNN7EXAMPLE                   <= http://127.0.0.1:18766/js/app.js
  [orta][atama] clientSecret: "Qw7Er9Ty2Ui4Op6As8Df"       <= http://127.0.0.1:18766/js/app.js
  [supheli][atama] password: "Deneme54"                    <= http://127.0.0.1:18766/js/app.js

## 2) API YOLLARI / ENDPOINTLER  (domain bazli)
===== 127.0.0.1:18766 =====

[http://127.0.0.1:18766/js/app.js]
  [istek] /api/v2/orders?status=open
  /api/users/${id}/profile
  /tr/api/haberler
  [ws] wss://127.0.0.1/socket
#   [katlandi] views/**/*.html: +29 deger daha (ayni kalip; tam liste JSON)

[http://127.0.0.1:18766/_next/static/b1/_buildManifest.js]
  [rota] /dashboard/[teamId]/settings

## 6) GRAPHQL OPERASYONLARI
  mutation DeleteAccount                                   <= http://127.0.0.1:18766/js/app.js
```

(Synthetic example — no real target data.) The text format is **identical to the bash version**:
sections 1–5 (plus section 6, GraphQL), `[level][type]`, `<= url`, `===== host =====`, `[url]  (+N URL: …)`, `[ws]`, `[zayif]`,
`[katlandi]`, `(+N kaynak)`, `[N dosya]`. Report labels stay Turkish, as in the original tool.

- Secret levels: `[yuksek]` known format · `[orta]` secret-like name + strong value · `[supheli]` secret-like
  name + weak value, or ordinary name + strong value.
- An endpoint value is printed **once per domain**; URL variants of the same JS (`?v=`, `#`, `:443`, host
  case) and identical content are merged into one block.
- Folding: more than `KATLA_ESIK` values of the same pattern (`views/**/*.html`, language files
  `./{lang}/*.json` from 3) in one JS → the first `KATLA_ORNEK` are shown; the full list is in JSON.
  Hot-segment and server-side-extension values are never folded.
- Summary numbers are independent of `GURULTU` (noise visibility never changes the counts).
- Inline scripts are reported under their page: `[https://target.com/login (inline)]`; JSON sources carry
  `"via": "inline"` and `#inline-N` (the N-th block of the page).
- With `--diff`, new findings are prefixed `[yeni]` and the header says how many there are.

### JSON

```json
{
  "tool": "gong", "version": "…", "started": "2026-01-01T10:00:00+03:00", "finished": "…",
  "args": "domains.txt -w", "targets": ["target.com"],
  "summary": {"crawled": 0, "js_found": 0, "js_downloaded": 0, "js_unique": 0, "errors": 0, "skipped": 0,
              "inline_scripts": 0, "endpoints": 0, "websockets": 0, "graphql": 0,
              "secrets": {"high": 0, "medium": 0, "suspicious": 0},
              "cloud": 0, "sensitive_files": 0, "source_maps": 0, "endpoints_folded": 0, "noise": 0, "duration_s": 0},
  "findings": [
    {"type":"endpoint","category":"relative","level":"info","value":"/api/x","domain":"target.com",
     "sources":[{"url":"https://target.com/app.js","hash":"…","via":"katana"}],"context":"request"}
  ]
}
```

`type`: `secret endpoint websocket graphql cloud sensitive_file source_map` · optional fields: `noise` (rule name),
`weak`, `context` (`request` / `route` / `import` / `event`), `verify`, `map`, `new`, `sources[].map_source` ·
`via`: `katana passive map inline direct` · `summary.new` only with `--diff`.
The summary numbers are exactly the text report's numbers.

## Design

```
targets ─► scope ─┬─► crawl (katana library) ─┬─► HTML pages ─► inline <script> / JSON ─┐
                  └─► passive (archive) ──────┼─► URL queue ─► filter (3rd-party / infra / vendor)   │
                                              │
                    download worker pool ◄────┘  manual redirects, Content-Type classification, md5 dedup
                            │
                    source map discovery + unpack ─► original sources join the queue
                            │
                    analysis pool (regex base + AST layer) ─► findings per file ◄──────────────────────┘
                            │
                    .gongignore ─► merge (dedup, noise labels, folding, --diff) ─► text + JSON (+ SARIF, log)
```

```
cmd/gong             CLI only
internal/config      Config, env compatibility (one table → loader + -h), defaults as readable Go slices
internal/scope       targets → scope; value/URL → api / cloud / out; URL join
internal/crawl       Crawler interface (katana library, static stub for tests), JS URL filter, passive sources,
                     optional PageSource (HTML bodies the crawler already fetched)
internal/inline      inline <script> / embedded JSON extraction (golang.org/x/net/html tokenizer)
internal/fetch       HTTP client: manual redirects, size limits, rate limiter, Content-Type classification
internal/sourcemap   discovery (header / comment / inline / guess), validation, unpacking
internal/extract     per-file analysis
  regex/             the bash extractor (preprocessing, API_RE candidates, grep context) — always runs
  ast/               tdewolff/parse AST layer: request/route/import/event context, constants, joined paths
  secret/            known formats (fast split-branch matcher) + base64 / Basic decoding + assignment scoring
  framework.go       Next.js build manifest routes, GraphQL operations
  sensitive/         sensitive file references + groups
internal/noise       ALL noise rules — each a named, documented function in a table
internal/report      grouping (union-find), text + JSON + SARIF writers, --diff keys
internal/ignore      .gongignore rules
internal/verify      optional verification (HEAD + Range, content signatures)
internal/runner      pipeline orchestration, logging
```

### Principles

1. **Never lose a true finding.** Suspicious values are pushed down, not deleted: hidden in the text report,
   kept in JSON with `"noise": "<rule>"`, visible again with `--noise`.
2. **No site-specific rules.** Every rule is about standard formats (MIME, IANA time zones, Unicode), well-known
   infrastructure or the most common libraries.
3. **Known-format secrets (`[yuksek]`) are never noise-labelled** — except a PEM header without a body (a library constant).
4. **Names carrying a secret root and paths with a "hot" segment are exempt from noise rules**
   (`api rest rpc ajax graphql v1.. oauth auth login admin upload download export import internal debug swagger actuator`).
5. **Scope discipline.** No request is ever sent to an out-of-scope host: redirects are followed manually and
   stop at the scope boundary; source maps, archive URLs and verification requests are scope-checked;
   verification is off by default. Inline scripts come from pages the crawler already fetched (no new request)
   and only from in-scope pages.

### AST layer

JavaScript is parsed with [`github.com/tdewolff/parse/v2/js`](https://github.com/tdewolff/parse): pure Go (no cgo →
a single cross-compilable binary), ES2020+ with modules, and fast (written for a minifier). tree-sitter would need
cgo; esbuild's parser is an `internal` package and cannot be imported.

The AST is an **enrichment layer on top of the bash regex extractor**, not a replacement: the regex extractor always
runs, so nothing the AST misses (broken JS, JSON, files over `AST_MAX`) is lost. The AST adds:

| AST context | Result |
|---|---|
| `fetch(X)`, `axios.get/post…(X)`, `axios({url:X})`, `axios.create({baseURL:X})`, `$.ajax({url:X})`, `$.get/post(X)`, `xhr.open(m, X)`, `new WebSocket/EventSource/Worker/Request(X)`, `navigator.sendBeacon(X)`, `importScripts(X)`, `window.open(X)`, `location.href = X`, `location.assign/replace(X)`, `this.http.get(X)` | definite endpoint, `context: "request"`, shown **first** in its block with `[istek]`, never dropped/labelled by shape rules |
| `{path: X, component/element/loadChildren/children/redirectTo…}` (React Router, Vue Router, Angular), Next.js `__BUILD_MANIFEST.sortedPages` | app page, `context: "route"`, `[rota]`; Angular's `admin/users` becomes `/admin/users` |
| `import … from X`, `import(X)`, `require(X)`, `define([...])`, `export … from X` | `context: "import"`; relative values labelled `noise: import` |
| `.on/.off/.emit/$emit/addEventListener/subscribe/addAction/…(X)`, `new CustomEvent(X)` | `context: "event"`; relative values labelled `noise: olay` |
| `"/api/" + v + "/users"`, `` `${base}/v2/orders/${id}` `` | joined to `/api/${v}/users`; placeholder-only values (`${t}/${e}`) are dropped |
| `const BASE = "/api"; fetch(BASE + "/users")` | resolved to `/api/users`. Only variables declared **once** and never reassigned are resolved; scoping is exact (a parameter named `BASE` in another function is not confused) |
| `"AK" + "IA…"`, `["sk_", "live_…"].join("")` | the joined constant string is scanned for known secret formats |

Secrets are **always** scanned on the raw file as well; the AST only adds what concatenation hid.

### Noise rules

All in [`internal/noise`](internal/noise), one function per rule, registered in tables; the names below are what
appears in JSON `noise`.

- **Endpoint labels:** `mdn`, `ooxml`, `import`, `olay`, `saat-dilimi`, `mime`, `base64`, `pdf-ad`, `css`,
  `tarayici`, `tarih`, `next-ic` (Next.js `/_app`, `/_error` in the build manifest); `[zayif]` (weak) for
  capitalised word pairs like `Pasif/Aktif`.
- **User labels:** `gongignore` (matched a `.gongignore` rule; any type).
- **Secret labels:** `pem-baslik`, `chunk-hash`, `emoji`, `mime`, `saat-dilimi`, `surum`, `sri`, `public-key`,
  `asn1`, `svg-base64`, `dosya-yolu`, `ifade`, `css-secici`, `html-attr`, `kod-anahtari`, `tanimlayici`, `minify-ad`, `obfuscator`.
- **Endpoint drop rules** (`STRICT=1`, structural garbage that is never a URL): `sadece-sablon`, `base64-blob`,
  `cumle-parcasi`, `tarih-formati`, `requirejs-eklenti`, `kaynak-takma-adi`, `npm-scoped`, `surumlu-paket`,
  `modul-ad-alani`, `moodle-modul`, `magento-modul`, `paket-derleme`, `drupal-kutuphane`, `dil-paketi`,
  `ember-modul`, `istemci-sablonu`, `ikon-id`, `kaynak-agaci`, `bundler-ici`, `modul-semasi`,
  `sveltekit-takma-adi`, `modul-agaci`, `tailwind`, `saat-dilimi`, `svg-data`, `sinif-adi`, `statik-klasor`,
  `kisa-mutlak`, `dojo-topic`, `mvc-parametre`. Values with `?`/`&`/`=`, server-side extensions or hot segments,
  and absolute URLs never reach them.
- **Secret hard rejects:** `kisa`, `non-ascii`, `url-yol`, `sema`, `sablon`, `yer-tutucu`, `harfsiz`,
  `kod-parcasi`, `kelime-dizisi`, `numarali-tanimlayici`, `css-modul`, `sabit-adi`, `nesne-yolu`, `dosya-adi`, `alfabe`.

### Dependencies

| Module | Why |
|---|---|
| `github.com/projectdiscovery/katana` | the crawler the bash version shelled out to, now as a library (same defaults: `-jc`, field scope `rdn`, depth/concurrency/parallelism/duration) |
| `github.com/projectdiscovery/gologger` | only to silence katana's own logger |
| `github.com/tdewolff/parse/v2` | pure-Go JavaScript parser for the AST layer |
| `golang.org/x/net/html` | HTML tokenizer for inline scripts (already a katana dependency) |

Everything else is the standard library (`encoding/json` for JSON — no hand-written escaping). katana is pinned to
v1.4.0, the newest release that builds with Go 1.24/1.25 without a toolchain download.

## Differences from the bash version (deliberate)

- **AST layer**: `context` field in JSON, `[istek]` entries first in their block, joined paths
  (`/api/${v}/users`), constants, routes, more precise import/event context.
- **More detection**: ~50 known secret formats instead of 9, base64 / Basic-auth decoding, service-tagged
  assignments, GraphQL operations (section 6), Next.js routes, inline scripts. With `AST=0` the endpoints equal
  the bash version; secrets differ only by additions (new formats, decoded values) and by the category of
  assignments whose name contains a service (`[stripe]` instead of `[atama]`, same level).
- **New outputs**: SARIF, `--diff`, `.gongignore`.
- **Direct JS targets**: a target whose path ends in `.js` / `.mjs` / `.cjs` (`target.com/assets/app.js`) is not
  crawled; it is downloaded and analysed as is (`"via": "direct"`, no vendor filter). It can be mixed with other targets.
- **Safer crawl defaults**: `DEPTH=2` (bash: 3) and `KTIME=2m` per target (bash: unlimited). Depth 3 plus JS
  scraping can mean thousands of requests on large or SPA sites; use `DEPTH=3 KTIME=0` for the old behaviour.
- **Passive URLs are scope-checked** before any request (archives can return other hosts); liveness check is
  built in (GET, status 200) instead of requiring `httpx`.
- **Deterministic output**: rows are ordered by queue position, not by worker completion order.
- **Counts are fully independent of `GURULTU`** (the bash version could count noise duplicates as folded with `GURULTU=1`).
- JSON `sources` list the URLs of the contents that actually contained the finding; a `version` field is added.
- New secret label `dosya-yolu`: a query-carrying file path assigned to an ordinary name
  (`php: "get_data.php?id=1"`) is an endpoint, not a secret; the bash version reported it as `[supheli]`.
- The `[N farkli hedefte ayni]` note for high secrets maps hosts to scope targets ignoring ports.

## Performance

Synthetic corpus, 80 files / 14.3 MB, local server, Apple M1 (8 cores):

| | time |
|---|---|
| bash version | 10.4 s |
| Go, `AST=0` | 1.8 s |
| Go, `AST=1` | 1.9 s |

Hot paths avoid regex where a hand-written scanner is exact (base64 stripping and literal scanning,
segment-split candidate search for the default `API_RE`). `SECRET_RE` is split at its top-level `|`: branches
with a literal prefix (`AKIA`, `ghp_`, `sk-ant-` …) are located with `bytes.Index` and matched only there, the
rest run as one small regex; the merge keeps exact `grep -o` semantics (leftmost, longest, non-overlapping).
Matching ~50 formats this way is faster than the single 9-branch regex of the first version.

## License

MIT — see [LICENSE](LICENSE).
