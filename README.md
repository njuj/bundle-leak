# bundle-leak

**Find what your web app ships to every visitor that it shouldn't.** Every browser downloads your JavaScript bundles, and often your source maps along with them. AI-built and rushed apps routinely put a Supabase `service_role` key, an OpenAI key or a database URL in there. bundle-leak reads exactly those files, either from a live site (fetching only what a browser would) or from your build folder before you deploy. It finds the secrets, traces each one back to the original source line through the source map, and tells you what the key unlocks. Pure Python standard library, zero dependencies.

[![ci](https://github.com/njuj/bundle-leak/actions/workflows/ci.yml/badge.svg)](https://github.com/njuj/bundle-leak/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-00ff9c?labelColor=0b0f17)
![deps](https://img.shields.io/badge/dependencies-0-00ff9c?labelColor=0b0f17)
![rules](https://img.shields.io/badge/rules-28_providers_+_maps_+_env-00ff9c?labelColor=0b0f17)
![license](https://img.shields.io/badge/license-MIT-00ff9c?labelColor=0b0f17)

<p align="center"><img src="docs/banner.svg" width="100%" alt="bundle-leak: how it works"/></p>

<p align="center"><img src="docs/demo.svg" width="100%" alt="bundle-leak running in a terminal"/></p>

```text
$ bundle-leak examples/demo-dist
 bundle-leak v0.3.1  ·  demo-dist  ·  4 file(s), 1 KB  ·  1 source map(s)  ·  0.0s

 FINDINGS
  CRITICAL   Environment file inside the build output
             └ .env
               .env   everything in the output folder is served to the public
               Delete it from the output, rotate every secret it holds, and fix the build step that copied it.
  CRITICAL   Live secret API key (Stripe / Clerk format)
             └ .env:2:19
               sk_live_wSWw…(40)…8lWx
               Revoke and rotate it now (it is public already), then move the call that needs it to a server.
  CRITICAL   OpenAI API key
             └ assets/index-Bq3xK9.js:1:138  →  src/config.ts:1:14
               sk-proj-D9c_…(64)…JJra
               Anyone can spend on this account. Revoke and rotate it now (it is public already), then move the call that needs it to a server.
  CRITICAL   Supabase service_role key
             └ src/lib/supabase.ts:5:4  (inside assets/index-Bq3xK9.js.map)
               assets/index-Bq3xK9.js:1:260  →  src/lib/supabase.ts:5:3
               eyJh…(219)…nRA3   role=service_role · ref=qwhxkzlpmyrtvbnsdfga · iss=supabase
               A service_role key bypasses Row Level Security: anyone can read and write every table. Revoke and rotate it now (it is public already), then move the call that needs it to a server.
  MEDIUM     Source maps expose the original code of 2 file(s)
             └ assets/index-Bq3xK9.js.map
               2 app file(s)   1 map(s): 1 declared · notable: src/config.ts, src/lib/supabase.ts
               Stop deploying .map files (or keep them behind auth / upload them to your error tracker and delete them from the build), e.g. Vite build.sourcemap: false, Next.js productionBrowserSourceMaps: false.
  LOW        API key shipped through a public variable: VITE_OPENAI_API_KEY
             └ assets/index-Bq3xK9.js:1:117
               VITE_OPENAI_API_KEY = sk-proj-D9c_…(64)…JJra   fine for publishable / browser keys, a leak for anything else
  LOW        Internal hostnames or private IPs in the shipped code
             └ assets/index-Bq3xK9.js
               10.0.4.12   they map your network for whoever reads the bundle

 PUBLIC ENV VARIABLES (in the bundle)
   VITE_OPENAI_API_KEY  (value inlined)
   VITE_SUPABASE_URL  (value inlined)

 ATTACK SURFACE
   Supabase project             qwhxkzlpmyrtvbnsdfga.supabase.co
   API route                    /api/admin/users

 4 critical  ·  1 medium  ·  2 low
```

That is the build output of a typical AI-built app (`python examples/make_demo.py`; every key in it is fake and generated at run time). The Supabase key is a JWT. bundle-leak decodes its claims offline and sees `role=service_role`, the key that bypasses Row Level Security. A Supabase *anon* key in the same place is reported as `info`, because it is meant to be public. The source map exposes the original files, so the key is traced to `src/lib/supabase.ts` line 5, right under the `// TODO: move this to the server before launch` comment that shipped with it. And the `.env` someone dropped into `public/` was copied into the output, so it would be served next to the app.

## Why this matters

* Frameworks copy every `NEXT_PUBLIC_*`, `VITE_*` and `REACT_APP_*` variable into the JavaScript at build time. Someone hits an "undefined" error, renames `OPENAI_API_KEY` to `VITE_OPENAI_API_KEY`, the error goes away, and the key ships to every visitor.
* Source maps are on by default in many setups. With `sourcesContent` they hand out your original code, comments included. Vite's `sourcemap: 'hidden'` removes the `//# sourceMappingURL` comment but still writes the `.map` file, so the code stays one guessable URL away (`index-abc.js.map`). bundle-leak checks that URL too.
* A secret scanner on your Git repository never sees any of this, because the leak happens at build time.

## What it checks

| | |
|---|---|
| **Secret keys** (28 rules) | Supabase `service_role` JWTs and `sb_secret_` keys, OpenAI, Anthropic, AWS key pairs, Stripe / Clerk live and test secrets, GitHub, npm, SendGrid, Slack tokens and webhooks, Discord webhooks, Telegram bots, Hugging Face, Groq, xAI, Replicate, Shopify, Mapbox secret tokens, Google OAuth secrets, Mailgun, Twilio, Azure Storage connection strings, private keys (only with key material), database URLs and URLs with passwords, plus generic `password = "…"` assignments when the value is random-looking |
| **Public-by-design keys** | Firebase web config, Supabase anon keys, Stripe / Clerk and Supabase publishable keys and Mapbox public tokens are recognised and *not* raised as leaks, also when they sit in a `VITE_`-style variable (`info`). A Google key right after the code that loads Maps is `low` and labelled as a browser key: it is safe only when restricted to your referrers, which bundle-leak cannot check without using the key. Any other Google API key is `medium` |
| **Public env vars** | every `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` / `EXPO_PUBLIC_` … variable in the bundle, and an alarm when its *name* says secret (`VITE_SUPABASE_SERVICE_ROLE_KEY`, `NEXT_PUBLIC_DATABASE_URL`) |
| **Source maps** | declared, inline (`data:`), sent in a `SourceMap` header, or *hidden* (served but not referenced). The original files inside them are scanned too, `node_modules` excluded |
| **Files a deploy should never serve** | `/.env` (and `.env.local`, `.env.production` …), `/.git/HEAD` and `/.git/config`, `.npmrc`, `.htpasswd`, `docker-compose.yml`, `backup.zip`-style archives and `.DS_Store`, at the site root and in the app's folder. Each is recognised by its **content**, so an SPA that answers every path with its `index.html`, or a host that sends 200 "Not Found", never produces one. A served `.env` is reported with its variable *names* only, and its secrets go through the same detectors as the bundles |
| **Attack surface** | internal hosts and private IPs, staging and dev hosts, the backend services the app talks to (Supabase, Firebase, S3, Cloud Run …), API routes such as `/api/admin/*` |

## How it reads a live site

* It fetches the page, its `<script>` and `modulepreload` files, then every chunk those scripts can load. Lazy chunks never appear in the HTML, so it reads them out of the JavaScript statically: ES `import()`, Vite's `__vite__mapDeps` lists, the Next.js build manifest, and webpack's runtime chunk table (`"static/chunks/"+e+"."+{42:"abcd…"}[e]+".js"`), rebuilt into real URLs. Nothing is executed.
* **Polite by construction.** It only sends GET requests, only on the same site by default (`--scope`), within a request budget (400 by default), with every body capped (also after gzip). Redirects are followed only while they stay in scope. The User-Agent says what it is. A host that answers every path with its `index.html` (most SPA hosts do) is recognised, so a guessed `.map` URL never produces a false "exposed".
* **Bounded in time.** A read waits at most `--timeout` (15 s) and a whole answer at most four times that, so a server that drips a byte at a time (in the status line, the headers, the body or a redirect) cannot hold the scan. After `--max-time` (300 s) nothing new is fetched and the report says it is incomplete.
* Even with `--scope any`, a page or a redirect never sends it to loopback, private, link-local, shared or unspecified addresses (a cloud metadata endpoint, `*.internal`, `0.0.0.0`), in any spelling (`2130706433`, `127.1`, `0x7f.1`), unless the scan started on one.
* **17 extra requests, by default.** After the bundles it asks for the well-known files above (one GET each, in the request budget). `--no-file-probe` turns that off.
* Third-party scripts (CDNs, analytics) are listed but never fetched.

## A file that should never have been deployed

The most common leak is not in the bundle at all: a `.env` that ended up in the web root, or a whole project folder
rsynced to the server, `.git` included. On a live site bundle-leak asks for those paths and checks what comes back:

```text
$ bundle-leak http://127.0.0.1:50804/

 bundle-leak v0.3.1  ·  http://127.0.0.1:50804/  ·  6 file(s), 75 KB  ·  19 request(s)  ·  0.1s

 FINDINGS
  CRITICAL   Database URL with a password
             └ .env.production:1:30
               postgres://shop:•••@db.internal   postgres://shop:•••@db.internal
               Change the password and keep connection strings on the server.
  CRITICAL   Environment file served to anyone
             └ .env.production
               DATABASE_URL, STRIPE_SECRET_KEY, SESSION_SECRET, SMTP_HOST   anyone can download it from the site
               Remove it from the web root, rotate every secret it holds (it is public already), and fix the deploy step that copied it.
  CRITICAL   Live secret API key (Stripe / Clerk format)
             └ .env.production:2:19
               sk_live_fjkk…(40)…DV1v
               Revoke and rotate it now (it is public already), then move the call that needs it to a server.
  HIGH       Archive of the site served
             └ backup.zip
               76,124 bytes   anyone can download it from the site
               Delete it from the web root: archives like this usually hold the source and its config.
  HIGH       Git repository served: source code and history can be downloaded
             └ .git/HEAD
               .git/config
               ref: refs/heads/main   anyone can download it from the site
               Block /.git/ on the server and stop deploying it; tools such as git-dumper rebuild the whole repository, history and old secrets included, from these files.

 ATTACK SURFACE
   API route                    /api/cart

 3 critical  ·  2 high
```

That is the test server from [`tests/test_exposed.py`](tests/test_exposed.py) set up as a shop (fake keys). It answers every
other path with its `index.html`, like Netlify or Vercel would, and none of those answers is reported. The `.git/HEAD`
and `.git/config` hits are one finding: it is one repository. Pointed at a build folder, the same checks run on the
files themselves (a `.git` folder or an `.npmrc` inside `dist/`).

## Proof that it works

| Check | Result |
|---|---|
| unit, end-to-end and CLI tests | **105** (plus 2 real-build tests in CI; one more needs FIFOs, so it runs on Linux and macOS, and one needs Windows paths) |
| hostile servers, maps, bundles and build folders ([`tests/test_hostile_input.py`](tests/test_hostile_input.py)): broken HTTP, a server that drips, decompression bombs, deep and forged source maps, bundles packed with key prefixes, terminal escapes | every one bounded and reported, none crashes the scan; 33 of these 37 tests fail on 0.2.0, the other 4 pin behaviour it already had or need FIFOs |
| exposed files: a live site with `.env`, `.git` and a backup zip; an SPA that answers everything with 200; a host that answers everything with 200 "Not Found"; Python's own `http.server` serving the demo build | every real file found, nothing reported on the fallback hosts, nothing requested with `--no-file-probe` |
| live-site tests against a local server that behaves like production hosting: a Vite app with declared and hidden maps, gzip, a redirect off-site, an SPA fallback; and a Next.js app with webpack chunks and a build manifest | every key found, every chunk discovered, nothing fetched off-site, no file fetched twice |
| **a real production build**: esbuild bundles, splits, minifies and writes source maps, in CI | keys found in the output and traced back to `src/admin.js:1` and `src/main.js:2` |
| source-map decoder on 4 real webpack / esbuild maps (7 MB) | 96.4% of 3,485 string literals map onto an original line holding that literal; the rest are strings the compiler wrote itself (e.g. `"continue"` from async/await down-levelling) |
| false positives on **211.6 MB of real production JavaScript** (VS Code's own bundles, 782 files) | **0 critical, 0 high**. The two findings are real: a hard-coded OAuth client secret (medium; desktop apps ship these on purpose) and internal addresses such as the cloud metadata IP (low). 72 s |

All fake keys in the tests are assembled at run time from pieces ([`tests/fakes.py`](tests/fakes.py)), so this repository contains no secret-shaped string for secret scanners (or GitHub push protection) to trip over.

## Usage

```bash
pip install git+https://github.com/njuj/bundle-leak

bundle-leak dist/                              # before you deploy: Vite dist/, Next.js .next/, CRA build/
bundle-leak https://app.example.com            # a live site you own or may test
bundle-leak dist/ --sarif bundle-leak.sarif    # for GitHub code scanning
bundle-leak dist/ --json | jq '.findings[] | select(.severity=="critical")'
```

| Option | |
|---|---|
| `--fail-on SEVERITY` | exit 1 when a finding is at least this severe (default `high`): drop it into CI after `npm run build` |
| `--min-severity SEVERITY` | hide findings below this |
| `--json` · `--sarif FILE` | machine-readable output; SARIF 2.1.0 shows findings inline in GitHub |
| `--show-secrets` | print secrets in full (they are redacted by default: `sk_live_51Hx…(107)…Qx9w`) |
| `--include-libraries` | also report hits that a source map attributes to `node_modules` |
| `--scope site\|host\|any` | which hosts a live scan may fetch (default: the same site) |
| `--max-requests N` · `--timeout S` · `--concurrency N` | politeness limits for live scans |
| `--max-time S` | stop fetching after this long (default 300) and report what was read, marked incomplete |
| `--no-map-probe` | fetch only the source maps the bundles declare |
| `--no-file-probe` | do not ask for `/.env`, `/.git/HEAD` and the other files a deploy should never serve |
| `--header 'Name: value'` | e.g. a session cookie for a staging site you own |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` a target could not be scanned (a URL that gave
nothing, or a target that is neither a URL nor a folder), a bad option or `--header`, or an unexpected error (its
traceback, escaped, on stderr). With several targets, a target that cannot be scanned is named on stderr and the
others are still scanned and reported; the exit code is then `2`, whatever was found. In `--json` output that target
is an entry with `error` and `complete: false` and no findings. When no target could be scanned nothing is printed
on stdout and no SARIF file is written. SARIF lists the scanned targets only.

The JSON report (`schema_version: 2`) is additive over 0.2.0: `complete` is false when a limit cut the
scan short (`limits_hit` names it) or a file could not be read (`unread_files` names it), and every finding carries a `confidence` and a `basis` (below). SARIF results carry the confidence in
`properties`.

In GitHub Actions, after your build step:

```yaml
- run: pip install git+https://github.com/njuj/bundle-leak
- run: bundle-leak dist/ --sarif bundle-leak.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: bundle-leak.sarif }
```

## How sure is it

Severity says what a key unlocks; confidence says how sure the rule is that the thing is what its title says.

| Confidence | Rules | Basis |
|---|---|---|
| high | Supabase, OpenAI, Anthropic, AWS, Stripe, GitHub, npm, SendGrid, Slack, Discord, Hugging Face, Groq, xAI, Replicate, Shopify, Mapbox, Google, Azure; JWTs; private keys; URLs with a password; served `.env`, `.git` and the other probed files; source maps | the provider's documented format with its fixed prefix; claims that decode; key material after the PEM header; a password in the user-info part; the file's content, not only its name |
| medium | Telegram, Mailgun, Twilio; a JWT whose claims could not be read; secret-named public variables; internal hosts | a short or generic prefix other strings can share; the three-part JWT format alone; the variable's name alone; a private address or a name that only resolves inside a network |
| low | `password = "…"`-style assignments; key-named public variables; staging and dev hosts | a secret-sounding name with a random-looking value; a name; a label in the host name |

bundle-leak never sends a key anywhere to test it, so "high" means the format is unmistakable, not that the key works.

## Safety and limits

* **Read-only.** GET requests for the files a browser would download plus the 17 probed paths, never a key it finds. The secret in a finding is redacted in the text, JSON and SARIF reports unless `--show-secrets` is given, and so are env values in the JSON report, a password or key inside a URL the report lists as a host example, and a key inside a third-party script URL. The URL of a file it fetched is shown as it is.
* **Terminal safety.** File names, source paths, URLs and values from the scanned app are printed with control characters and bidi overrides escaped (`\x1b`, `\u202e`), so a page cannot move the cursor, hide a line, rename the terminal or fake a finding with a newline. Escaping goes by Unicode category: every control, format (bidi, zero-width, tag characters), line or paragraph separator, lone surrogate and code point unassigned in the running Python's Unicode; private-use characters are not escaped.
* **Bounded work:**

  | Limit | Value |
  |---|---|
  | requests per live scan | `--max-requests`, 400 (redirects, at most 5 per request, are not counted) |
  | one answer | 25 MB, also after gzip / deflate; a read waits `--timeout` (15 s), the whole answer four times that |
  | one live scan | `--max-time`, 300 s |
  | scripts held in memory | `--concurrency` (4) at a time |
  | a file in a build folder | 50 MB; a probed file (`backup.zip`, `.DS_Store` …) is read up to its first 1 MB |
  | one JWT | claims are read up to a token of 1,048,576 characters; nested more than 100 deep, only the top-level claims are read |
  | sources in one source map | 100,000 (index maps nested deeper than 8 are not read) |

  A limit that is hit (the request budget, `--max-time`, an answer cut at 25 MB or at its time limit, a build file over 50 MB, sources past 100,000, index maps nested past 8) is listed in the report as `limit reached, the scan is incomplete` and in the JSON `limits_hit`, with `complete: false`. The exit code follows the findings either way: if a partial scan should fail your CI, check `complete`.

  A JWT is never passed over for its length or nesting: when its claims cannot be read, it is a `low` "JSON Web Token" finding marked `unverified`. It may be a `service_role` key, so decode it yourself. A placeholder in the shape of a JWT gets the same finding.

  A file that could not be read (no permission, a path too long for Windows, larger than 50 MB, a folder that cannot be listed, a script answered with an error other than 404, a declared source map with a server or connection error) also gives `complete: false`. It is listed in the JSON `unread_files`, with the reason in `errors`. A refused source map (4xx) and a map outside the folder are not counted.
* **Build folders.** Only regular files are read (a FIFO or device named `app.js` is skipped). A `sourceMappingURL` that points outside the folder is not read, and not even looked up (on Windows, looking up `\\host\share\x.map` would contact that host): that map is not part of the deploy. A root-relative one (`/assets/app.js.map`) is looked up in the folder.

## Limits, plainly

* It finds secrets by their documented formats. A key with no recognisable format only shows up if it is assigned to a secret-sounding name and looks random.
* The file probe asks for 17 fixed paths at the site root and the app's folder. It does not guess other names (`.env.old`, `site-2024.tar.gz`) or crawl directory listings.
* It reads what the server sends. Code that only exists after login is out of reach unless you pass a `--header` for a site you own.
* Without the Public Suffix List, the "same site" check treats the last two labels as the site (three for `co.uk`-style names). Use `--scope host` to be strict.
* A finding means the secret is public **now**. Removing it from the next build does not undo that, so rotate it.
* Scope is checked on host names, not on the addresses they resolve to: a public name that points at a private address is fetched like any other host in scope.
* An answer shorter than its `Content-Length` is read as it is, without a note.
* The TLS handshake is bounded by `--timeout` per read, not by the whole-answer limit.
* The HTML of a page is read with Python's `html.parser`. On Python 3.12.10 it is very slow on some malformed pages (16 KB of repeated `<a ` took 9.8 s); 3.14.10 and 3.15.3 read the same page in 0.01 s. Run it on a current Python patch release.

## Use responsibly

Scan your own apps, or apps you are allowed to test. bundle-leak only downloads public files a browser would download, never tries a key it finds, and redacts secrets in its output.

## License

MIT
