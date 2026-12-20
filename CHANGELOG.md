# Changelog

## 0.3.0

### Security
- A hostile server could end the scan: a malformed status line or more than 100 headers raised an
  exception that nothing caught. Both are now an error on that file, and the scan goes on.
- A server that sends one byte every few seconds passed every socket timeout and held the scan for as
  long as it liked (still running after 150 s with `--timeout 5`). A whole answer now gets four times
  `--timeout` (20 s there), and `--max-time` (300 s) ends the fetching for the whole scan.
- With `--scope any`, a page or a redirect could send the scan to `169.254.169.254`, `127.0.0.1` or a
  `*.internal` name. Those addresses are now out of scope unless the scan started on one.
- A page made of unclosed `<script>` tags kept a regex busy for minutes (200,000 of them: more than
  150 s); the page is now read in one pass (0.3 s).
- Source maps: JSON nested 100,000 deep raised `RecursionError`, and so did a JWT in a bundle with claims
  nested 3,000 deep (on Python 3.12; 3.14 parses that depth); a map with a list where an object belongs
  raised `AttributeError` or `TypeError`. Each ended the scan.
  They are now not a map, not claims, or a skipped section. Index maps were re-serialised at every
  level (a 2 MB map nested 7 deep peaked at 31 MB, 50 deep at 204 MB; now 2 MB), and index maps nested
  deeper than 8 are not read. A map is read up to 100,000 sources (4 million empty ones took 53 s and
  402 MB; now 2 s and 43 MB). An index-map lookup compared every position with every section (20,000 of
  each: 43 s; now 0.2 s). A VLQ value grew a big integer for as long as its continuation bits went on
  (200,000 characters: 3.6 s, growing with the square of the length); values past 32 bits are rejected.
- Detectors searched a window around every anchor hit, so a bundle packed with anchors cost
  anchors x window: 256 KB of repeated `eyJ` took 13.9 s, `sk.eyJ` 8.6 s, `://` 5.5 s. Overlapping
  windows are now searched once: 2 MB of any rule's anchor takes at most 1.8 s, and the six largest
  VS Code bundles (56 MB) take the same time as before (3.3 s). Public env variables had the same problem
  (2 MB of `VITE_`: 42 s; now 0.4 s).
- Scripts of one discovery wave were all held in memory before any was scanned (15 scripts of 20 MB:
  400 MB peak). They are now read `--concurrency` at a time (263 MB).
- Terminal injection: names, paths, URLs and values from the scanned app reached the text report with
  escape sequences, bidi overrides and newlines intact, so a source map could clear the screen, rename the
  terminal or add a fake finding line. They are now shown escaped (`\x1b`, `\u202e`, `\x0a`).
- The JSON report held secrets in full without `--show-secrets`: env values (`VITE_OPENAI_API_KEY`), and
  a password or a key inside the URL kept as a host example. A key in a third-party `<script src>` URL was
  printed in full in the third-party list. All are redacted now unless `--show-secrets` is given.
- Build folders: a `sourceMappingURL` such as `../../elsewhere/x.map` made the scan read a file outside
  the folder; such a map is now skipped with a note. A FIFO named like a script was opened for reading, which
  waits for a writer (Linux, macOS; not run against 0.2.0 here); only regular files are read. A probed file such as `backup.zip` was read whole before
  its first 1 MB was used (300 MB file: 301 MB peak; now 2 MB).

### Detection
- A Stripe / Clerk or Supabase publishable key or a Supabase anon key in a `VITE_`-style variable was
  reported as "API key shipped through a public variable" (`low`); it is now `info`, "Publishable key in
  a public variable". A secret-format key in such a variable is reported as before.
- A Google key next to the Maps loader (`maps.googleapis.com/maps/api/`, `google.maps.`, a `mapsApiKey`
  name) is `low`, "Google Maps API key", and says it is safe only when restricted to your referrers,
  which bundle-leak cannot check without using the key. Other Google keys stay `medium`.
- The page's own HTML is now scanned with its `<script>` tags in place (script bodies are still scanned
  on their own), so a key in a `<script src>` URL is found, and a hit after a script keeps its real line
  number.
- A root-relative `sourceMappingURL` (`/assets/app.js.map`) in a build folder is looked up in the
  folder; it was looked up at the root of the file system and missed.
- Every finding has a `confidence` (high, medium, low) and a `basis` that says why the rule matched;
  the README table lists them per rule.
- Regression check against 0.2.0 on the demo build, a corpus of every key format in seven contexts,
  VS Code's shipped bundles (99 MB), npm's own source and the test suite's live Vite, Next.js and
  exposed-files sites: the same findings, apart from the publishable-key label above.

### Known limitations
- Scope is checked on host names, not on the addresses they resolve to.
- Redirects (at most 5 per request) are not counted in `--max-requests`.
- An answer shorter than its `Content-Length` is read as it is, without a note.
- The page is parsed with Python's `html.parser`, which is very slow on some malformed pages on
  Python 3.12.10 (16 KB of repeated `<a `: 9.8 s) and not on 3.14.10 or 3.15.3 (0.01 s).
- Memory grows with the size of the scripts being scanned times `--concurrency` (4 scripts of 20 MB at a
  time: 263 MB peak; one 25 MB answer: 125 MB).

### Output
- JSON `schema_version: 2`, additive: `complete`, `limits_hit`, and per finding `confidence` and
  `basis`. SARIF results carry `confidence` in `properties`.
- `--max-time SECONDS` (default 300). `--timeout` is now documented as per read, with four times it for
  a whole answer.
- A limit that cuts the scan short is printed as `limit reached, the scan is incomplete: …`; this replaces
  the request-budget note.

## 0.2.0
- Files a deploy should never serve: `.env`, `.git`, `.npmrc`, `.htpasswd`, `docker-compose.yml`,
  archives and `.DS_Store`, recognised by their content.

## 0.1.0
- First release.
