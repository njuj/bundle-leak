# Changelog

## 0.3.2

### Fixed
- A JWT longer than about 8,200 characters, or with claims nested too deeply for `json.loads` (about 1,000 levels on
  Python 3.10, 3,000 on 3.12), gave no finding at all, even with the role `service_role`. The whole token is now
  matched, and past 100 levels the top-level claims are still read, the same way on every Python version. A number of
  thousands of digits or a byte that is not UTF-8 in the claims no longer hides the role either.
- A JWT whose claims cannot be read (not JSON, or a token over 1,048,576 characters) is now a `low` "JSON Web Token"
  finding marked `unverified`, with confidence `medium`. Before, it was dropped without a word. A placeholder in the
  shape of a JWT (`eyJhbGci....eyJxxxx....xxxx`, each part long enough) therefore gives this `low` finding too, where
  it gave none.
- A scan that could not read a file still said `complete: true`. It now says `complete: false`, and the new JSON key
  `unread_files` names each one: a file or folder that cannot be opened, a script answered with an error other than
  404, a declared source map with a server or connection error. A file over 50 MB is in `unread_files` as well as in
  `limits_hit`. The text report says so too. A folder that could not be listed was not mentioned at all before.
- A `.git` folder whose `HEAD` cannot be examined, and a file Windows lists but does not find (a path of 260 or more
  characters without long-path support), are named in `unread_files`. Only a symbolic link to nothing is passed over;
  a Windows junction to nothing is named too.
- A NUL character in a `sourceMappingURL` ended the scan of a build folder with a `ValueError` on some Python versions
  (seen on 3.12). That map is now listed in `errors` as not a file name, and the scan goes on.

### Changed
- With several targets, a target that cannot be scanned (a URL that gave no assets, or neither a URL nor a folder)
  no longer ends the run. It is named on stderr as before, the other targets are still scanned and printed, and
  the exit code is `2`. In `--json` it is an entry with `error` and `complete: false`. Before, the run stopped
  there with `2` and the reports of the targets already scanned were not printed. A single target that cannot be
  scanned behaves as before: nothing on stdout, exit `2`.
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which reads
  as findings. It now exits `2`, the error code, with the traceback (escaped) on stderr.

### Security
- Text from the scanned app (file names, source paths, URLs, values) is escaped for the terminal by Unicode
  category, not by a list of ranges: every control (Cc), format (Cf: bidi marks, zero-width and tag characters,
  U+00AD, U+061C), line or paragraph separator (Zl, Zp), lone surrogate (Cs) and code point unassigned in the
  running Python's Unicode (Cn) is shown as `\xNN`, `\uNNNN` or `\UNNNNNNNN`. Before, among others, tag characters,
  U+00AD, lone surrogates and unassigned code points reached the terminal raw. Private-use characters stay as they
  are; JSON output is unchanged.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.

## 0.3.1

### Output
- The status symbols in the text report are gone; the severity word carries the level, and titles stay
  in the same column. JSON and SARIF output are unchanged.

## 0.3.0

### Security
- A hostile server could end the scan: a malformed status line or more than 100 headers raised an
  exception that nothing caught. Both are now an error on that file, and the scan goes on.
- A server that sends one byte every few seconds passed every socket timeout and held the scan for as
  long as it liked (still running after 150 s with `--timeout 5`). A whole answer now gets four times
  `--timeout` (20 s there), and `--max-time` (300 s) ends the fetching for the whole scan. The limit
  covers the status line, the headers and redirects: headers sent a line every 0.3 s, or a redirect
  whose body came a byte every 0.3 s, held a scan with `--timeout 0.5` for 12 s, as long as the server
  went on; now 2.2 s and 0.1 s. A redirect's body is no longer read at all.
- With `--scope any`, a page or a redirect could send the scan to `169.254.169.254`, `127.0.0.1` or a
  `*.internal` name. Those addresses are now out of scope unless the scan started on one, and so are
  `0.0.0.0`, `::`, the shared range `100.64.0.0/10` and the numeric spellings the system resolver
  accepts (`2130706433`, `127.1`, `0177.0.0.1`, `0x7f.1`).
- A page made of unclosed `<script>` tags kept a regex busy for minutes (200,000 of them: more than
  150 s); the page is now read in one pass (0.3 s).
- Source maps: JSON nested 100,000 deep raised `RecursionError`, and so did a JWT in a bundle with
  claims nested 3,000 deep (on Python 3.12; 3.14 parses that depth); a map with a list where an object
  belongs raised `AttributeError` or `TypeError`, and a section offset of `1e999` raised
  `OverflowError`. Each ended the scan. They are now not a map, not claims, or a skipped section. Index
  maps were re-serialised at every level (a 2 MB map nested 7 deep peaked at 31 MB, 50 deep at 204 MB;
  now 2 MB), and index maps nested deeper than 8 are not read (the report says so). A map is read up to
  100,000 sources (4 million empty ones took 53 s and 402 MB; now 2 s and 43 MB). An index-map lookup
  compared every position with every section (20,000 of each: 43 s; now 0.2 s). A VLQ value grew a big
  integer for as long as its continuation bits went on (200,000 characters: 3.6 s, growing with the
  square of the length); values past 32 bits are rejected.
- Detectors searched a window around every anchor hit, so a bundle packed with anchors cost anchors x
  window: 256 KB of repeated `eyJ` took 13.9 s, `sk.eyJ` 8.6 s, `://` 5.5 s. Overlapping windows are now
  searched once: 2 MB packed with any of 37 anchors, alone or followed by letters, digits, dashes or
  underscores, takes at most 0.9 s, and the six largest VS Code bundles (56 MB) take the same time as
  before (3.3 s on 0.2.0, 3.1 s now). A secret-sounding name between runs of dashes (`-secret---…`) cost
  the hard-coded-secret rule one try per dash: 2 MB took 85.8 s; now 0.1 s. Public env variables had the
  same problem (2 MB of `VITE_`: 42 s; now 0.4 s).
- Scripts of one discovery wave were all held in memory before any was scanned (15 scripts of 20 MB: 400
  MB peak). They are now read `--concurrency` at a time (263 MB).
- Terminal injection: names, paths, URLs and values from the scanned app reached the text report with
  escape sequences, bidi overrides and newlines intact, so a source map could clear the screen, rename
  the terminal or add a fake finding line. They are now shown escaped (`\x1b`, `\u202e`, `\x0a`).
- The JSON report held secrets in full without `--show-secrets`: env values (`VITE_OPENAI_API_KEY`), and
  a password or a key inside the URL kept as a host example. A key in a third-party `<script src>` URL
  was printed in full in the third-party list. All are redacted now unless `--show-secrets` is given.
- Build folders: a `sourceMappingURL` such as `../../elsewhere/x.map` made the scan read a file outside
  the folder; such a map is now skipped with a note. On Windows a `\\host\share\x.map` reference was
  looked up, which contacts that host, before that check; it is now refused without a lookup. A FIFO
  named like a script was opened for reading, which waits for a writer (Linux, macOS; not run against
  0.2.0 here); only regular files are read. A probed file such as `backup.zip` was read whole before its
  first 1 MB was used (300 MB file: 301 MB peak; now 2 MB).
- A scan could be cut short without saying so: an answer stopped at 25 MB or at its time limit, a build
  file over 50 MB and index maps nested past 8 left the report looking complete. They are now listed in
  `limits_hit`, with `complete: false`.

### Detection
- A Stripe / Clerk or Supabase publishable key or a Supabase anon key in a `VITE_`-style variable was
  reported as "API key shipped through a public variable" (`low`); it is now `info`, "Publishable key in
  a public variable". A secret-format key in such a variable is reported as before.
- A Google key right after the Maps loader (`maps.googleapis.com/maps/api/`, `google.maps.`, a
  `mapsApiKey` name, in the 120 characters before the key) is `low`, "Google Maps API key", and says it
  is safe only when restricted to your referrers, which bundle-leak cannot check without using the key.
  Other Google keys stay `medium`.
- The page's own HTML is now scanned with its `<script>` tags in place (script bodies are still scanned
  on their own), so a key in a `<script src>` URL is found, and a hit after a script keeps its real line
  number.
- A root-relative `sourceMappingURL` (`/assets/app.js.map`) in a build folder is looked up in the
  folder; it was looked up at the root of the file system and missed.
- Every finding has a `confidence` (high, medium, low) and a `basis` that says why the rule matched; the
  README table lists them per rule.
- Regression check against 0.2.0 on the demo build, a corpus of every key format in seven contexts, VS
  Code's shipped bundles (99 MB), npm's own source and the test suite's live Vite, Next.js and
  exposed-files sites: the same findings, apart from the publishable-key label above.

### Known limitations
- Scope is checked on host names, not on the addresses they resolve to.
- Redirects (at most 5 per request) are not counted in `--max-requests`.
- An answer shorter than its `Content-Length` is read as it is, without a note.
- The TLS handshake is bounded by `--timeout` per read, not by the whole-answer limit.
- An incomplete scan exits on its findings like a complete one; CI that needs a full scan should check
  `complete` in the JSON report.
- The page is parsed with Python's `html.parser`, which is very slow on some malformed pages on Python
  3.12.10 (16 KB of repeated `<a `: 9.8 s) and not on 3.14.10 or 3.15.3 (0.01 s).
- Memory grows with the size of the scripts being scanned times `--concurrency` (4 scripts of 20 MB at a
  time: 263 MB peak; one 25 MB answer: 125 MB).

### Output
- JSON `schema_version: 2`, additive: `complete`, `limits_hit`, and per finding `confidence` and
  `basis`. SARIF results carry `confidence` in `properties`.
- `--max-time SECONDS` (default 300). `--timeout` is now documented as per read, with four times it for
  a whole answer.
- A limit that cuts the scan short is printed as `limit reached, the scan is incomplete: …`; this
  replaces the request-budget note.

## 0.2.0
- Files a deploy should never serve: `.env`, `.git`, `.npmrc`, `.htpasswd`, `docker-compose.yml`,
  archives and `.DS_Store`, recognised by their content.

## 0.1.0
- First release.
