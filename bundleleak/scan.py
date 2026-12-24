"""The scan itself: collect the assets (from a live site or a build folder), read them, report."""

from __future__ import annotations

import bisect
import os
import re
import stat
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from . import detectors, discover, env, exposed, sourcemap, surface
from .detectors import RANK, redact
from .fetch import Fetcher, Response, Scope


@dataclass
class Location:
    asset: str                       # URL or path of the file the hit is in
    line: int                        # 1-based, in the asset (or in `source` when that is set)
    column: int
    source: str | None = None        # an original file inside a source map
    mapped: str | None = None        # bundle position translated through its map: "src/x.ts:4:27"


_FORMAT = "the provider's documented key format, with its fixed prefix"
_CONTENT = "the file's content, not only its name, passed a check for that kind of file"
# How sure each rule is that the thing is what the title says (not how bad it is: that is the severity).
CONFIDENCE = {
    **dict.fromkeys(["aws-access-key", "stripe-secret-key", "openai-api-key", "anthropic-api-key", "github-token",
                     "supabase-secret-key", "sendgrid-api-key", "npm-token", "azure-storage-key", "slack-token",
                     "slack-webhook", "discord-webhook", "huggingface-token", "groq-api-key", "xai-api-key",
                     "replicate-token", "shopify-token", "mapbox-secret-token", "google-oauth-secret",
                     "google-api-key"], ("high", _FORMAT)),
    **dict.fromkeys(["telegram-bot-token", "mailgun-api-key", "twilio-api-key"],
                    ("medium", "a key format with a short or generic prefix that other strings can share")),
    "jwt": ("high", "a signed JWT whose claims decode; the claims decide the title"),
    ("jwt", "JSON Web Token"): ("medium", "the three-part JWT format; the claims could not be read"),
    "private-key": ("high", "a PEM private-key header followed by key material"),
    **dict.fromkeys(["database-url", "url-credentials"], ("high", "a URL with a password in its user-info part")),
    "hardcoded-secret": ("low", "a secret-sounding name assigned a random-looking value"),
    "public-env-secret": ("medium", "the variable's name; its value is not checked"),
    "public-env-key": ("low", "the variable's name, or a publishable key format in its value"),
    **dict.fromkeys(["env-file", "env-file-served", "git-exposed", "npmrc-served", "htpasswd-served",
                     "compose-served", "archive-served", "ds-store-served"], ("high", _CONTENT)),
    "source-map-exposed": ("high", "the map was read and parsed as a source map"),
    "internal-host": ("medium", "a private address, or a host name that only resolves inside a network"),
    "non-production-host": ("low", "a label such as staging or dev in the host name"),
}


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    evidence: str
    detail: str
    advice: str
    locations: list[Location] = field(default_factory=list)
    key: str = ""                    # what makes two hits the same finding (never printed)
    confidence: str = ""
    basis: str = ""                  # why the rule matched


@dataclass
class MapInfo:
    url: str
    bundle: str
    how: str                         # declared / hidden / inline / header
    sources: int
    app_sources: int
    readable: int                    # app sources whose original text is in the map
    notable: list[str]


@dataclass
class Report:
    target: str
    mode: str                        # url / dir
    assets: list[tuple[str, str, int]] = field(default_factory=list)     # (where, kind, bytes)
    findings: list[Finding] = field(default_factory=list)
    env: dict[str, str | None] = field(default_factory=dict)
    maps: list[MapInfo] = field(default_factory=list)
    hosts: dict[str, dict] = field(default_factory=dict)
    api_paths: Counter = field(default_factory=Counter)
    third_party: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    unread_files: list[str] = field(default_factory=list)  # files the scan should have read and could not
    suppressed_library_hits: int = 0
    budget_hit: bool = False
    limits_hit: list[str] = field(default_factory=list)    # any entry: the scan is incomplete
    requests: int = 0
    elapsed: float = 0.0

    @property
    def bytes(self) -> int:
        return sum(a[2] for a in self.assets)

    @property
    def complete(self) -> bool:
        return not self.limits_hit and not self.unread_files

    def unread(self, where: str, why):
        """A file that could not be read, named once (a source map is tried with its bundle and on its own)."""
        if where not in self.unread_files:
            self.unread_files.append(where)
            self.errors.append(f"{where}: {getattr(why, 'strerror', None) or why}")


class _Lines:
    """Offset -> (line, column), with the line index built on first use."""

    def __init__(self, text: str):
        self.text = text
        self.starts: list[int] | None = None

    def at(self, offset: int) -> tuple[int, int]:
        """0-based (line, column)."""
        if self.starts is None:
            self.starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        i = bisect.bisect_right(self.starts, offset) - 1
        return i, offset - self.starts[i]


_NOTABLE = re.compile(r"(?i)(?:^|/)(?:\.env[^/]*|[^/]*(?:config|secret|key|auth|supabase|firebase|admin|api|stripe|"
                      r"openai|credential|token|server|db|database)[^/]*)$")
_TEXT_EXT = {".js", ".mjs", ".cjs", ".html", ".htm", ".json", ".map", ".txt", ".xml", ".webmanifest"}
_SKIP_DIRS = {"node_modules", ".git", ".svn", "__pycache__", ".turbo", ".cache"}
_EXPOSED_NAMES = {Path(p.path).name for p in exposed.PROBES if not p.path.startswith((".env", ".git/"))}
_SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"}


class Scanner:
    def __init__(self, show_secrets: bool = False, include_libraries: bool = False):
        self.show_secrets = show_secrets
        self.include_libraries = include_libraries
        self.report: Report | None = None
        self._by_key: dict[str, Finding] = {}

    # findings

    def _add(self, rule, title, severity, evidence, detail, advice, loc: Location, key: str):
        f = self._by_key.get(key)
        if f is None:
            f = Finding(rule, title, severity, evidence, detail, advice, [], key,
                        *(CONFIDENCE.get((rule, title)) or CONFIDENCE[rule]))
            self._by_key[key] = f
            self.report.findings.append(f)
        elif RANK[severity] < RANK[f.severity]:
            f.severity, f.title = severity, title
        if len(f.locations) < 50 and loc not in f.locations:
            f.locations.append(loc)

    def _evidence(self, hit: detectors.Hit) -> str:
        if hit.rule == "private-key":
            return hit.secret                             # the PEM header, not the key
        if hit.rule in ("database-url", "url-credentials"):
            return hit.detail + ("" if not self.show_secrets else f"  (password: {hit.secret})")
        return hit.secret if self.show_secrets else redact(hit.secret)

    def scan_text(self, text: str, asset: str, sm: sourcemap.SourceMap | None = None, source: str | None = None,
                  library: bool = False):
        """Secrets, public env vars and hosts in one file (or one original source inside a map)."""
        hits = detectors.scan(text)
        lines = _Lines(text)
        mapped = {}
        if sm is not None and hits:
            try:
                mapped = sm.lookup([lines.at(h.start) for h in hits])
            except ValueError as e:
                self.report.errors.append(f"{asset}: unreadable source map mappings ({e})")
        for h in hits:
            line, col = lines.at(h.start)
            m = mapped.get((line, col))
            if (library or (m and m[0].library)) and not self.include_libraries:
                self.report.suppressed_library_hits += 1
                continue
            loc = Location(asset, line + 1, col + 1, source,
                           f"{m[0].path}:{m[1]}:{m[2]}" if m else None)
            detail = h.detail
            self._add(h.rule, h.title, h.severity, self._evidence(h), detail, h.advice, loc, f"{h.rule}|{h.secret}")
        for var in env.find(text):
            if library and not self.include_libraries:
                continue
            kind = env.classify(var.name)
            if var.value is not None or var.name not in self.report.env:
                value = var.value
                if value is not None and not self.show_secrets and (kind or detectors.scan(value)):
                    value = redact(value)
                self.report.env[var.name] = value
            if kind:
                line, col = lines.at(var.start)
                shown = var.name if var.value is None else \
                    f"{var.name} = {var.value if self.show_secrets else redact(var.value)}"
                if kind == "secret":
                    self._add("public-env-secret", f"Secret-named variable shipped with a public prefix: {var.name}",
                              "high", shown, "every NEXT_PUBLIC_ / VITE_ / REACT_APP_ variable is copied into the "
                              "bundle at build time", "Drop the public prefix, rotate the value and use it from "
                              "server code only.", Location(asset, line + 1, col + 1, source), f"env|{var.name}")
                elif var.value is not None and detectors.publishable(var.value):
                    self._add("public-env-key", f"Publishable key in a public variable: {var.name}", "info", shown,
                              "this key format is made to be shipped to browsers", "Nothing to do.",
                              Location(asset, line + 1, col + 1, source), f"env|{var.name}")
                else:
                    self._add("public-env-key", f"API key shipped through a public variable: {var.name}", "low",
                              shown, "fine for publishable / browser keys, a leak for anything else",
                              "Check the provider's docs: is this key meant to be public, and is it restricted?",
                              Location(asset, line + 1, col + 1, source), f"env|{var.name}")
        if not library:
            for url, host in surface.hosts(text):
                example = url if self.show_secrets else _redact_in(re.sub(r"//[^/?#]*@", "//", url, count=1))
                rec = self.report.hosts.setdefault(host, {"kind": surface.host_kind(host), "service": surface.baas(host),
                                                          "count": 0, "example": example, "where": asset})
                rec["count"] += 1
            self.report.api_paths.update(surface.api_paths(text))

    def scan_map(self, sm: sourcemap.SourceMap, map_url: str, bundle: str, how: str):
        sources = sm.all_sources()
        app = [s for s in sources if not s.library]
        readable = [s for s in app if s.content]
        notable = [s.path for s in app if _NOTABLE.search(s.path)][:8]
        self.report.maps.append(MapInfo(map_url, bundle, how, len(sources), len(app), len(readable), notable))
        if sm.dropped:
            self.report.limits_hit.append(f"{map_url}: {sm.dropped:,} sources past the first "
                                          f"{sourcemap.MAX_SOURCES:,} not read")
        if sm.too_deep:
            self.report.limits_hit.append(f"{map_url}: {sm.too_deep:,} index map(s) nested more than 8 deep "
                                          "not read")
        for s in sources:
            if s.content and (not s.library or self.include_libraries):
                self.scan_text(s.content, map_url, source=s.path, library=s.library)

    # after collection

    def _summarise(self):
        r = self.report
        r.unread_files = sorted(set(r.unread_files))         # scripts are fetched in parallel, in any order
        if r.maps:
            readable = sum(m.readable for m in r.maps)
            hows = Counter(m.how for m in r.maps)
            how = ", ".join(f"{n} {k}" for k, n in hows.items())
            if readable:
                title, sev = f"Source maps expose the original code of {readable} file(s)", "medium"
            else:
                title, sev = "Source maps are public (file names and structure, no source text)", "low"
            notable = sorted({p for m in r.maps for p in m.notable})[:6]
            detail = f"{len(r.maps)} map(s): {how}" + (f" · notable: {', '.join(notable)}" if notable else "")
            if hows.get("hidden"):
                detail += " · 'hidden' = the bundle does not reference it, but the server hands it out anyway"
            advice = ("Stop deploying .map files (or keep them behind auth / upload them to your error tracker "
                      "and delete them from the build), e.g. Vite build.sourcemap: false, Next.js "
                      "productionBrowserSourceMaps: false.")
            for m in r.maps[:20]:
                self._add("source-map-exposed", title, sev, f"{m.app_sources} app file(s)", detail, advice,
                          Location(m.url, 1, 1), "source-maps")
        internal = {h: v for h, v in r.hosts.items() if v["kind"] == "internal" and h not in ("localhost",)
                    and not h.startswith("127.")}
        if internal:
            names = ", ".join(sorted(internal)[:8])
            for h, v in list(internal.items())[:20]:
                self._add("internal-host", "Internal hostnames or private IPs in the shipped code", "low", names,
                          "they map your network for whoever reads the bundle",
                          "Keep internal addresses in server-side configuration.", Location(v["where"], 1, 1),
                          "internal-hosts")
        nonprod = {h: v for h, v in r.hosts.items() if v["kind"] == "non-production"}
        if nonprod:
            names = ", ".join(sorted(nonprod)[:8])
            for h, v in list(nonprod.items())[:20]:
                self._add("non-production-host", "Staging / development hosts referenced", "info", names,
                          "non-production environments are often less protected than production",
                          "Make sure they require authentication, or drop them from production builds.",
                          Location(v["where"], 1, 1), "nonprod-hosts")
        r.findings.sort(key=lambda f: (RANK[f.severity], f.title))

    # build folder

    def scan_dir(self, root: Path) -> Report:
        started = time.perf_counter()
        self.report = Report(str(root), "dir")
        self._by_key = {}
        root = root.resolve()
        files = []
        for dirpath, dirnames, filenames in os.walk(
                root, onerror=lambda e: self.report.unread(_rel(Path(e.filename), root), e)):
            head = Path(dirpath, ".git", "HEAD")
            # at 260 characters Windows says "not found" of a HEAD that is there: named, as it cannot be told apart
            if ".git" in dirnames and self._is_file(head, root, listed=os.name == "nt" and len(str(head)) >= 260):
                rel = _rel(Path(dirpath, ".git"), root)
                self._add("git-exposed", "Git repository inside the build output", "high", rel + "/",
                          "everything in the output folder is served to the public, the source history included",
                          "Stop copying .git into the output; tools such as git-dumper rebuild the whole repository "
                          "from it.", Location(rel + "/HEAD", 1, 1), f"exposed|git|{rel}")
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for name in sorted(filenames):
                path = Path(dirpath, name)
                if self._is_file(path, root, listed=True):   # not a FIFO or device: reading one never ends
                    files.append(path)
        maps_done: set[Path] = set()
        for path in files:
            rel = path.relative_to(root).as_posix()
            ext = path.suffix.lower()
            is_env = path.name.startswith(".env")
            if path.name in _EXPOSED_NAMES:
                self._exposed_file(path, rel)
                continue
            if path.name in _SKIP_FILES or not (ext in _TEXT_EXT or is_env) or ext == ".map":
                continue
            text = self._read(path, rel)
            if text is None:
                continue
            self.report.assets.append((rel, "env" if is_env else ext.lstrip("."), len(text)))
            if is_env:
                self._add("env-file", "Environment file inside the build output", "critical", rel,
                          "everything in the output folder is served to the public", "Delete it from the output, "
                          "rotate every secret it holds, and fix the build step that copied it.",
                          Location(rel, 1, 1), f"envfile|{rel}")
            sm = None
            if ext in (".js", ".mjs", ".cjs"):
                sm, map_path, how = self._local_map(path, text, root)
                if sm is not None:
                    if map_path:
                        maps_done.add(map_path)
                    self.scan_map(sm, _rel(map_path, root) if map_path else rel + " (inline)", rel, how)
            self.scan_text(text, rel, sm)
        for path in files:                                   # maps no bundle pointed at
            if path.suffix.lower() == ".map" and path.resolve() not in maps_done:
                rel = path.relative_to(root).as_posix()
                text = self._read(path, rel)
                if text is None:
                    continue
                try:
                    sm = sourcemap.parse(text)
                except ValueError:
                    continue
                self.report.assets.append((rel, "map", len(text)))
                self.scan_map(sm, rel, rel[:-4], "unreferenced")
        self._summarise()
        self.report.elapsed = time.perf_counter() - started
        return self.report

    def _is_file(self, path: Path, root: Path, listed: bool = False) -> bool:
        """A regular file. One that cannot be examined is reported as unread, and so is a `listed` one that is
        "not found" (Windows says that of a path over 260 characters), unless it is a link to nothing."""
        try:
            return stat.S_ISREG(path.stat().st_mode)
        except OSError as e:
            if not isinstance(e, FileNotFoundError) or (listed and not os.path.islink(path)):
                self.report.unread(_rel(path, root), e)
            return False

    def _exposed_file(self, path: Path, rel: str):
        try:
            with path.open("rb") as f:
                body = f.read(1 << 20)
        except OSError as e:
            self.report.unread(rel, e)
            return
        probe = next((p for p in exposed.PROBES if Path(p.path).name == path.name and p.check(body)), None)
        if probe:
            self._report_exposed(probe, rel, body, "in the build output, so it is served with the site")

    def _report_exposed(self, probe: exposed.Probe, where: str, body: bytes, how: str):
        text = body.decode("utf-8", "replace")
        if probe.rule == "env-file-served":
            names = list(dict.fromkeys(m.group(1) for m in re.finditer(r"^\s*(?:export\s+)?([A-Za-z_][\w.]*)\s*=", text, re.M)))
            evidence = ", ".join(names[:8]) + (f", … ({len(names)} variables)" if len(names) > 8 else "")
        elif probe.rule == "git-exposed":
            evidence = text.strip().splitlines()[0][:80] if text.strip() else probe.path
        else:
            evidence = f"{len(body):,} bytes"
        self.report.assets.append((where, "exposed", len(body)))
        group = (urlsplit(where).netloc or "dir") if probe.rule == "git-exposed" else where   # HEAD + config: one repo
        self._add(probe.rule, probe.title, probe.severity, evidence, how, probe.advice, Location(where, 1, 1),
                  f"exposed|{probe.rule}|{group}")
        if probe.scan_contents:
            self.scan_text(text, where)

    def _read(self, path: Path, rel: str) -> str | None:
        try:
            if path.stat().st_size > 50 * 1024 * 1024:
                if rel not in self.report.unread_files:
                    self.report.limits_hit.append(f"{rel}: larger than 50 MB, not read")
                self.report.unread(rel, "larger than 50 MB, skipped")
                return None
            return path.read_bytes().decode("utf-8-sig", "replace")
        except OSError as e:
            self.report.unread(rel, e)
            return None

    def _local_map(self, js_path: Path, js: str, root: Path):
        ref = sourcemap.map_reference(js)
        how = "declared"
        if ref:
            inline = sourcemap.inline_map(ref)
            if inline is not None:
                try:
                    return sourcemap.parse(inline), None, "inline"
                except ValueError:
                    return None, None, ""
            if re.match(r"^[a-z][a-z0-9+.-]*:", ref, re.I):
                return None, None, ""                    # an absolute URL: not in this folder
            ref = ref.split("?")[0]
            if "\0" in ref:                              # no file has such a name, and resolve() can raise on it
                self.report.errors.append(f"{_rel(js_path, root)}: source map {ref} is not a file name, not read")
                return None, None, ""
            # checked before resolve() too: on Windows resolving \\host\share\x.map would already reach that host
            candidate = Path(os.path.normpath((root / ref.lstrip("/")) if ref.startswith("/") else
                                              (js_path.parent / ref)))
            if not candidate.is_relative_to(root) or not (candidate := candidate.resolve()).is_relative_to(root):
                self.report.errors.append(f"{_rel(js_path, root)}: source map {ref} is outside the folder, not read")
                return None, None, ""
        else:
            candidate, how = js_path.with_name(js_path.name + ".map").resolve(), "hidden"
        rel = _rel(candidate, root)
        try:
            found = stat.S_ISREG(candidate.stat().st_mode)
        except PermissionError as e:
            self.report.unread(rel, e)
            found = False
        except (OSError, ValueError):                    # no such file, or the reference is not a file name
            found = False
        if found:
            text = self._read(candidate, rel)
            if text is not None:
                try:
                    sm = sourcemap.parse(text)
                    self.report.assets.append((rel, "map", len(text)))
                    return sm, candidate, how
                except ValueError:
                    pass
        return None, None, ""

    # live site

    def scan_url(self, url: str, scope: str = "site", max_requests: int = 400, probe_maps: bool = True,
                 concurrency: int = 4, timeout: float = 15.0, headers: dict | None = None,
                 probe_files: bool = True, max_time: float | None = 300.0) -> Report:
        started = time.perf_counter()
        self.report = Report(url, "url")
        self._by_key = {}
        fetcher = Fetcher(Scope(url, scope), max_requests=max_requests, timeout=timeout, headers=headers,
                          max_time=max_time)
        first = fetcher.get(url)
        if first is None or not first.ok:
            why = first.error if first else "time limit reached" if fetcher.time_hit else "out of scope"
            self.report.unread(url, why)
            if fetcher.time_hit:
                self.report.limits_hit.append(f"time limit (--max-time {max_time:g})")
            self.report.elapsed = time.perf_counter() - started
            return self.report
        page_url = first.url
        scripts: list[str] = []
        if _is_html(first):
            html = first.text()
            self.report.assets.append((first.url, "html", len(first.body)))
            found, inline = discover.page(html, first.url)
            scripts += found
            for i, body in enumerate(inline, 1):
                self.scan_text(body, f"{first.url} (inline script #{i})")
                scripts += discover.chunks(body, first.url, first.url)
            self.scan_text(_blank_scripts(html), first.url)
        else:
            scripts.append(first.url)
        seen: set[str] = set()
        wave = scripts
        workers = max(1, concurrency)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            while wave:
                todo = []
                for s in wave:
                    key = s.split("#")[0]
                    if key in seen:
                        continue
                    seen.add(key)
                    if not fetcher.scope.allows(key):
                        self.report.third_party.append(key)
                        continue
                    todo.append(key)
                wave = []
                for i in range(0, len(todo), workers):       # a few bodies in memory at a time, not the whole wave
                    for got in pool.map(lambda u: self._fetch_script(fetcher, u, probe_maps), todo[i:i + workers]):
                        if got is None:
                            continue
                        js, final, sm, map_url, how = got
                        self.report.assets.append((final, "js", len(js)))
                        if sm is not None:
                            self.scan_map(sm, map_url, final, how)
                        self.scan_text(js, final, sm)
                        wave += discover.chunks(js, final, page_url)
            if probe_files:
                self._probe_files(fetcher, page_url, pool, seen)
        self.report.third_party = sorted({u if self.show_secrets else _redact_in(u) for u in self.report.third_party})
        self.report.limits_hit += fetcher.cut
        self.report.budget_hit = fetcher.budget_hit
        if fetcher.budget_hit:
            self.report.limits_hit.append(f"request budget (--max-requests {max_requests})")
        if fetcher.time_hit:
            self.report.limits_hit.append(f"time limit (--max-time {max_time:g})")
        self.report.requests = fetcher.requests
        self._summarise()
        self.report.elapsed = time.perf_counter() - started
        return self.report

    def _probe_files(self, fetcher: Fetcher, page_url: str, pool, seen: set[str]):
        bases = list(dict.fromkeys([urljoin(page_url, "/"), urljoin(page_url, ".")]))
        todo = [(b + p.path, p) for b in bases for p in exposed.PROBES if b + p.path not in seen]
        seen.update(u for u, _ in todo)
        for (url, probe), r in zip(todo, pool.map(lambda t: fetcher.get(t[0]), todo)):
            if r is None or not r.ok or _is_html(r) or not probe.check(r.body):
                continue
            self._report_exposed(probe, r.url, r.body, "anyone can download it from the site")

    def _fetch_script(self, fetcher: Fetcher, url: str, probe_maps: bool):
        r = fetcher.get(url)
        if r is None:
            return None
        if not r.ok:
            if r.status != 404:
                self.report.unread(url, r.error)
            return None
        if _is_html(r):                                   # an SPA answering every path with index.html
            return None
        js = r.text()
        ref = sourcemap.map_reference(js) or r.headers.get("sourcemap") or r.headers.get("x-sourcemap")
        how = "declared" if sourcemap.map_reference(js) else "header"
        sm, map_url = None, None
        if ref:
            inline = sourcemap.inline_map(ref)
            if inline is not None:
                try:
                    return js, r.url, sourcemap.parse(inline), r.url + " (inline)", "inline"
                except ValueError:
                    return js, r.url, None, None, ""
            map_url = urljoin(r.url, ref)
        elif probe_maps:
            map_url, how = r.url.split("?")[0] + ".map", "hidden"
        if map_url:
            m = fetcher.get(map_url)
            if m is not None and m.ok and not _is_html(m):
                try:
                    sm = sourcemap.parse(m.text())
                    self.report.assets.append((m.url, "map", len(m.body)))
                except ValueError:
                    sm = None
            elif ref and m is not None and m.error and not 400 <= m.status < 500:   # 4xx: not public
                self.report.unread(map_url, m.error)
        return js, r.url, sm, map_url if sm else None, how


_SCRIPT = re.compile(r"<script\b", re.I)
_SCRIPT_END = re.compile(r"</script\s*>", re.I)


def _blank_scripts(html: str) -> str:
    """The page with every script body blanked (they are scanned on their own); offsets and tags stay."""
    out, pos = [], 0
    while m := _SCRIPT.search(html, pos):
        gt = html.find(">", m.end())
        end = _SCRIPT_END.search(html, gt) if gt >= 0 else None
        if end is None:
            break
        out += [html[pos:gt + 1], re.sub(r"[^\n]", " ", html[gt + 1:end.start()])]
        pos = end.start()
    out.append(html[pos:])
    return "".join(out)


def _redact_in(text: str) -> str:
    for h in reversed(detectors.scan(text)):
        text = text[:h.start] + redact(h.secret) + text[h.end:]
    return text


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:                                   # a map outside the folder (../): show it as it is
        return path.as_posix()


def _is_html(r: Response) -> bool:
    ctype = r.headers.get("content-type", "").lower()
    head = r.body[:200].lstrip().lower()
    return "text/html" in ctype or head.startswith((b"<!doctype html", b"<html"))


def short(where: str, target: str) -> str:
    """https://app.example.com/assets/x.js -> assets/x.js when it is on the scanned origin."""
    t, w = urlsplit(target), urlsplit(where)
    if w.scheme and (w.scheme, w.netloc) == (t.scheme, t.netloc):
        return w.path.lstrip("/") + (("?" + w.query) if w.query else "") or "/"
    return where
