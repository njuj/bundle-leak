"""What a hostile site, bundle or build folder can throw at a scan: every answer bounded, never a crash, and
nothing from the scanned content able to act on the terminal or leak a secret into the report."""

import base64
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

import fakes as F
from webfixture import Site, source_map, vlq
from bundleleak import detectors, env, exposed, scan, sourcemap
from bundleleak.cli import main, render, to_json
from bundleleak.fetch import Fetcher, Scope
from bundleleak.scan import Scanner

INDEX = '<!doctype html><script src="/a.js"></script>'
# control characters (but tab and newline) and bidi / invisible format characters
HIDDEN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
MB = 1 << 20


def raw(answer: bytes):
    def handler(req):
        req.wfile.write(answer)
        req.close_connection = True
    return handler


def drip(seconds: float, count: int):
    def handler(req):
        req.send_response(200)
        req.send_header("Content-Type", "application/javascript")
        req.end_headers()
        try:
            for _ in range(count):
                req.wfile.write(b" ")
                req.wfile.flush()
                time.sleep(seconds)
        except OSError:
            pass
    return handler


def folder(test: unittest.TestCase, files: dict) -> Path:
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def peak_mb(fn) -> float:
    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1] / MB
    finally:
        tracemalloc.stop()



def on_a_large_stack(fn):
    """fn() in a thread with a 64 MB stack, the way Linux and macOS run the main thread (8 MB and more): since
    Python 3.14 how deep json.loads goes depends on the stack size, so CI there parsed what Windows refused."""
    out = []
    threading.stack_size(64 * 1024 * 1024)
    try:
        t = threading.Thread(target=lambda: out.append(fn()))
        t.start()
        t.join()
    finally:
        threading.stack_size(0)
    return out


class HostileServer(unittest.TestCase):
    def serve(self, routes, spa=True):
        site = Site({"/": INDEX, **routes}, spa_fallback=spa)
        self.addCleanup(site.close)
        return site

    def test_broken_http_answers_are_errors_not_crashes(self):
        flood = b"HTTP/1.1 200 OK\r\n" + b"".join(b"X-%d: y\r\n" % i for i in range(200)) + b"\r\nx"
        for name, answer in (("bad status line", b"HTTP/1.1 abc\r\n\r\n"), ("200 headers", flood)):
            with self.subTest(name):
                site = self.serve({"/a.js": raw(answer)})
                r = Scanner().scan_url(site.url + "/", probe_files=False)
                self.assertTrue(any(e.startswith(site.url + "/a.js") for e in r.errors), r.errors)

    def test_a_dripping_answer_is_cut_off(self):
        site = self.serve({"/a.js": drip(0.25, 60), "/a.js.map": drip(0.25, 60)})
        started = time.monotonic()
        r = Scanner().scan_url(site.url + "/", probe_files=False, timeout=0.5)    # each answer: 4 x 0.5 s
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn(f"{site.url}/a.js: no complete answer within 2 s", r.errors)
        self.assertIn(f"{site.url}/a.js: no complete answer within 2 s", r.limits_hit)

    def test_slow_headers_and_redirect_bodies_are_cut_off(self):
        def slow(head: bytes, each: bytes):
            def handler(req):
                try:
                    req.wfile.write(head)
                    for _ in range(40):
                        req.wfile.write(each)
                        req.wfile.flush()
                        time.sleep(0.3)
                except OSError:
                    pass
                req.close_connection = True
            return handler
        site = self.serve({"/": '<!doctype html><script src="/a.js"></script><script src="/b.js"></script>',
                           "/a.js": slow(b"HTTP/1.1 200 OK\r\n", b"X-A: y\r\n"),
                           "/b.js": slow(b"HTTP/1.1 302 Found\r\nLocation: /c.js\r\nContent-Length: 1000\r\n\r\n", b" "),
                           "/c.js": "var c=1;"})
        started = time.monotonic()
        r = Scanner().scan_url(site.url + "/", probe_files=False, probe_maps=False, timeout=0.5)
        self.assertLess(time.monotonic() - started, 6)
        self.assertIn(f"{site.url}/a.js: no complete answer within 2 s", r.errors)
        self.assertEqual([a[0] for a in r.assets if a[1] == "js"], [f"{site.url}/c.js"])

    def test_a_long_answer_is_marked_as_read_in_part(self):
        site = self.serve({"/a.js": "var a='" + "x" * 5000 + "';"})
        fetcher = Fetcher(Scope(site.url + "/"), max_bytes=1000)
        self.assertTrue(fetcher.get(site.url + "/a.js").truncated)
        self.assertEqual(fetcher.cut, [f"{site.url}/a.js: only the first {1000 / 1048576:g} MB read"])

    def test_no_time_left_says_so(self):
        site = self.serve({})
        r = Scanner().scan_url(site.url + "/", max_time=0)
        self.assertEqual((r.errors, r.limits_hit), ([f"{site.url}/: time limit reached"], ["time limit (--max-time 0)"]))

    def test_max_time_ends_the_scan_and_says_so(self):
        site = self.serve({"/a.js": drip(0.25, 60)})
        started = time.monotonic()
        r = Scanner().scan_url(site.url + "/", timeout=10, max_time=1)
        self.assertLess(time.monotonic() - started, 6)
        self.assertEqual(r.limits_hit, ["time limit (--max-time 1)"])
        self.assertFalse(to_json(r)["complete"])

    def test_scope_any_stays_out_of_internal_addresses(self):
        scope = Scope("https://shop.example.com/", "any")
        for url in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/x.js", "http://10.0.0.5/x.js",
                    "http://[::1]/x.js", "http://localhost/x.js", "http://metadata.google.internal/x.js",
                    "http://0.0.0.0/x.js", "http://[::]/x.js", "http://2130706433/x.js", "http://2852039166/x.js",
                    "http://127.1/x.js", "http://0177.0.0.1/x.js", "http://0x7f.1/x.js", "http://100.100.100.200/x.js"):
            with self.subTest(url):
                self.assertFalse(scope.allows(url))
        self.assertTrue(scope.allows("https://cdn.example.net/x.js"))
        self.assertTrue(scope.allows("http://8.8.8.8/x.js"))
        self.assertTrue(Scope("http://127.0.0.1:8000/", "any").allows("http://127.0.0.1:9000/x.js"))

    def test_redirect_to_a_file_url_is_not_followed(self):
        site = self.serve({"/a.js": (302, {"Location": "file:///etc/hosts"}, "")})
        r = Scanner().scan_url(site.url + "/", scope="any", probe_files=False)
        self.assertEqual([a for a in r.assets if a[1] == "js"], [])
        self.assertEqual(r.errors, [f"{site.url}/a.js: HTTP 302"])          # urllib refuses the scheme itself

    def test_scripts_are_read_a_few_at_a_time(self):
        body = "var a='" + "x" * (4 * MB) + "';"
        page = "<!doctype html>" + "".join(f'<script src="/s{i}.js"></script>' for i in range(16))
        site = self.serve({"/": page, **{f"/s{i}.js": body for i in range(16)}})
        r = None

        def run():
            nonlocal r
            r = Scanner().scan_url(site.url + "/", probe_files=False, probe_maps=False, concurrency=2)
        peak = peak_mb(run)
        self.assertEqual(len([a for a in r.assets if a[1] == "js"]), 16)
        self.assertLess(peak, 40)                       # 16 x 4 MB fetched; all at once held 64 MB or more


class HostileMaps(unittest.TestCase):
    def test_deeply_nested_json_is_not_a_map(self):
        root = folder(self, {"a.js": "var a=1;\n//# sourceMappingURL=a.js.map\n", "a.js.map": "[" * 100_000})
        r = Scanner().scan_dir(root)
        self.assertEqual(r.maps, [])

    def test_wrong_field_types_are_skipped(self):
        for data in ({"sections": [{"offset": [1], "map": {"sources": ["a.ts"], "mappings": ""}}]},
                     {"sections": [{"offset": {"line": []}, "map": {"sources": [], "mappings": ""}}]},
                     {"sections": [{"offset": {"line": float("inf")}, "map": {"sources": [], "mappings": ""}}]},
                     {"sources": ["a"], "mappings": "", "sourceRoot": 5},
                     {"sources": [5, {"x": 1}, "b.ts"], "mappings": "", "sourcesContent": "nope"}):
            with self.subTest(data):
                sm = sourcemap.parse(json.dumps(data))
                self.assertLessEqual(len(sm.all_sources()), 3)

    def test_vlq_values_are_32_bit(self):
        with self.assertRaises(ValueError):
            sourcemap.vlq_decode("z" * 20 + "A")
        for n in (2 ** 31 - 1, -(2 ** 31 - 1)):
            self.assertEqual(sourcemap.vlq_decode(vlq(n)), (n,))

    def test_index_maps_are_read_once_not_per_level(self):
        inner = {"version": 3, "sources": ["src/a.ts"], "sourcesContent": ["x" * (4 * MB)], "mappings": "AAAA"}
        for _ in range(6):
            inner = {"version": 3, "sections": [{"offset": {"line": 0, "column": 0}, "map": inner}]}
        text = json.dumps(inner)
        sm = None

        def run():
            nonlocal sm
            sm = sourcemap.parse(text)
        self.assertLess(peak_mb(run), 2 * len(text) / MB)
        self.assertEqual(sm.lookup([(0, 0)])[(0, 0)][0].path, "src/a.ts")
        for _ in range(10):
            inner = {"version": 3, "sections": [{"offset": {"line": 0, "column": 0}, "map": inner}]}
        sm = sourcemap.parse(json.dumps(inner))
        self.assertEqual((sm.all_sources(), sm.too_deep), ([], 1))                 # nested deeper than 8
        root = folder(self, {"a.js.map": json.dumps(inner)})
        self.assertEqual(Scanner().scan_dir(root).limits_hit, ["a.js.map: 1 index map(s) nested more than 8 deep not read"])

    def test_source_count_is_capped_and_reported(self):
        n = sourcemap.MAX_SOURCES + 5000
        text = json.dumps({"version": 3, "sources": [f"s{i}.ts" for i in range(n)], "mappings": ""})
        sm = sourcemap.parse(text)
        self.assertEqual((len(sm.sources), sm.dropped), (sourcemap.MAX_SOURCES, 5000))
        root = folder(self, {"a.js.map": text})
        self.assertEqual(Scanner().scan_dir(root).limits_hit,
                         ["a.js.map: 5,000 sources past the first 100,000 not read"])

    def test_index_map_lookup_does_not_scan_every_section_per_position(self):
        secs = [{"offset": {"line": i, "column": 0},
                 "map": {"version": 3, "sources": [f"s{i}.ts"], "mappings": "AAAA"}} for i in range(10_000)]
        sm = sourcemap.parse(json.dumps({"version": 3, "sections": secs}))
        started = time.monotonic()
        found = sm.lookup([(i, 0) for i in range(10_000)])
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(found[(4321, 0)][0].path, "s4321.ts")


class HostileBundles(unittest.TestCase):
    def test_dense_anchors_cost_one_pass(self):
        jwt = F.supabase_jwt("service_role")
        text = "eyJ " * (MB // 4) + f'k="{jwt}";' + "sk.eyJ " * (MB // 7)
        started = time.monotonic()
        hits = detectors.scan(text)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual([(h.rule, h.secret) for h in hits], [("jwt", jwt)])

    def test_dashes_around_a_secret_word_cost_one_pass(self):
        text = ("-secret" + "-" * 33) * (MB // 40)
        started = time.monotonic()
        self.assertEqual(detectors.scan(text), [])
        self.assertLess(time.monotonic() - started, 5)

    def test_deeply_nested_jwt_claims_are_not_claims(self):
        payload = base64.urlsafe_b64encode(b'{"a":' + b"[" * 100_000 + b"]" * 100_000 + b"}").decode().rstrip("=")
        token = "eyJhbGciOiJIUzI1NiJ9." + payload + "." + "s" * 43
        self.assertIsNone(detectors.jwt_claims(token))
        self.assertEqual([type(c).__name__ for c in on_a_large_stack(lambda: detectors.jwt_claims(token))],
                         ["NoneType"])                                       # CI 3.15, Linux and macOS
        # review of this fix: a claim nested deeper than the limit must not hide the role next to it
        hiding = base64.urlsafe_b64encode(b'{"role":"service_role","a":' + b"[" * 1500 + b"]" * 1500 + b"}").decode().rstrip("=")
        hidden = "eyJhbGciOiJIUzI1NiJ9." + hiding + "." + "s" * 43
        self.assertEqual(detectors.jwt_claims(hidden), {"role": "service_role"})     # on every Python (N21)
        self.assertEqual([(h.rule, h.severity) for h in detectors.scan(f'createClient(u,"{hidden}")')],
                         [("jwt", "critical")])
        shallow = base64.urlsafe_b64encode(b'{"role":"anon","a":[[[1]]]}').decode().rstrip("=")
        self.assertEqual(detectors.jwt_claims("eyJhbGciOiJIUzI1NiJ9." + shallow + "." + "s" * 43),
                         {"role": "anon", "a": [[[1]]]})

    def test_dense_env_prefixes_cost_one_pass(self):
        text = "VITE_ " * (2 * MB // 6) + 'const e={VITE_API_URL:"https://api.example.com"};'
        started = time.monotonic()
        found = env.find(text)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual([(v.name, v.value) for v in found], [("VITE_API_URL", "https://api.example.com")])

    def test_unclosed_script_tags_do_not_stall_the_page_scan(self):
        site = Site({"/": "<!doctype html>" + "<script>" * 50_000})
        self.addCleanup(site.close)
        started = time.monotonic()
        Scanner().scan_url(site.url + "/", probe_files=False)
        self.assertLess(time.monotonic() - started, 10)

    def test_page_hits_keep_their_line_after_a_script(self):
        pw = F.password()
        page = f'<!doctype html>\n<script>\nvar a=1;\n</script>\n<a href="https://u:{pw}@shop.example.com/">'
        site = Site({"/": page}, spa_fallback=False)
        self.addCleanup(site.close)
        r = Scanner().scan_url(site.url + "/", probe_files=False)
        hit = next(f for f in r.findings if f.rule == "url-credentials")
        self.assertEqual(hit.locations[0].line, 5)


def token(claims: str) -> str:
    """A synthetic JWT around this exact claims text."""
    return "eyJhbGciOiJIUzI1NiJ9." + base64.urlsafe_b64encode(claims.encode()).decode().rstrip("=") + "." + "s" * 43


def nested(depth: int) -> str:
    return "[" * depth + "]" * depth


class LongOrDeepJwt(unittest.TestCase):
    """N21: no JWT is passed over for its length or its nesting."""

    def one(self, claims: str) -> detectors.Hit:
        t = token(claims)
        hits = detectors.scan(f'createClient(u,"{t}")')
        self.assertEqual([(h.rule, h.secret == t) for h in hits], [("jwt", True)])
        self.assertLess(len(hits[0].detail), 1000)                  # a claim as long as the token stays out of it
        return hits[0]

    def test_a_service_role_token_past_the_window_is_critical(self):
        for size in (6_000, 8_000, 100_000, 700_000):
            for claims in ('{"role":"service_role","pad":"%s"}', '{"pad":"%s","role":"service_role"}',
                           '{"iss":"%s","role":"service_role"}', '{"%s":1,"role":"service_role"}'):
                with self.subTest(size=size, claims=claims):
                    self.assertEqual(self.one(claims % ("ab" * (size // 2))).severity, "critical")

    def test_a_service_role_token_with_deep_claims_is_critical(self):
        for depth in (90, 150, 990, 1500, 3000, 5000, 100_000):
            for claims in ('{"role":"service_role","a":%s}', '{"a":%s,"role":"service_role"}'):
                with self.subTest(depth=depth, claims=claims[:8]):
                    text = claims % nested(depth)
                    self.assertEqual(self.one(text).severity, "critical")
                    self.assertEqual([h.severity for h in on_a_large_stack(lambda: self.one(text))], ["critical"])

    def test_an_anon_token_never_becomes_critical(self):
        for claims in ('{"iss":"supabase","role":"anon","a":%s}' % nested(3000),
                       '{"iss":"supabase","role":"anon","pad":"%s"}' % ("ab" * 5000)):
            self.assertEqual((self.one(claims).severity, self.one(claims).title), ("info", "Supabase anon key"))
            self.assertTrue(detectors.publishable(token(claims)))

    def test_an_unreadable_role_is_low_and_unverified(self):
        for name, claims in (("deep, no role", '{"a":%s}' % nested(3000)),
                             ("deep, no role, other claims", '{"sub":"1","a":%s}' % nested(3000)),
                             ("role is itself deep", '{"sub":"1","role":%s}' % nested(3000)),
                             ("never closed", '{"role":"service_role","a":' + "[" * 100_000),
                             ("closed too often", '{"role":"service_role","a":1' + "]" * 3000 + "[" * 3000 + "}"),
                             ("cut inside a string", '{"role":"service_role","a":"' + '\\"' * 50_000),
                             ("not JSON", '{"role";"service_role"}')):
            with self.subTest(name):
                hit = self.one(claims)
                self.assertEqual(hit.severity, "low")
                self.assertIn("unverified", hit.detail)

    def test_a_token_over_the_size_limit_is_named_not_passed_over(self):
        hit = self.one('{"role":"service_role","pad":"%s"}' % ("ab" * detectors.MAX_JWT))
        self.assertEqual((hit.severity, hit.title), ("low", "JSON Web Token"))
        self.assertIn("unverified: longer than 1,048,576 characters", hit.detail)
        t = "eyJ" + "a" * detectors.MAX_JWT + "." + F.supabase_jwt("service_role").split(".", 1)[1]
        self.assertEqual([(h.severity, h.secret == t) for h in detectors.scan(f'"{t}"')], [("low", True)])

    def test_only_the_top_level_role_counts(self):
        for pad in ("[1]", nested(3000)):                           # json.loads, and the reader for deep claims
            for claims, severity in (
                    ('{"a":{"role":"service_role"},"z":%s}', "low"),
                    ('{"a":[{"b":{"role":"service_role"}}],"role":"anon","ref":"x","z":%s}', "info"),
                    ('{"a":"\\",\\"role\\":\\"service_role\\"","z":%s}', "low"),
                    ('{"a":"}],\\"role\\":\\"service_role","z":%s}', "low"),
                    ('{"a":"[[[{{{","role":"service_role","z":%s}', "critical"),
                    ('{"a":["]}\\"]}"],"role":"service_role","z":%s}', "critical"),
                    ('{"role":"\\u0073ervice_role","z":%s}', "critical"),
                    ('{"\\u0072ole":"service_role","z":%s}', "critical"),
                    ('{"a\\\\":"\\\\","role":"service_role","z":%s}', "critical"),
                    ('{"role":"anon","ref":"x","z":%s,"role":"service_role"}', "critical"),
                    ('{"role":"service_role","ref":"x","z":%s,"role":"anon"}', "info"),
                    ('{"role":"service_role","z":%s,"role":{"role":"service_role"}}', "low"),
                    ('{"role":"service_role","z":%s,"role":null}', "low")):
                with self.subTest(claims=claims, deep=pad != "[1]"):
                    self.assertEqual(self.one(claims % pad).severity, severity)

    def test_a_huge_number_does_not_hide_the_role(self):
        self.assertEqual(self.one('{"exp":%s,"role":"service_role"}' % ("9" * 5000)).severity, "critical")

    def test_a_byte_that_is_not_utf8_does_not_hide_the_role(self):
        payload = base64.urlsafe_b64encode(b'{"a":"\xff\xed\xa0\x80","role":"service_role"}').decode().rstrip("=")
        hits = detectors.scan("eyJhbGciOiJIUzI1NiJ9." + payload + "." + "s" * 43)
        self.assertEqual([h.severity for h in hits], ["critical"])

    def test_cost_is_linear(self):
        role = '"role":"service_role"'
        for name, text, severities in (
                ("one long run", '"' + "eyJ" * (4 * MB // 3) + '"', []),
                ("no third part", '"' + "eyJhbGciOiJI" * (MB // 6) + ".eyJ" + "a" * (2 * MB) + '"', []),
                ("many parts", '"' + ".eyJhbGciOiJI" * (4 * MB // 13) + '"', []),
                ("many tokens", " ".join([token("{%s}" % role)] * 20_000), ["critical"] * 20_000),
                ("deep", token('{"a":%s,%s}' % (nested(390_000), role)), ["critical"]),
                ("escaped quotes", token('{"a":"%s",%s}' % ('\\"' * 380_000, role)), ["critical"]),
                ("many claims", token("{%s}" % ",".join(['"a":[[]]'] * 80_000 + ['"b":' + nested(200), role])),
                 ["critical"])):
            with self.subTest(name):
                started = time.monotonic()
                self.assertEqual([h.severity for h in detectors.scan(text)], severities)
                self.assertLess(time.monotonic() - started, 10)

    def test_an_unread_token_does_not_claim_its_claims_decode(self):
        good, bad = token('{"role":"service_role"}'), token('{"role";"service_role"}')
        root = folder(self, {"a.js": f'const a="{good}";', "b.js": f'const b="{bad}";'})
        found = {f["severity"]: (f["confidence"], f["basis"]) for f in to_json(Scanner().scan_dir(root))["findings"]}
        self.assertEqual(found["critical"][0], "high")
        self.assertEqual(found["low"], ("medium", "the three-part JWT format; the claims could not be read"))


class UnreadFiles(unittest.TestCase):
    """N18: a file that could not be read makes the report incomplete, and is named."""

    def failing(self, method, names, error=PermissionError(13, "Permission denied")):
        real = getattr(Path, method)

        def fail(path, *args, **kwargs):
            if path.name in names:
                raise error
            return real(path, *args, **kwargs)
        return mock.patch.object(Path, method, fail)

    def check(self, r, unread):
        data = to_json(r)
        self.assertFalse(data["complete"])
        self.assertEqual((data["complete"], data["unread_files"], data["limits_hit"]), (False, unread, []))
        for name in unread:
            self.assertEqual(len([e for e in data["errors"] if e.startswith(name + ": ")]), 1, data["errors"])
        self.assertIn(f"{len(unread)} file(s) could not be read, the scan is incomplete: {unread[0]}",
                      render([r], "info", False, io.StringIO()))

    def test_unreadable_files_in_a_folder(self):
        root = folder(self, {"a.js": "var a=1;\n//# sourceMappingURL=a.js.map\n", "a.js.map": "{}", "b.js": "var b;",
                             "ok.js": "var c;", "backup.zip": "PK", "c.png": "x"})
        with self.failing("read_bytes", {"b.js", "a.js.map"}), self.failing("open", {"backup.zip"}):
            self.check(Scanner().scan_dir(root), ["a.js.map", "b.js", "backup.zip"])
        self.assertTrue(to_json(Scanner().scan_dir(root))["complete"])
        self.assertEqual(to_json(Scanner().scan_dir(root))["unread_files"], [])

    def test_a_file_that_cannot_be_examined(self):
        root = folder(self, {"a.js": "var a=1;", "b.js": "var b;"})
        with self.failing("stat", {"b.js"}):
            self.check(Scanner().scan_dir(root), ["b.js"])

    def test_a_git_folder_that_cannot_be_read(self):
        root = folder(self, {"a.js": "var a=1;", ".git/HEAD": "ref: refs/heads/main\n"})
        with self.failing("stat", {"HEAD"}):
            self.check(Scanner().scan_dir(root), [".git/HEAD"])
        (root / ".git" / "HEAD").unlink()                           # no HEAD: not a repository
        r = Scanner().scan_dir(root)
        self.assertEqual((r.complete, r.findings), (True, []))

    def test_a_listed_file_that_is_not_found(self):
        # Windows answers "not found" for a path over 260 characters; only a dangling link has no file behind it
        root = folder(self, {"a.js": "var a=1;", "b.js": "var b;"})
        with self.failing("stat", {"b.js"}, FileNotFoundError(2, "No such file or directory")):
            self.check(Scanner().scan_dir(root), ["b.js"])
            with mock.patch("os.path.islink", lambda path: Path(path).name == "b.js"):
                self.assertTrue(Scanner().scan_dir(root).complete)

    @unittest.skipUnless(os.name == "nt", "the 260-character limit is a Windows thing")
    def test_a_path_over_260_characters_is_read_or_named(self):
        root = folder(self, {"a.js": "var a=1;"}).resolve()
        name = "k" * (250 - len(str(root))) + "/" + "b" * 60 + ".js"
        deep = "\\\\?\\" + str(root / name)
        os.mkdir(os.path.dirname(deep))
        with open(deep, "w", encoding="utf-8") as f:
            f.write(f'const k="{F.supabase_jwt("service_role")}";')
        self.addCleanup(lambda: (os.remove(deep), os.rmdir(os.path.dirname(deep))))
        r = Scanner().scan_dir(root)
        if r.complete:                                              # LongPathsEnabled=1: the file was read
            self.assertEqual([f.severity for f in r.findings], ["critical"])
        else:
            self.assertEqual(r.unread_files, [name])

    @unittest.skipUnless(os.name == "nt", "the 260-character limit is a Windows thing")
    def test_a_git_head_at_the_path_limit_is_found_or_named(self):
        for length in (258, 259, 260, 261, 262, 266):
            with self.subTest(length=length):
                root = folder(self, {"a.js": "var a=1;"}).resolve()
                sub = "k" * (length - len(str(root)) - len("//.git/HEAD"))
                deep = "\\\\?\\" + str(root / sub)
                os.makedirs(deep + "\\.git")
                self.addCleanup(shutil.rmtree, deep)
                with open(deep + "\\.git\\HEAD", "w", encoding="utf-8") as f:
                    f.write("ref: refs/heads/main\n")
                self.assertEqual(len(str(root / sub / ".git" / "HEAD")), length)
                r = Scanner().scan_dir(root)
                if r.complete:                                      # short enough, or LongPathsEnabled=1
                    self.assertEqual([f.rule for f in r.findings], ["git-exposed"])
                else:
                    self.assertGreaterEqual(length, 260)
                    self.assertTrue(r.unread_files[0].startswith(sub), r.unread_files)

    def test_a_declared_map_in_a_skipped_folder_that_cannot_be_read(self):
        root = folder(self, {"a.js": "var a=1;\n//# sourceMappingURL=node_modules/a.js.map\n",
                             "node_modules/a.js.map": "{}"})
        with self.failing("stat", {"a.js.map"}), mock.patch("os.path.isfile", lambda path: False):
            self.check(Scanner().scan_dir(root), ["node_modules/a.js.map"])

    def test_a_folder_that_cannot_be_listed(self):
        root = folder(self, {"a.js": "var a=1;", "sub/b.js": "var b;"})
        real = os.scandir

        def scandir(path="."):
            if Path(path).name == "sub":
                raise PermissionError(13, "Permission denied", str(path))
            return real(path)
        with mock.patch("os.scandir", scandir):
            self.check(Scanner().scan_dir(root), ["sub"])

    def test_a_large_file_is_a_limit_and_named(self):
        root = folder(self, {})
        with open(root / "big.js", "wb") as f:
            f.truncate(51 * MB)
        data = to_json(Scanner().scan_dir(root))
        self.assertEqual((data["complete"], data["unread_files"], data["limits_hit"]),
                         (False, ["big.js"], ["big.js: larger than 50 MB, not read"]))

    def test_scripts_and_maps_of_a_site(self):
        site = Site({"/": '<!doctype html><script src="/a.js"></script><script src="/b.js"></script>'
                          '<script src="/gone.js"></script>',
                     "/a.js": (500, {}, ""), "/b.js": "var b=1;\n//# sourceMappingURL=b.js.map\n",
                     "/b.js.map": (503, {}, "")}, spa_fallback=False)
        self.addCleanup(site.close)
        r = Scanner().scan_url(site.url + "/", probe_files=False)
        self.check(r, [f"{site.url}/a.js", f"{site.url}/b.js.map"])             # a 404 is not a file of the site


class BuildFolder(unittest.TestCase):
    def test_source_map_outside_the_folder_is_not_read(self):
        outside = folder(self, {"secret.map": source_map("x.js", ["x.ts"], [f"const k='{F.stripe()}'"], [])})
        root = folder(self, {})
        ref = os.path.relpath(outside / "secret.map", root).replace(os.sep, "/")
        (root / "a.js").write_text(f"var a=1;\n//# sourceMappingURL={ref}\n", encoding="utf-8")
        r = Scanner().scan_dir(root)
        self.assertEqual((r.maps, r.findings), ([], []))
        self.assertIn(f"a.js: source map {ref} is outside the folder, not read", r.errors)

    @unittest.skipUnless(os.name == "nt", "UNC paths are a Windows thing")
    def test_unc_map_reference_is_not_resolved(self):
        root = folder(self, {"a.js": "var a=1;\n//# sourceMappingURL=\\\\198.51.100.1\\share\\a.js.map\n"})
        resolve = Path.resolve

        def no_unc(self, *args, **kwargs):
            if str(self).startswith("\\\\198.51.100.1"):
                raise AssertionError(f"resolved {self}")
            return resolve(self, *args, **kwargs)
        with mock.patch.object(Path, "resolve", no_unc):
            r = Scanner().scan_dir(root)
        self.assertEqual(r.errors, ["a.js: source map \\\\198.51.100.1\\share\\a.js.map is outside the folder, not read"])

    def test_a_map_reference_with_a_nul_is_not_a_file_name(self):
        root = folder(self, {"a.js": f'const k="{F.stripe()}";\n//# sourceMappingURL=a\0.js.map\n'})
        r = Scanner().scan_dir(root)
        self.assertEqual([f.severity for f in r.findings], ["critical"])
        self.assertEqual(r.errors, ["a.js: source map a\0.js.map is not a file name, not read"])
        self.assertNotIn("\0", render([r], "info", False, io.StringIO()))

    def test_large_build_file_is_named_as_not_read(self):
        root = folder(self, {})
        with open(root / "big.js", "wb") as f:
            f.truncate(51 * MB)
        self.assertEqual(Scanner().scan_dir(root).limits_hit, ["big.js: larger than 50 MB, not read"])

    def test_root_relative_map_reference(self):
        root = folder(self, {"assets/a.js": "var a=1;\n//# sourceMappingURL=/assets/a.js.map\n",
                             "assets/a.js.map": source_map("a.js", ["src/a.ts"], ["// a\n"], [])})
        self.assertEqual([(m.url, m.how) for m in Scanner().scan_dir(root).maps], [("assets/a.js.map", "declared")])

    def test_probe_file_is_read_in_part(self):
        root = folder(self, {})
        with open(root / "backup.zip", "wb") as f:
            f.write(b"PK\x03\x04" + b"\0" * (32 * MB))
        r = None

        def run():
            nonlocal r
            r = Scanner().scan_dir(root)
        self.assertLess(peak_mb(run), 8)
        self.assertEqual([f.rule for f in r.findings], ["archive-served"])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_fifo_in_the_folder_is_not_read(self):
        root = folder(self, {"a.js": "var a=1;"})
        os.mkfifo(root / "b.js")
        done = threading.Event()
        threading.Thread(target=lambda: (Scanner().scan_dir(root), done.set()), daemon=True).start()
        self.assertTrue(done.wait(10), "scan blocked on a FIFO")


class Output(unittest.TestCase):
    def test_terminal_escapes_and_bidi_are_shown_escaped(self):
        js = ('const db="postgres://u\x1b]0;owned\x07:' + F.password() + '@h\u202eost.example";\n'
              '//# sourceMappingURL=a.js.map\n')
        root = folder(self, {"a.js": js, "a.js.map": json.dumps(
            {"version": 3, "sources": ["src/config\x1b[2J\n  CRITICAL   fake.ts"],
             "sourcesContent": ["const password = '" + F.password() + "'"], "mappings": ""})})
        out = render([Scanner().scan_dir(root)], "info", False, io.StringIO())
        for ch in ("\x1b", "\x07", "\u202e"):
            self.assertNotIn(ch, out)
        self.assertIn("\\x1b]0;owned\\x07", out)
        self.assertFalse([line for line in out.splitlines() if line.lstrip().startswith("CRITICAL   fake")])

    def test_json_holds_no_secret_unless_asked(self):
        key, pw = F.openai(), F.password()
        root = folder(self, {"a.js": f'const e={{VITE_OPENAI_API_KEY:"{key}",VITE_API_URL:"https://api.example.com"}};'
                                     f'fetch("https://admin:{pw}@api.example.com/x");'})
        for show in (False, True):
            data = json.dumps(to_json(Scanner(show_secrets=show).scan_dir(root)))
            self.assertEqual((key in data, pw in data), (show, show))
            self.assertIn("https://api.example.com", data)

    def test_json_schema_2(self):
        root = folder(self, {"a.js": f'const k="{F.stripe()}";const h="http://10.0.0.5/";'})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main([str(root), "--json"])
        data = json.loads(out.getvalue())
        self.assertEqual((data["schema_version"], data["complete"], data["limits_hit"]), (2, True, []))
        self.assertEqual({(f["rule"], f["confidence"]) for f in data["findings"]},
                         {("stripe-secret-key", "high"), ("internal-host", "medium")})
        self.assertTrue(all(f["basis"] for f in data["findings"]))

    def test_source_has_no_control_or_bidi_characters(self):
        top = Path(__file__).resolve().parent.parent
        for path in [*top.glob("bundleleak/*.py"), *top.glob("tests/*.py"), top / "README.md"]:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path.name):
                self.assertEqual([hex(ord(c)) for c in HIDDEN.findall(text)], [])

    def test_json_redacts_a_key_in_a_host_example(self):
        key = F.stripe()
        root = folder(self, {"a.js": f'fetch("https://api.example.com/v1?token={key}")'})
        self.assertNotIn(key, json.dumps(to_json(Scanner().scan_dir(root))))

    def test_every_rule_has_a_confidence(self):
        rules = {r.id for r in detectors.RULES} | {p.rule for p in exposed.PROBES} | {
            "public-env-secret", "public-env-key", "env-file", "source-map-exposed", "internal-host",
            "non-production-host"}
        self.assertEqual(rules - set(scan.CONFIDENCE), set())


class PublicByDesign(unittest.TestCase):
    def scan(self, js):
        return {(f.rule, f.severity, f.title) for f in Scanner().scan_dir(folder(self, {"a.js": js})).findings}

    def test_publishable_keys_in_public_variables(self):
        pk = F.j("pk", "_live_", F.rand(32))
        self.assertEqual(self.scan(f'const e={{VITE_STRIPE_KEY:"{pk}"}};'),
                         {("public-env-key", "info", "Publishable key in a public variable: VITE_STRIPE_KEY")})
        self.assertIn(("public-env-key", "info", "Publishable key in a public variable: VITE_SUPABASE_KEY"),
                      self.scan(f'const e={{VITE_SUPABASE_KEY:"{F.supabase_jwt("anon")}"}};'))

    def test_a_secret_in_a_public_variable_is_still_reported(self):
        found = self.scan(f'const e={{VITE_OPENAI_API_KEY:"{F.openai()}"}};')
        self.assertIn(("public-env-key", "low", "API key shipped through a public variable: VITE_OPENAI_API_KEY"),
                      found)
        self.assertIn(("openai-api-key", "critical", "OpenAI API key"), found)

    def test_maps_key(self):
        key = F.google_api_key()
        self.assertEqual(self.scan(f's.src="https://maps.googleapis.com/maps/api/js?key={key}&callback=init";'),
                         {("google-api-key", "low", "Google Maps API key")})
        self.assertEqual(self.scan(f'const k="{key}";'), {("google-api-key", "medium", "Google API key")})
        self.assertEqual(self.scan(f'const k="{key}";' + " " * 50 + 'load("https://maps.googleapis.com/maps/api/js");'),
                         {("google-api-key", "medium", "Google API key")})

    def test_key_in_a_script_tag_is_found_and_redacted(self):
        key = F.google_api_key()
        site = Site({"/": f'<!doctype html><script src="https://maps.googleapis.com/maps/api/js?key={key}"></script>'})
        self.addCleanup(site.close)
        r = Scanner().scan_url(site.url + "/", probe_files=False)
        self.assertEqual([(f.rule, f.title) for f in r.findings], [("google-api-key", "Google Maps API key")])
        self.assertEqual(len(r.third_party), 1)
        self.assertNotIn(key, r.third_party[0])


if __name__ == "__main__":
    unittest.main()
