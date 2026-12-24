"""What a hostile site, bundle or build folder can throw at a scan: every answer bounded, never a crash, and
nothing from the scanned content able to act on the terminal or leak a secret into the report."""

import base64
import contextlib
import io
import json
import os
import re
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
        try:
            json.loads(base64.urlsafe_b64decode(hiding + "=" * (-len(hiding) % 4)))
            readable = True
        except RecursionError:      # Python 3.10 (CI): this depth cannot be read at all, so the claims are lost
            readable = False
        if readable:
            self.assertEqual(detectors.jwt_claims(hidden), {"role": "service_role"})
            self.assertEqual([(h.rule, h.severity) for h in detectors.scan(f'createClient(u,"{hidden}")')],
                             [("jwt", "critical")])
        else:                       # N21, open and not fixed: no finding when the claims cannot be parsed
            self.assertIsNone(detectors.jwt_claims(hidden))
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
