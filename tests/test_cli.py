"""The command line: output formats, exit codes, redaction."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import fakes as F
from bundleleak import __version__
from bundleleak.cli import main


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


class Cli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = F.stripe()
        (self.root / "dist").mkdir()
        (self.root / "dist" / "app.js").write_text(f'const k="{self.key}";fetch("http://10.1.2.3/x")', encoding="utf-8")
        (self.root / "clean").mkdir()
        (self.root / "clean" / "app.js").write_text('console.log("hi")', encoding="utf-8")

    def test_text_report_is_redacted(self):
        code, out, _ = run(self.root / "dist", "--no-color")
        self.assertEqual(code, 1)
        self.assertIn(f"bundle-leak v{__version__}", out)
        self.assertIn("CRITICAL", out)
        self.assertIn("app.js:1:10", out)
        self.assertNotIn(self.key, out)
        self.assertIn(self.key[:12], out)

    def test_show_secrets(self):
        _, out, _ = run(self.root / "dist", "--no-color", "--show-secrets")
        self.assertIn(self.key, out)

    def test_exit_codes(self):
        self.assertEqual(run(self.root / "clean")[0], 0)
        self.assertEqual(run(self.root / "dist", "--fail-on", "critical")[0], 1)
        low_only = self.root / "low"
        low_only.mkdir()
        (low_only / "a.js").write_text('fetch("http://10.1.2.3/x")', encoding="utf-8")
        self.assertEqual(run(low_only)[0], 0)                       # low is below the default --fail-on high
        self.assertEqual(run(low_only, "--fail-on", "low")[0], 1)
        self.assertEqual(run(self.root / "missing")[0], 2)
        self.assertEqual(run("ftp://example.com")[0], 2)
        self.assertEqual(run(self.root / "dist", "--header", "no-colon")[0], 2)

    def test_min_severity(self):
        _, out, _ = run(self.root / "dist", "--no-color", "--min-severity", "critical")
        self.assertNotIn("Internal hostnames", out)
        self.assertIn("1 critical", out)                            # the summary still counts everything

    def test_json(self):
        code, out, _ = run(self.root / "dist", "--json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["mode"], "dir")
        self.assertEqual({f["rule"] for f in data["findings"]}, {"stripe-secret-key", "internal-host"})
        self.assertNotIn(self.key, out)

    def test_sarif(self):
        sarif = self.root / "out.sarif"
        run(self.root / "dist", "--sarif", sarif, "--no-color")
        data = json.loads(sarif.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "2.1.0")
        results = data["runs"][0]["results"]
        hit = next(r for r in results if r["ruleId"] == "stripe-secret-key")
        self.assertEqual(hit["level"], "error")
        self.assertEqual(hit["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "app.js")
        self.assertEqual(hit["locations"][0]["physicalLocation"]["region"], {"startLine": 1, "startColumn": 10})
        self.assertNotIn(self.key, sarif.read_text(encoding="utf-8"))

    def test_several_targets(self):
        _, out, _ = run(self.root / "dist", self.root / "clean", "--json")
        self.assertEqual(len(json.loads(out)), 2)

    def test_a_target_that_cannot_be_scanned_does_not_end_the_run(self):
        # each failed target is reported and the others are still scanned; any failure gives exit 2
        missing = self.root / "no-such-folder"
        code, out, err = run(self.root / "dist", missing, self.root / "clean", "--json")
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertEqual([d["target"] for d in data], [str(self.root / "dist"), str(missing), str(self.root / "clean")])
        self.assertTrue(data[0]["findings"])
        self.assertNotIn("error", data[0])
        self.assertEqual((data[1]["error"], data[1]["complete"], data[1]["findings"]),
                         ("neither an http(s) URL nor a folder", False, []))
        self.assertTrue(data[2]["complete"])
        self.assertIn(f"{missing} is neither an http(s) URL nor a folder", err)
        code, out, err = run(self.root / "dist", missing)                  # text: the scanned target's report
        self.assertEqual(code, 2)
        self.assertIn("stripe", out.lower())

    def test_a_url_without_assets_is_reported_and_the_next_target_scanned(self):
        from unittest import mock
        from bundleleak.scan import Report
        down = Report(target="http://127.0.0.1:9/", mode="url", errors=["connection refused (synthetic)"])
        with mock.patch("bundleleak.cli.Scanner.scan_url", return_value=down):
            code, out, err = run("http://127.0.0.1:9/", self.root / "clean", "--json")
            self.assertEqual(code, 2)
            data = json.loads(out)
            self.assertEqual(data[0]["error"], "could not fetch: connection refused (synthetic)")
            self.assertEqual(data[1]["target"], str(self.root / "clean"))
            self.assertIn("could not fetch http://127.0.0.1:9/: connection refused (synthetic)", err)
            code, out, err = run("http://127.0.0.1:9/", "--json")          # nothing scanned: no report, as before
            self.assertEqual((code, out), (2, ""))
        code, out, err = run(self.root / "nope", "--json")
        self.assertEqual((code, out), (2, ""))


if __name__ == "__main__":
    unittest.main()
