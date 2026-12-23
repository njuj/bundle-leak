"""Terminal output escapes by Unicode category, not by a list (TT-3).

Synthetic inputs only: strings built in memory and build folders in a temporary directory whose file names and
source-map paths are hostile (one line of JavaScript naming a private address, no secret). Nothing is fetched.
Each test fails before this change, which escaped a fixed list: tag characters (U+E0000-E007F), U+00AD and other
format characters reached the terminal raw, and so did a target that is neither a URL nor a folder."""

import contextlib
import io
import json
import tempfile
import unicodedata
import unittest
from unittest import mock
from pathlib import Path

import fakes as F
from bundleleak.cli import clean, main, render, to_json
from bundleleak.scan import Scanner

UNSAFE = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
LONE = b"\xff".decode("utf-8", "surrogateescape")        # what a non-UTF-8 byte becomes under surrogateescape
# (raw, as printed)
HOSTILE = [
    ("\x1b[31mred", r"\x1b[31mred"),                     # CSI colour
    ("\x1b[10;5Hmoved", r"\x1b[10;5Hmoved"),             # CSI cursor move
    ("\x1b[2J\x1b[H", r"\x1b[2J\x1b[H"),                 # clear screen, cursor home
    ("\x1b]0;owned\x07", r"\x1b]0;owned\x07"),           # OSC 0 title, BEL terminator
    ("\x1b]52;c;ZXZpbA==\x1b\\", r"\x1b]52;c;ZXZpbA==\x1b" "\\"),   # OSC 52 clipboard, ST terminator
    ("\x9b2J", r"\x9b2J"),                               # C1 CSI
    ("ok\rFAKE", r"ok\x0dFAKE"),                         # carriage return overwrites the line
    ("abc\x08\x08\x08xyz", r"abc\x08\x08\x08xyz"),       # backspace
    ("\u202etxt.exe", r"\u202etxt.exe"),                 # right-to-left override
    ("\u2066\u2067\u2068\u2069", r"\u2066\u2067\u2068\u2069"),   # bidi isolates
    ("a\u2028b\u2029c", r"a\u2028b\u2029c"),             # line and paragraph separators
    ("a\u200bb\ufeffc", r"a\u200bb\ufeffc"),             # zero-width space, BOM
    ("x\U000e0041\U000e007f", r"x\U000e0041\U000e007f"),  # tag characters: invisible text
    ("a\U0001d173b", r"a\U0001d173b"),                   # musical format character
    ("lone" + LONE, r"lone\udcff"),                      # lone surrogate
    ("a\u2065b", r"a\u2065b"),                           # unassigned, inside the bidi block
    ("a\u0378\U00050000b", r"a\u0378\U00050000b"),        # unassigned in Unicode 15.0, 16.0 and 17.0
]
ORDINARY = ["plain ascii ~!@#$%^&*()", "\u0645\u0642\u0647\u0649 \u4e2d\u6587 caf\u00e9 e\u0301", "tab\tkept",
            "\U0001f600 emoji", "\u00a0nbsp and \u3000ideographic space"]


def raw_unsafe(text: str, allowed: str = "\n") -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in UNSAFE and c not in allowed})




class Escaper(unittest.TestCase):
    def test_every_control_format_and_separator_character_is_escaped(self):
        bad = [f"U+{n:04X}" for n in range(0x110000)
               if unicodedata.category(chr(n)) in UNSAFE and raw_unsafe(clean(chr(n)), "")]
        self.assertEqual(bad, [])

    def test_hostile_sequences_print_as_escapes_and_ordinary_text_is_unchanged(self):
        for raw, shown in HOSTILE:
            with self.subTest(shown=shown):
                self.assertEqual(clean(f"<{raw}>"), f"<{shown}>")
        self.assertEqual(clean("a\tb\nc"), r"a\x09b\x0ac")
        for text in ORDINARY[:2] + ORDINARY[3:] + ["private use \ue000\U000f0000"]:
            self.assertEqual(clean(text), text)


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([*map(str, argv), "--no-color"])
    return code, out.getvalue(), err.getvalue()


JS = 'fetch("http://10.0.0.5/api/x");\n'


class Report(unittest.TestCase):
    def test_source_map_paths_are_escaped_and_json_keeps_them(self):
        kept = [(raw, s) for raw, s in HOSTILE if "\\" not in raw]     # a backslash is read as a folder separator
        bad = "".join(raw for raw, _ in kept)
        shown = "".join(s for _, s in kept)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.js").write_text(JS + "//# sourceMappingURL=a.js.map\n", encoding="utf-8")
            content = "const password = '" + F.password() + "'"         # a fake secret built at run time
            Path(d, "a.js.map").write_text(json.dumps({"version": 3, "sources": ["src/x" + bad + ".ts"],
                                                       "sourcesContent": [content], "mappings": ""}),
                                           encoding="utf-8")
            report = Scanner().scan_dir(Path(d))
        out = render([report], "info", False, io.StringIO())
        self.assertEqual(raw_unsafe(out), [])
        self.assertIn("src/x" + shown + ".ts", out)
        data = json.loads(json.dumps(to_json(report)))                   # JSON keeps the value itself
        self.assertIn("src/x" + bad + ".ts", [loc["source"] for f in data["findings"] for loc in f["locations"]])

    def test_a_target_that_is_neither_url_nor_folder_is_escaped(self):
        code, out, err = run("nothing\U000e0041\u202e\x1b[2J")
        self.assertEqual(code, 2)
        self.assertEqual(raw_unsafe(err), [])
        self.assertIn(r"nothing\U000e0041\u202e\x1b[2J", err)


NAMES = ["bidi\u202eabc.js", "tag\U000e0041\U000e0042.js", "zw\u200b\ufeff.js", "line\u2028sep.js",
         "isolate\u2066x\u2069.js", "c1\x9b2J.js", "nel\x85.js", "lone\udc80.js", "soft\xadhyphen.js",
         "esc\x1b[2J.js", "cr\rx.js"]


class HostileFileNames(unittest.TestCase):
    """Files whose names this OS accepts (Windows: bidi, tag, zero-width, U+2028, C1, U+00AD, lone surrogates)."""

    def test_printed_asset_names_are_escaped(self):
        tried = 0
        for name in NAMES:
            with tempfile.TemporaryDirectory() as d:     # one folder each: a finding lists its first places only
                try:
                    Path(d, name).write_text(JS, encoding="utf-8")
                except (OSError, UnicodeError):
                    continue                     # this file system does not accept the name
                tried += 1
                with self.subTest(name=ascii(name)):
                    code, out, err = run(d)
                    self.assertEqual(raw_unsafe(out + err), [], err)
                    self.assertIn(clean(name), out)
        self.assertGreaterEqual(tried, 6)


class UnexpectedError(unittest.TestCase):
    def test_the_traceback_of_an_unexpected_error_is_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, mock.patch("bundleleak.cli.Scanner", side_effect=RuntimeError("boom " + bad)), \
                contextlib.redirect_stderr(err):
            code = main([d])
        err = err.getvalue()
        self.assertEqual(code, 2)                    # the tool's own error code: 1 means findings
        self.assertTrue(err.startswith("Traceback (most recent call last):"))
        self.assertIn("\nRuntimeError: boom " + shown + "\n", err)
        self.assertEqual(raw_unsafe(err), [])


class UsageError(unittest.TestCase):
    def test_the_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error; a file name can start with - (tool * in a folder)
        import contextlib, io
        from bundleleak.cli import build_parser
        bad = "--x" + "".join(raw for raw, _ in HOSTILE)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            build_parser().parse_args(["x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: ", err.getvalue())
        self.assertIn("--x" + "".join(s for _, s in HOSTILE), err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
