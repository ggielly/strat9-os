#!/usr/bin/env python3
"""Unit and CLI tests for the dependency-free profile flamegraph utility."""

import io
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from tools.scripts import profile_html as pf


SCRIPT = Path(__file__).resolve().parents[1] / "profile_html.py"
SVG_NS = {"s": "http://www.w3.org/2000/svg"}
SVG_RE = re.compile(r"<svg\b.*?</svg>", re.DOTALL)


def stacks_from(*lines):
    stacks, warnings = pf.parse_folded("\n".join(lines) + "\n")
    return stacks, warnings


class SplitFramesTests(unittest.TestCase):
    def test_plain_frames_split_on_semicolons(self):
        self.assertEqual(pf.split_frames("root;a;b"), ("root", "a", "b"))

    def test_escaped_semicolon_stays_inside_one_frame(self):
        self.assertEqual(pf.split_frames(r"root;a\;b"), ("root", "a;b"))

    def test_escaped_backslash_is_decoded(self):
        self.assertEqual(pf.split_frames(r"root;a\\b"), ("root", r"a\b"))

    def test_unknown_escape_is_preserved_literally(self):
        self.assertEqual(pf.split_frames(r"root;a\qb"), ("root", r"a\qb"))

    def test_escaped_carriage_return_and_newline_are_decoded(self):
        self.assertEqual(pf.split_frames(r"root;a\rb\nc"), ("root", "a\rb\nc"))

    def test_dangling_backslash_is_a_parser_error(self):
        with self.assertRaises(ValueError):
            pf.split_frames("root;broken\\")

    def test_empty_text_is_one_empty_frame(self):
        self.assertEqual(pf.split_frames(""), ("",))


class ParseLineTests(unittest.TestCase):
    def test_parses_a_typical_profile_dump_line(self):
        frames, count = pf.parse_folded_line(
            "root;cpu=0;pid=42;tid=43;0xffffffff80123456;0xffffffff80120000 17")
        self.assertEqual(frames, ("root", "cpu=0", "pid=42", "tid=43",
                                  "0xffffffff80123456", "0xffffffff80120000"))
        self.assertEqual(count, 17)

    def test_trailing_count_is_split_from_frames_containing_spaces(self):
        frames, count = pf.parse_folded_line("root;a symbol with spaces 9")
        self.assertEqual(frames, ("root", "a symbol with spaces"))
        self.assertEqual(count, 9)

    def test_leading_and_trailing_whitespace_is_ignored(self):
        self.assertEqual(pf.parse_folded_line("  root;a 3  "), (("root", "a"), 3))

    def test_leading_zero_count_is_decimal(self):
        self.assertEqual(pf.parse_folded_line("root 007")[1], 7)

    def test_negative_count_is_rejected(self):
        with self.assertRaises(ValueError):
            pf.parse_folded_line("root -1")

    def test_non_decimal_count_is_rejected(self):
        for count in ("1.5", "0x10", "+2", "x", ""):
            with self.subTest(count=count):
                with self.assertRaises(ValueError):
                    pf.parse_folded_line(f"root {count}")

    def test_missing_count_is_rejected(self):
        with self.assertRaises(ValueError):
            pf.parse_folded_line("root;a")

    def test_blank_line_is_rejected(self):
        with self.assertRaises(ValueError):
            pf.parse_folded_line("   ")

    def test_empty_frame_is_rejected(self):
        for line in (";root 1", "root;;leaf 1", "root; 1"):
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    pf.parse_folded_line(line)

    def test_parse_line_returns_none_instead_of_raising(self):
        self.assertIsNone(pf.parse_line("not a folded line"))
        self.assertEqual(pf.parse_line("root 1"), (("root",), 1))

    def test_dangling_escape_is_reported_as_malformed(self):
        self.assertIsNone(pf.parse_line("root;a\\ 1"))


class ParseFoldedTests(unittest.TestCase):
    def test_duplicate_stacks_are_summed(self):
        stacks, warnings = stacks_from("root;a 2", "root;a 3")
        self.assertEqual(stacks, Counter({("root", "a"): 5}))
        self.assertEqual(warnings, 0)

    def test_different_stacks_remain_separate(self):
        stacks, _ = stacks_from("root;a 1", "root;b 1")
        self.assertEqual(len(stacks), 2)

    def test_malformed_nonblank_lines_are_counted(self):
        stacks, warnings = stacks_from("root;a 1", "bad line", "root;b nope")
        self.assertEqual(stacks, Counter({("root", "a"): 1}))
        self.assertEqual(warnings, 2)

    def test_blank_lines_do_not_warn(self):
        self.assertEqual(pf.parse_folded("\n \n\t\n"), (Counter(), 0))

    def test_empty_input(self):
        self.assertEqual(pf.parse_folded([]), (Counter(), 0))
        self.assertEqual(pf.parse_folded(""), (Counter(), 0))

    def test_accepts_text_and_line_iterables_equally(self):
        text = "root;a 1\nroot;b 2\n"
        self.assertEqual(pf.parse_folded(text), pf.parse_folded(io.StringIO(text)))

    def test_escaped_frames_are_unescaped_in_keys(self):
        stacks, _ = stacks_from(r"root;k\;v 4")
        self.assertIn(("root", "k;v"), stacks)


class SymbolTests(unittest.TestCase):
    def test_loads_nm_address_type_name_rows(self):
        symbols = pf.load_symbols(["0000000000401000 T _start\n",
                                   "0000000000402000 t helper\n"])
        self.assertEqual(symbols.addresses, (0x401000, 0x402000))
        self.assertEqual(symbols.lookup(0x401000), "_start")
        self.assertEqual(symbols.warnings, 0)

    def test_loads_address_name_rows_with_spaces(self):
        symbols = pf.load_symbols("0x1000 alpha beta\n")
        self.assertEqual(symbols.lookup(0x1000), "alpha beta")

    def test_malformed_symbol_lines_are_counted_and_skipped(self):
        symbols = pf.load_symbols(["", "not-an-address symbol", "1000", "-10 bad",
                                   "1000 T valid"])
        self.assertEqual(symbols.lookup(0x1000), "valid")
        self.assertEqual(symbols.warnings, 3)

    def test_duplicate_addresses_choose_lexicographically_first_name(self):
        symbols = pf.load_symbols(["1000 zebra\n", "1000 alpha\n"])
        self.assertEqual(symbols.lookup(0x1000), "alpha")

    def test_nearest_lower_symbol_is_used(self):
        symbols = pf.load_symbols(["1000 first\n", "2000 second\n"])
        self.assertEqual(pf.symbolize_frame("0x1FFF", symbols), "first")
        self.assertEqual(pf.symbolize_frame("0x2FFF", symbols), "second")

    def test_exact_symbol_match(self):
        symbols = pf.load_symbols(["1000 exact\n"])
        self.assertEqual(pf.symbolize_frame("0x1000", symbols), "exact")

    def test_address_before_first_symbol_is_unchanged(self):
        symbols = pf.load_symbols(["1000 first\n"])
        self.assertEqual(pf.symbolize_frame("0x0FFF", symbols), "0x0FFF")

    def test_non_hex_frames_are_never_symbolized(self):
        symbols = pf.load_symbols(["1000 first\n"])
        self.assertEqual(pf.symbolize_frame("kernel_main", symbols), "kernel_main")

    def test_without_a_symbol_table_hex_frames_are_unchanged(self):
        self.assertEqual(pf.symbolize_frame("0xdeadbeef"), "0xdeadbeef")

    def test_symbolize_stacks_rebuilds_frame_tuples(self):
        symbols = pf.load_symbols(["1000 fn\n"])
        stacks = Counter({("root", "0x1004"): 2})
        self.assertEqual(pf.symbolize_stacks(stacks, symbols),
                         Counter({("root", "fn"): 2}))

    def test_symbolize_stacks_without_symbols_is_a_copy(self):
        stacks = Counter({("root", "0x1000"): 1})
        copied = pf.symbolize_stacks(stacks)
        self.assertEqual(copied, stacks)
        self.assertIsNot(copied, stacks)


class FoldedRenderingTests(unittest.TestCase):
    def test_exact_escaped_folded_output(self):
        stacks = Counter({("root", "a;b", r"c\d", "e\rf\ng"): 3})
        self.assertEqual(pf.render_folded(stacks),
                         "root;a\\;b;c\\\\d;e\\rf\\ng 3\n")

    def test_output_is_sorted_lexicographically(self):
        stacks = Counter({("root", "b"): 1, ("root", "a"): 2})
        self.assertEqual(pf.render_folded(stacks), "root;a 2\nroot;b 1\n")

    def test_zero_counts_are_ignored_and_negative_counts_rejected(self):
        self.assertEqual(pf.render_folded({("root", "a"): 0}), "")
        with self.assertRaises(ValueError):
            pf.render_folded({("root", "a"): -1})

    def test_escaped_output_round_trips_through_the_parser(self):
        original = Counter({("root", "a;b", r"c\d", "e\rf\ng"): 3})
        parsed, warnings = pf.parse_folded(pf.render_folded(original))
        self.assertEqual(parsed, original)
        self.assertEqual(warnings, 0)

    def test_empty_folded_output(self):
        self.assertEqual(pf.render_folded(Counter()), "")


class SvgTests(unittest.TestCase):
    def test_standalone_svg_is_valid_xml_with_default_title(self):
        svg = pf.render_svg(Counter({("root", "a"): 1}))
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(root.find("s:title", SVG_NS).text, "Kernel profile flamegraph")
        self.assertTrue(svg.startswith('<?xml version="1.0"'))
        self.assertNotIn("<script", svg)

    def test_all_frame_rectangles_are_bounded(self):
        stacks = Counter({("root", "a"): 3, ("root", "b"): 2, ("root", "b", "c"): 1})
        root = ET.fromstring(pf.render_svg(stacks))
        width = float(root.attrib["width"])
        height = float(root.attrib["height"])
        rects = root.findall(".//s:rect[@class='frame']", SVG_NS)
        self.assertEqual(len(rects), 4)
        for rect in rects:
            x = float(rect.attrib["x"])
            y = float(rect.attrib["y"])
            rect_width = float(rect.attrib["width"])
            rect_height = float(rect.attrib["height"])
            self.assertGreaterEqual(x, 0)
            self.assertGreaterEqual(y, 0)
            self.assertGreater(rect_width, 0)
            self.assertGreater(rect_height, 0)
            self.assertLessEqual(x + rect_width, width + 0.002)
            self.assertLessEqual(y + rect_height, height)

    def test_child_widths_are_proportional_to_counts(self):
        stacks = Counter({("root", "a"): 2, ("root", "b"): 1})
        root = ET.fromstring(pf.render_svg(stacks))
        children = [rect for rect in root.findall(".//s:rect[@class='frame']", SVG_NS)
                    if float(rect.attrib["y"]) == 30]
        self.assertEqual(len(children), 2)
        self.assertAlmostEqual(float(children[0].attrib["width"]), 1180 * 2 / 3, places=2)
        self.assertAlmostEqual(float(children[1].attrib["width"]), 1180 / 3, places=2)
        self.assertAlmostEqual(float(children[0].attrib["x"]) +
                               float(children[0].attrib["width"]),
                               float(children[1].attrib["x"]), places=2)

    def test_labels_include_sample_counts(self):
        svg = pf.render_svg(Counter({("root", "a", "b"): 4}))
        labels = [node.text for node in ET.fromstring(svg).findall(".//s:text", SVG_NS)]
        self.assertEqual(labels, ["root (4 samples)", "a (4 samples)", "b (4 samples)"])

    def test_long_labels_are_capped(self):
        long_name = "x" * 1000
        svg = pf.render_svg(Counter({("root", long_name): 1}))
        self.assertNotIn(long_name, svg)
        self.assertIn("…", svg)
        labels = [node.text for node in ET.fromstring(svg).findall(".//s:text", SVG_NS)]
        self.assertTrue(all(len(label) <= pf.MAX_LABEL for label in labels))

    def test_title_and_frame_text_are_xml_escaped(self):
        title = 'Profile <boot> & "init"'
        symbols = pf.load_symbols(['1000 T fn<&>"q"\n'])
        svg = pf.render_svg(pf.symbolize_stacks(Counter({("root", "0x1000"): 1}), symbols),
                            title)
        self.assertIn("Profile &lt;boot&gt; &amp; &quot;init&quot;", svg)
        self.assertIn("fn&lt;&amp;&gt;&quot;q&quot;", svg)
        self.assertNotIn("fn<&>", svg)
        self.assertEqual(ET.fromstring(svg).find("s:title", SVG_NS).text, title)

    def test_data_attributes_escape_quotes_and_ampersands(self):
        stacks = Counter({("root", 'a"b&c<d>'): 1})
        svg = pf.render_svg(stacks)
        self.assertIn('data-name="a&quot;b&amp;c&lt;d&gt;"', svg)
        ET.fromstring(svg)

    def test_svg_ordering_is_deterministic(self):
        forward = Counter({("root", "a"): 2, ("root", "b"): 1})
        reverse = Counter({("root", "b"): 1, ("root", "a"): 2})
        self.assertEqual(pf.render_svg(forward), pf.render_svg(reverse))

    def test_empty_svg_is_valid_and_has_no_frames(self):
        svg = pf.render_svg(Counter(), title="Empty <profile>")
        root = ET.fromstring(svg)
        self.assertEqual(root.findall(".//s:rect[@class='frame']", SVG_NS), [])
        self.assertIn("No profile samples", svg)
        self.assertEqual(root.find("s:title", SVG_NS).text, "Empty <profile>")

    def test_negative_svg_counts_are_rejected(self):
        with self.assertRaises(ValueError):
            pf.render_svg(Counter({("root", "leaf"): -1}))


class HtmlTests(unittest.TestCase):
    def test_html_is_self_contained_and_has_no_network_assets(self):
        html = pf.render_html(Counter({("root", "a"): 1}))
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn('<meta charset="utf-8">', html)
        self.assertIn("<style>", html)
        self.assertIn("<script>", html)
        self.assertNotIn("<link", html)
        self.assertNotIn("src=", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html.replace("http://www.w3.org/2000/svg", ""))

    def test_html_contains_parseable_embedded_svg(self):
        html = pf.render_html(Counter({("root", "a", "b"): 2}))
        match = SVG_RE.search(html)
        self.assertIsNotNone(match)
        root = ET.fromstring(match.group(0))
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertNotIn('<?xml', match.group(0))

    def test_html_title_is_escaped_in_the_document_and_svg(self):
        title = 'Profile <boot> & "init"'
        html = pf.render_html(Counter({("root", "a"): 1}), title)
        self.assertIn("<title>Profile &lt;boot&gt; &amp; &quot;init&quot;</title>", html)
        self.assertIn("<h1>Profile &lt;boot&gt; &amp; &quot;init&quot;</h1>", html)
        root = ET.fromstring(SVG_RE.search(html).group(0))
        self.assertEqual(root.find("s:title", SVG_NS).text, title)

    def test_html_frame_text_is_escaped_everywhere(self):
        symbols = pf.load_symbols(['1000 T fn<&>"q"\n'])
        stacks = pf.symbolize_stacks(Counter({("root", "0x1000"): 1}), symbols)
        html = pf.render_html(stacks)
        self.assertIn("fn&lt;&amp;&gt;&quot;q&quot;", html)
        self.assertNotIn("fn<&>", html)
        self.assertNotIn('fn"q"', html)

    def test_html_has_hover_and_click_handlers(self):
        html = pf.render_html(Counter({("root", "a"): 1}))
        self.assertIn("mouseenter", html)
        self.assertIn("mouseleave", html)
        self.assertIn("addEventListener('click'", html)
        self.assertIn("classList.add('active')", html)

    def test_html_ordering_is_deterministic(self):
        forward = Counter({("root", "a"): 2, ("root", "b"): 1})
        reverse = Counter({("root", "b"): 1, ("root", "a"): 2})
        self.assertEqual(pf.render_html(forward), pf.render_html(reverse))

    def test_empty_html_has_placeholder_and_valid_svg(self):
        html = pf.render_html(Counter(), title="Empty")
        self.assertIn("No profile samples", html)
        root = ET.fromstring(SVG_RE.search(html).group(0))
        self.assertEqual(root.findall(".//s:rect[@class='frame']", SVG_NS), [])

    def test_negative_html_counts_are_rejected(self):
        with self.assertRaises(ValueError):
            pf.render_html(Counter({("root", "leaf"): -1}))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def run_cli(self, *args, input_text=None):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=input_text,
                              text=True, capture_output=True, timeout=15, check=False)

    def test_folded_subcommand_reads_files_and_symbolizes(self):
        folded = self.directory / "profile.folded"
        symbols = self.directory / "kernel.syms"
        output = self.directory / "profile.out"
        folded.write_text("root;cpu=0;pid=42;tid=43;0xffffffff80123456 17\n"
                          "root;cpu=0;pid=42;tid=43;0xffffffff80120000 3\n")
        symbols.write_text("ffffffff80120000 T parent\nffffffff80123456 t child\n")
        result = self.run_cli("folded", "--input", str(folded), "--output", str(output),
                              "--symbols", str(symbols))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")
        self.assertEqual(output.read_text(), "root;cpu=0;pid=42;tid=43;child 17\n"
                                             "root;cpu=0;pid=42;tid=43;parent 3\n")

    def test_default_stdin_and_stdout_folded_behavior(self):
        result = self.run_cli("folded", input_text="root;a;b 2\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "root;a;b 2\n")
        self.assertEqual(result.stderr, "")

    def test_folded_aggregates_duplicate_stdin_lines(self):
        result = self.run_cli("folded", input_text="root;a 2\nroot;a 3\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "root;a 5\n")

    def test_html_subcommand_writes_file_with_custom_title(self):
        output = self.directory / "flame.html"
        result = self.run_cli("html", "--output", str(output), "--title",
                              "Boot <profile>", input_text="root;a 1\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        html = output.read_text()
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn("<title>Boot &lt;profile&gt;</title>", html)
        self.assertIsNotNone(SVG_RE.search(html))

    def test_html_default_stdout_behavior(self):
        result = self.run_cli("html", input_text="root;a 1\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("<!DOCTYPE html>", result.stdout)
        self.assertIn("Kernel profile flamegraph", result.stdout)

    def test_malformed_folded_lines_warn_but_succeed(self):
        result = self.run_cli("folded", input_text="bad\nroot;a 1\nroot;b nope\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "warning: ignored 2 malformed folded line(s)\n")
        self.assertEqual(result.stdout, "root;a 1\n")

    def test_malformed_symbol_lines_warn(self):
        symbols = self.directory / "bad.syms"
        symbols.write_text("not-an-address symbol\n1000 T valid\n")
        result = self.run_cli("folded", "--symbols", str(symbols),
                              input_text="root;0x1005 1\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "warning: ignored 1 malformed symbol line(s)\n")
        self.assertIn(";valid 1", result.stdout)

    def test_empty_stdin_folded_succeeds(self):
        result = self.run_cli("folded", input_text="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_empty_stdin_html_succeeds_with_placeholder(self):
        result = self.run_cli("html", input_text="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No profile samples", result.stdout)

    def test_missing_input_file_returns_error(self):
        result = self.run_cli("folded", "--input", str(self.directory / "missing.folded"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("error:", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_missing_symbols_file_returns_error(self):
        result = self.run_cli("folded", "--symbols", str(self.directory / "missing.syms"),
                              input_text="root;a 1\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("error:", result.stderr)

    def test_output_path_error_returns_error(self):
        result = self.run_cli("folded", "--output", str(self.directory),
                              input_text="root;a 1\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("error:", result.stderr)

    def test_invalid_subcommand_returns_argparse_error(self):
        result = self.run_cli("unknown")
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid choice", result.stderr)

    def test_help_lists_subcommands_and_common_options(self):
        result = self.run_cli("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("folded", result.stdout)
        self.assertIn("html", result.stdout)
        result = self.run_cli("html", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in ("--input", "--output", "--symbols", "--title"):
            self.assertIn(option, result.stdout)


if __name__ == "__main__":
    unittest.main()
