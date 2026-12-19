#!/usr/bin/env python3
"""Unit and CLI tests for the dependency-free trace flamegraph utility."""

import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from tools.scripts import trace_flamegraph as tf


SCRIPT = Path(__file__).resolve().parents[1] / "trace_flamegraph.py"
SVG_NS = {"s": "http://www.w3.org/2000/svg"}


def trace_line(seq=1, t=10, cpu=0, kind="mem_pf", pid=1, tid=2, rip="0x1000", extra=""):
    return (f"seq={seq} t={t} cpu={cpu} kind={kind} pid={pid} tid={tid} "
            f"rip={rip}{extra}")


def dump_header(events=1, stored=1, dropped=0):
    return f"trace mem dump: events={events} stored={stored} dropped={dropped}"


def record(seq=1, kind="mem_pf", pid=1, tid=2, rip=0x1000):
    return tf.TraceRecord(seq, 10, 0, kind, pid, tid, rip)


class ParseLineTests(unittest.TestCase):
    def test_parses_real_shell_dump_record_with_extra_fields(self):
        line = ("  seq=7 t=123 cpu=2 kind=mem_pf pid=42 tid=43 cr3=0x100000 "
                "rip=0xffffffff80001000 vaddr=0x400000 fl=0x2 a0=0x1 a1=0x2")
        self.assertEqual(tf.parse_line(line), tf.TraceRecord(7, 123, 2, "mem_pf", 42, 43,
                                                            0xffffffff80001000))

    def test_accepts_fields_in_any_order(self):
        line = "rip=0XABCD tid=9 kind=irq_exit cpu=3 pid=8 t=99 seq=5"
        parsed = tf.parse_line(line)
        self.assertEqual((parsed.seq, parsed.t, parsed.cpu, parsed.kind, parsed.pid,
                          parsed.tid, parsed.rip), (5, 99, 3, "irq_exit", 8, 9, 0xABCD))

    def test_accepts_decimal_rip_and_leading_zero_decimal_fields(self):
        parsed = tf.parse_line(trace_line(seq="0007", t="0008", cpu="00", pid="01",
                                          tid="02", rip="4096"))
        self.assertEqual((parsed.seq, parsed.t, parsed.cpu, parsed.pid, parsed.tid, parsed.rip),
                         (7, 8, 0, 1, 2, 4096))

    def test_ignores_unknown_valid_fields(self):
        parsed = tf.parse_line(trace_line(extra=" task_id=77 category=0x1"))
        self.assertEqual(parsed.rip, 0x1000)

    def test_blank_and_non_record_lines_are_malformed(self):
        for line in ("", "   ", "trace mem dump: events=1 stored=1 dropped=0", "not a record"):
            with self.subTest(line=line):
                self.assertIsNone(tf.parse_line(line))

    def test_every_required_field_is_enforced(self):
        for field in tf.REQUIRED_FIELDS:
            line = " ".join(part for part in trace_line().split()
                            if not part.startswith(field + "="))
            with self.subTest(field=field):
                self.assertIsNone(tf.parse_line(line))

    def test_malformed_numbers_are_rejected(self):
        invalid = {"seq": "-1", "t": "1.5", "cpu": "x", "pid": "+2", "tid": "",
                   "rip": "0xZZ"}
        for field, value in invalid.items():
            line = " ".join(f"{field}={value}" if part.startswith(field + "=") else part
                            for part in trace_line().split())
            with self.subTest(field=field, value=value):
                self.assertIsNone(tf.parse_line(line))

    def test_duplicate_fields_are_rejected(self):
        self.assertIsNone(tf.parse_line(trace_line() + " pid=2"))

    def test_tokens_without_key_value_shape_are_rejected(self):
        self.assertIsNone(tf.parse_line(trace_line() + " garbage"))
        self.assertIsNone(tf.parse_line(trace_line() + " =value"))

    def test_kind_is_preserved(self):
        self.assertEqual(tf.parse_line(trace_line(kind="custom_kind-7")).kind, "custom_kind-7")


class ParseHeaderTests(unittest.TestCase):
    def test_parses_complete_header(self):
        self.assertEqual(tf.parse_header(dump_header(events=9, stored=7, dropped=2)),
                         tf.TraceDumpHeader(events=9, stored=7, dropped=2))

    def test_accepts_extra_whitespace_and_leading_zero_counts(self):
        header = tf.parse_header(" \ttrace mem dump:  events=0003\tstored=02  dropped=0 \n")
        self.assertEqual(header, tf.TraceDumpHeader(events=3, stored=2, dropped=0))

    def test_rejects_malformed_headers(self):
        invalid = (
            "trace mem dump: events=1 stored=1",
            "trace mem dump: events=1 dropped=0",
            "trace mem dump: stored=1 dropped=0",
            "trace mem dump: events=-1 stored=1 dropped=0",
            "trace mem dump: events=x stored=1 dropped=0",
            "trace mem dump: events=1 stored=1 dropped=0 extra=2",
            "trace mem dump: events=1 stored=1 dropped=0 dropped=1",
            "trace other dump: events=1 stored=1 dropped=0",
        )
        for line in invalid:
            with self.subTest(line=line):
                self.assertIsNone(tf.parse_header(line))


class ParseLinesTests(unittest.TestCase):
    def test_counts_malformed_nonblank_lines_and_keeps_valid_records(self):
        lines = [trace_line(seq=1), "trace mem dump: events=3", "", "bad", trace_line(seq=2)]
        records, warnings = tf.parse_lines(lines)
        self.assertEqual([item.seq for item in records], [1, 2])
        self.assertEqual(warnings, 2)

    def test_blank_lines_do_not_count_as_warnings(self):
        self.assertEqual(tf.parse_lines(["", "  \n", "\t"]), ([], 0))

    def test_empty_input(self):
        self.assertEqual(tf.parse_lines([]), ([], 0))

    def test_accepts_text_as_well_as_line_iterables(self):
        text = trace_line() + "\n" + trace_line(seq=2) + "\n"
        self.assertEqual(tf.parse_lines(text), tf.parse_lines(io.StringIO(text)))

    def test_valid_header_is_not_counted_as_malformed(self):
        records, warnings = tf.parse_lines([dump_header(events=2), trace_line(seq=2)])
        self.assertEqual([item.seq for item in records], [2])
        self.assertEqual(warnings, 0)


class ParseDumpTests(unittest.TestCase):
    def test_parses_valid_header_and_records_without_warnings(self):
        lines = [dump_header(events=3, stored=2, dropped=1), trace_line(seq=1), "",
                 trace_line(seq=2)]
        records, header, warnings = tf.parse_dump(lines)
        self.assertEqual([item.seq for item in records], [1, 2])
        self.assertEqual(header, tf.TraceDumpHeader(events=3, stored=2, dropped=1))
        self.assertEqual(warnings, 0)

    def test_missing_header_is_optional(self):
        records, header, warnings = tf.parse_dump([trace_line()])
        self.assertEqual(records, [record()])
        self.assertIsNone(header)
        self.assertEqual(warnings, 0)

    def test_malformed_header_is_counted_and_records_are_kept(self):
        records, header, warnings = tf.parse_dump(
            ["trace mem dump: events=3 stored=2", trace_line()])
        self.assertEqual(records, [record()])
        self.assertIsNone(header)
        self.assertEqual(warnings, 1)

    def test_accepts_text_as_well_as_line_iterables(self):
        text = dump_header() + "\n" + trace_line() + "\n"
        self.assertEqual(tf.parse_dump(text), tf.parse_dump(io.StringIO(text)))

    def test_duplicate_headers_keep_first_and_count_warning(self):
        records, header, warnings = tf.parse_dump(
            [dump_header(events=1), dump_header(events=2), trace_line()])
        self.assertEqual(records, [record()])
        self.assertEqual(header, tf.TraceDumpHeader(events=1, stored=1, dropped=0))
        self.assertEqual(warnings, 1)


class SymbolTests(unittest.TestCase):
    def test_loads_nm_address_type_name_rows(self):
        symbols = tf.load_symbols(["0000000000401000 T _start\n",
                                   "0000000000402000 t helper\n"])
        self.assertEqual(symbols.addresses, (0x401000, 0x402000))
        self.assertEqual(symbols.lookup(0x401000), "_start")
        self.assertEqual(symbols.warnings, 0)

    def test_loads_address_name_rows_and_hex_prefixes(self):
        symbols = tf.load_symbols("0x1000 alpha\n2000 beta gamma\n")
        self.assertEqual(symbols.lookup(0x1000), "alpha")
        self.assertEqual(symbols.lookup(0x2000), "beta gamma")

    def test_uses_nearest_lower_symbol(self):
        symbols = tf.load_symbols(["1000 first\n", "2000 second\n"])
        self.assertEqual(tf.symbolize(0x1FFF, symbols), "first")
        self.assertEqual(tf.symbolize(0x2FFF, symbols), "second")

    def test_exact_match_and_address_before_first_symbol(self):
        symbols = tf.load_symbols(["1000 first\n"])
        self.assertEqual(tf.symbolize(0x1000, symbols), "first")
        self.assertEqual(tf.symbolize(0x0FFF, symbols), "0xfff")

    def test_duplicate_addresses_choose_lexicographically_first_name(self):
        symbols = tf.load_symbols(["1000 zebra\n", "1000 alpha\n", "1000 alpha\n"])
        self.assertEqual(symbols.lookup(0x1000), "alpha")

    def test_malformed_symbol_lines_are_counted_and_skipped(self):
        symbols = tf.load_symbols(["", "not-an-address symbol", "1000", "-10 bad",
                                   "1000 T valid", "2000 W weak_symbol"])
        self.assertEqual(symbols.lookup(0x1000), "valid")
        self.assertEqual(symbols.lookup(0x2000), "weak_symbol")
        self.assertEqual(symbols.warnings, 3)

    def test_empty_symbol_table_and_no_symbols_fallback(self):
        symbols = tf.load_symbols([])
        self.assertEqual(symbols.addresses, ())
        self.assertIsNone(symbols.lookup(0x1234))
        self.assertEqual(tf.symbolize(0xABCD), "0xabcd")
        self.assertEqual(tf.symbolize(0xABCD, symbols), "0xabcd")


class AggregationTests(unittest.TestCase):
    def test_exact_folded_stack_format(self):
        stacks = tf.aggregate([record(pid=42, tid=43, kind="mem_cow", rip=0x1234)])
        self.assertEqual(tf.render_folded(stacks),
                         "root;pid=42;tid=43;mem_cow;0x1234 1\n")

    def test_identical_records_are_aggregated(self):
        stacks = tf.aggregate([record(seq=1), record(seq=2), record(seq=3)])
        self.assertEqual(sum(stacks.values()), 3)
        self.assertEqual(tf.render_folded(stacks),
                         "root;pid=1;tid=2;mem_pf;0x1000 3\n")

    def test_pid_tid_kind_and_symbol_are_distinct_frames(self):
        records = [record(pid=1), record(pid=2), record(tid=3), record(kind="irq_enter"),
                   record(rip=0x2000)]
        self.assertEqual(len(tf.aggregate(records)), 5)

    def test_symbols_are_used_in_folded_output(self):
        symbols = tf.load_symbols(["1000 containing_function\n"])
        output = tf.render_folded(tf.aggregate([record(rip=0x1005)], symbols))
        self.assertEqual(output, "root;pid=1;tid=2;mem_pf;containing_function 1\n")

    def test_aggregation_and_folded_sorting_are_deterministic(self):
        records = [record(seq=3, pid=2), record(seq=1, pid=1), record(seq=2, pid=1)]
        forward = tf.render_folded(tf.aggregate(records))
        reverse = tf.render_folded(tf.aggregate(reversed(records)))
        self.assertEqual(forward, reverse)
        self.assertEqual(forward.splitlines(), [
            "root;pid=1;tid=2;mem_pf;0x1000 2",
            "root;pid=2;tid=2;mem_pf;0x1000 1",
        ])

    def test_frame_escaping_handles_separators_backslashes_and_newlines(self):
        self.assertEqual(tf.escape_frame("a;b\\c\r\nd"), "a\\;b\\\\c\\r\\nd")
        symbols = tf.load_symbols(["1000 odd;name\\part\n"])
        output = tf.render_folded(tf.aggregate([record(kind="kind;x", rip=0x1000)], symbols))
        self.assertEqual(output,
                         "root;pid=1;tid=2;kind\\;x;odd\\;name\\\\part 1\n")

    def test_empty_aggregation_has_empty_folded_output(self):
        self.assertEqual(tf.render_folded(tf.aggregate([])), "")

    def test_dump_header_does_not_change_aggregation(self):
        records, header, warnings = tf.parse_dump(
            [dump_header(events=2, stored=2), trace_line(seq=2, pid=2),
             trace_line(seq=1, pid=1)])
        self.assertEqual(header, tf.TraceDumpHeader(events=2, stored=2, dropped=0))
        self.assertEqual(warnings, 0)
        expected = tf.aggregate([record(seq=2, pid=2), record(seq=1, pid=1)])
        self.assertEqual(tf.aggregate(records), expected)
        self.assertEqual(tf.render_folded(tf.aggregate(records)),
                         "root;pid=1;tid=2;mem_pf;0x1000 1\n"
                         "root;pid=2;tid=2;mem_pf;0x1000 1\n")

    def test_zero_counts_are_ignored_and_negative_counts_rejected(self):
        frames = ("root", "leaf")
        self.assertEqual(tf.render_folded({frames: 0}), "")
        with self.assertRaises(ValueError):
            tf.render_folded({frames: -1})


class SvgTests(unittest.TestCase):
    def test_output_is_standalone_xml_with_default_title(self):
        svg = tf.render_svg(tf.aggregate([record()]))
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(root.find("s:title", SVG_NS).text, "Kernel trace flamegraph")
        self.assertIn('xmlns="http://www.w3.org/2000/svg"', svg)
        self.assertNotIn("<script", svg)
        self.assertNotIn("http://", svg.replace("http://www.w3.org/2000/svg", ""))

    def test_all_frame_rectangles_and_labels_are_bounded(self):
        svg = tf.render_svg(tf.aggregate([record(pid=1), record(pid=2), record(pid=3)]))
        root = ET.fromstring(svg)
        width = float(root.attrib["width"])
        height = float(root.attrib["height"])
        for rect in root.findall(".//s:rect[@class='frame']", SVG_NS):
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
        for text in root.findall(".//s:text", SVG_NS):
            self.assertLessEqual(float(text.attrib["x"]), width)
            self.assertLessEqual(float(text.attrib["y"]), height)

    def test_child_widths_are_proportional_to_counts(self):
        stacks = tf.aggregate([record(pid=1), record(pid=1), record(pid=2)])
        root = ET.fromstring(tf.render_svg(stacks))
        rects = root.findall(".//s:rect[@class='frame']", SVG_NS)
        children = [rect for rect in rects if float(rect.attrib["y"]) == 30]
        self.assertEqual(len(children), 2)
        self.assertAlmostEqual(float(children[0].attrib["width"]), 1180 * 2 / 3, places=2)
        self.assertAlmostEqual(float(children[1].attrib["width"]), 1180 / 3, places=2)
        self.assertAlmostEqual(float(children[0].attrib["x"]) +
                               float(children[0].attrib["width"]),
                               float(children[1].attrib["x"]), places=2)

    def test_nested_frames_have_counts_in_labels(self):
        svg = tf.render_svg(tf.aggregate([record(pid=7, tid=8, kind="irq_enter")]))
        labels = [node.text for node in ET.fromstring(svg).findall(".//s:text", SVG_NS)]
        self.assertEqual(labels, ["root (1 samples)", "pid=7 (1 samples)", "tid=8 (1 samples)",
                                  "irq_enter (1 samples)", "0x1000 (1 samples)"])

    def test_long_labels_are_truncated_and_narrow_labels_are_omitted(self):
        stacks = tf.aggregate([record(pid=1, rip=0x1000), record(pid=1, rip=0x1000),
                               record(pid=2, rip=0x1000)])
        long_name = "x" * 1000
        stacks[("root", "pid=1", "tid=2", "mem_pf", long_name)] = 1000
        stacks[("root", "pid=2", "tid=2", "mem_pf", long_name)] = 1
        svg = tf.render_svg(stacks)
        self.assertNotIn(long_name, svg)
        self.assertIn("…", svg)
        root = ET.fromstring(svg)
        narrow_text = [node for node in root.findall(".//s:text", SVG_NS)
                       if float(node.attrib["y"]) == 43]
        self.assertEqual(len(narrow_text), 1)

    def test_title_and_frame_text_are_xml_escaped(self):
        title = 'Kernel <trace> & "boot"'
        symbols = tf.load_symbols(["1000 fn<&>\n"])
        svg = tf.render_svg(tf.aggregate([record(rip=0x1000)], symbols), title)
        self.assertIn("Kernel &lt;trace&gt; &amp; &quot;boot&quot;", svg)
        self.assertIn("fn&lt;&amp;&gt;", svg)
        self.assertNotIn("fn<&>", svg)
        ET.fromstring(svg)

    def test_svg_ordering_is_deterministic(self):
        records = [record(pid=2), record(pid=1), record(pid=1)]
        self.assertEqual(tf.render_svg(tf.aggregate(records)),
                         tf.render_svg(tf.aggregate(reversed(records))))

    def test_empty_svg_is_valid_and_has_no_frames(self):
        svg = tf.render_svg({}, title="Empty <trace>")
        root = ET.fromstring(svg)
        self.assertEqual(root.findall(".//s:rect[@class='frame']", SVG_NS), [])
        self.assertIn("No trace samples", svg)
        self.assertEqual(root.find("s:title", SVG_NS).text, "Empty <trace>")

    def test_negative_svg_counts_are_rejected(self):
        with self.assertRaises(ValueError):
            tf.render_svg({("root", "leaf"): -1})


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def run_cli(self, *args, input_text=None):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=input_text,
                              text=True, capture_output=True, timeout=10, check=False)

    def test_folded_subcommand_reads_files_and_writes_symbolized_output(self):
        trace = self.directory / "trace.log"
        symbols = self.directory / "kernel.syms"
        output = self.directory / "trace.folded"
        trace.write_text(trace_line(seq=2, rip="0x2000") + "\n" +
                         trace_line(seq=1, rip="0x1005") + "\n")
        symbols.write_text("00001000 T first\n00002000 T second\n")
        result = self.run_cli("folded", "--input", str(trace), "--output", str(output),
                              "--symbols", str(symbols), "--title", "unused")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")
        self.assertEqual(output.read_text().splitlines(), [
            "root;pid=1;tid=2;mem_pf;first 1",
            "root;pid=1;tid=2;mem_pf;second 1",
        ])

    def test_default_stdin_stdout_folded_behavior(self):
        result = self.run_cli("folded", input_text=trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 1\n")
        self.assertEqual(result.stderr, "")

    def test_matching_header_does_not_warn_or_change_output(self):
        result = self.run_cli("folded", input_text=dump_header() + "\n" + trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 1\n")

    def test_events_mismatch_warns_but_renders_available_samples(self):
        result = self.run_cli("folded", input_text=dump_header(events=3) + "\n" +
                              trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr,
                         "warning: truncated trace dump: header reports 3 event(s), parsed 1\n")
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 1\n")

    def test_dropped_count_warns_but_renders_available_samples(self):
        result = self.run_cli("folded", input_text=dump_header(dropped=2) + "\n" +
                              trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "warning: trace dump dropped 2 event(s)\n")
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 1\n")

    def test_truncation_and_drop_warnings_are_deterministic(self):
        result = self.run_cli("folded", input_text=dump_header(events=4, dropped=3) + "\n" +
                              trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr,
                         "warning: truncated trace dump: header reports 4 event(s), parsed 1\n"
                         "warning: trace dump dropped 3 event(s)\n")
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 1\n")

    def test_fewer_header_events_than_records_does_not_warn(self):
        result = self.run_cli("folded", input_text=dump_header() + "\n" + trace_line() + "\n" +
                              trace_line(seq=2) + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 2\n")

    def test_malformed_header_warns_but_renders_available_samples(self):
        result = self.run_cli("folded", input_text="trace mem dump: events=1 stored=1\n" +
                              trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "warning: ignored 1 malformed trace line(s)\n")
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 1\n")

    def test_truncated_svg_still_renders_available_samples(self):
        result = self.run_cli("svg", input_text=dump_header(events=2) + "\n" +
                              trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr,
                         "warning: truncated trace dump: header reports 2 event(s), parsed 1\n")
        root = ET.fromstring(result.stdout)
        self.assertIn("root (1 samples)", result.stdout)
        self.assertEqual(root.find("s:title", SVG_NS).text, "Kernel trace flamegraph")

    def test_svg_subcommand_writes_custom_title(self):
        trace = self.directory / "trace.log"
        output = self.directory / "trace.svg"
        trace.write_text(trace_line() + "\n")
        result = self.run_cli("svg", "--input", str(trace), "--output", str(output),
                              "--title", "Boot <trace>")
        self.assertEqual(result.returncode, 0, result.stderr)
        root = ET.parse(output).getroot()
        self.assertEqual(root.find("s:title", SVG_NS).text, "Boot <trace>")

    def test_malformed_trace_lines_produce_counted_warning_but_succeed(self):
        result = self.run_cli("folded", input_text="header\n\nbad\n" + trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "warning: ignored 2 malformed trace line(s)\n")
        self.assertEqual(result.stdout, "root;pid=1;tid=2;mem_pf;0x1000 1\n")

    def test_malformed_symbol_lines_produce_counted_warning(self):
        symbols = self.directory / "bad.syms"
        symbols.write_text("not-an-address symbol\n1000 T valid\n")
        result = self.run_cli("folded", "--symbols", str(symbols),
                              input_text=trace_line() + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "warning: ignored 1 malformed symbol line(s)\n")
        self.assertIn(";valid 1", result.stdout)

    def test_empty_input_succeeds_with_empty_folded_output(self):
        result = self.run_cli("folded", input_text="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_missing_input_file_returns_error(self):
        result = self.run_cli("folded", "--input", str(self.directory / "missing.log"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("error:", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_output_path_error_returns_error(self):
        result = self.run_cli("folded", "--output", str(self.directory),
                              input_text=trace_line() + "\n")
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
        self.assertIn("svg", result.stdout)
        result = self.run_cli("folded", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in ("--input", "--output", "--symbols", "--title"):
            self.assertIn(option, result.stdout)


if __name__ == "__main__":
    unittest.main()
