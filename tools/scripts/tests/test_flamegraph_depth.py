#!/usr/bin/env python3
"""Deep-stack regression tests: rendering must not recurse per flamegraph frame."""
from collections import Counter
import importlib.util
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPTS = REPO / "tools/scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROFILE = load("profile_html")
TRACE = load("trace_flamegraph")


class DeepFlamegraphTests(unittest.TestCase):
    def test_profile_svg_and_html_render_deep_stack(self):
        frames = tuple(["root"] + [f"f{i}" for i in range(1500)])
        stacks = Counter({frames: 1})
        svg = PROFILE.render_svg(stacks)
        self.assertTrue(svg.startswith("<?xml"))
        self.assertEqual(svg.count('class="frame"'), len(frames))
        self.assertTrue(svg.rstrip().endswith("</svg>"))
        html = PROFILE.render_html(stacks)
        self.assertIn("<svg", html)
        self.assertEqual(html.count('class="frame"'), len(frames))

    def test_trace_svg_renders_deep_stack(self):
        frames = tuple(["root"] + [f"f{i}" for i in range(1500)])
        svg = TRACE.render_svg(Counter({frames: 1}))
        self.assertTrue(svg.startswith("<?xml"))
        self.assertEqual(svg.count('class="frame"'), len(frames))
        self.assertTrue(svg.rstrip().endswith("</svg>"))


if __name__ == "__main__":
    unittest.main()
