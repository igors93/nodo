"""Regression checks for the Markdown and CLI example readers."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_documented_commands as commands
import check_markdown_links as markdown


class DocumentationTests(unittest.TestCase):
    def test_module_map_covers_source_directories(self):
        commands.check_module_map()

    def test_missing_modules_are_reported_together(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(commands, "ROOT", Path(tmp)):
            source = Path(tmp) / "src"
            source.mkdir()
            for name in ("zzz", "core", "aaa"):
                (source / name).mkdir()
            (source / "ignored.cpp").touch()
            with patch.object(commands, "read", return_value="| `core` | Example |"), \
                    self.assertRaisesRegex(AssertionError, r": aaa, zzz$"):
                commands.check_module_map()

    def test_links(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(markdown, "ROOT", Path(tmp).resolve()):
            root = markdown.ROOT
            page = root / "README.md"
            (root / "guide one.md").write_text("# Start\n## Start\n", encoding="utf-8")
            page.write_text(
                "# Links\n"
                "[here](#links) [remote](https://example.org)\n"
                "[two\nlines](guide%20one.md#start-1)\n"
                "`[code](missing)`\n"
                "```bash\n[example](missing)\n```\n"
                "[bad\nanchor](guide%20one.md#missing)\n"
                "[outside](../README.md)\n"
                "![image](missing.png)\n"
                '<a href="guide%20one.md#absent">Go</a>\n'
                "[ref]: /absolute\n",
                encoding="utf-8",
            )
            self.assertEqual(list(markdown.check(page)), [
                "README.md:9: missing anchor: guide%20one.md#missing",
                "README.md:11: missing: ../README.md",
                "README.md:12: missing: missing.png",
                "README.md:13: missing anchor: guide%20one.md#absent",
                "README.md:14: absolute local link: /absolute",
            ])

    def test_examples_have_known_names_and_program(self):
        blocks = commands.examples()
        for lines in blocks.values():
            self.assertTrue(lines)
            for line in lines:
                self.assertTrue(line.startswith("nodo "))
        with self.assertRaises(AssertionError):
            commands.arguments("other-program init", {})
        self.assertEqual(commands.arguments('nodo init --data-dir "$OLD"', {"OLD": "data copy"}),
                         ["init", "--data-dir", "data copy"])

    def test_published_versions_must_match_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "CMakeCache.txt"
            release = commands.read(commands.ROOT / "VERSION").strip()
            cache.write_text(f"CMAKE_PROJECT_VERSION:STATIC={release}\n", encoding="utf-8")
            status = Path(tmp) / "status.md"
            real_table = commands.read(commands.DOCS / "status.md")
            with patch.object(commands, "DOCS", Path(tmp)):
                for row in ("Wire", "Storage", "Software"):
                    with self.subTest(row=row):
                        status.write_text(real_table.replace(f"| {row} |", f"| {row} | stale"),
                                          encoding="utf-8")
                        with self.assertRaisesRegex(AssertionError, row):
                            commands.check_versions(cache)


if __name__ == "__main__":
    unittest.main()
