import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import generate_index as gen


class IndexTest(unittest.TestCase):
    def test_maps_cve_to_raw_url_in_numeric_order(self):
        index = gen.build_index(
            ["2021/CVE-2021-44228.json", "README.md", "2021/CVE-2021-9999.json", "x/a.json", ""])
        self.assertEqual(list(index), ["CVE-2021-9999", "CVE-2021-44228"])
        self.assertEqual(
            index["CVE-2021-44228"],
            "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/"
            "2021/CVE-2021-44228.json")

    def test_keeps_short_upstream_ids(self):
        self.assertEqual(list(gen.build_index(["2014/CVE-2014-085.json"])), ["CVE-2014-085"])


class UpdateTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def paths(self, *numbers, year=2021):
        return [f"{year}/CVE-{year}-{number}.json" for number in numbers]

    def test_index_file_keeps_its_original_format(self):
        gen.update(self.root, self.paths(1000))
        self.assertEqual(
            (self.root / gen.INDEX_FILE).read_text(),
            f'{{\n  "CVE-2021-1000": "{gen.RAW_URL}/2021/CVE-2021-1000.json"\n}}')

    def test_file_order_does_not_change_output(self):
        gen.update(self.root, self.paths(1000, 2000))
        before = (self.root / gen.INDEX_FILE).read_bytes()
        gen.update(self.root, self.paths(2000, 1000))
        self.assertEqual((self.root / gen.INDEX_FILE).read_bytes(), before)

    def test_new_cve_updates_chart_and_readme(self):
        readme = self.root / "README.md"
        readme.write_text("<!-- summary:start --><!-- summary:end -->"
                          "<!-- years:start --><!-- years:end -->")
        gen.update(self.root, self.paths(1000))
        chart = (self.root / gen.CHART_FILE).read_text()
        gen.update(self.root, self.paths(1000) + self.paths(1000, year=2026))
        self.assertNotEqual((self.root / gen.CHART_FILE).read_text(), chart)
        self.assertIn("| 2026 | 1 |", readme.read_text())

    def test_refuses_sharp_shrink(self):
        gen.update(self.root, self.paths(*range(1000, 1010)))
        before = (self.root / gen.INDEX_FILE).read_bytes()
        for paths in (self.paths(1000), []):
            with self.assertRaises(ValueError):
                gen.update(self.root, paths)
        self.assertEqual((self.root / gen.INDEX_FILE).read_bytes(), before)

    def test_release_notes_list_changes(self):
        notes = gen.render_release_notes({"CVE-2021-2": ""}, {"CVE-2021-1": ""})
        self.assertIn("### Added: 1\n\n- CVE-2021-2", notes)
        self.assertIn("### Removed upstream: 1\n\n- CVE-2021-1", notes)

    def test_lists_files_of_a_git_repository(self):
        git = ["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        (self.root / "2021").mkdir()
        (self.root / "2021/CVE-2021-1000.json").write_text("[]")
        subprocess.run([*git, "init", "--quiet"], check=True)
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run([*git, "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "x"],
                       check=True)
        self.assertIn("2021/CVE-2021-1000.json",
                      gen.list_upstream_files(self.root.as_uri()))


if __name__ == "__main__":
    unittest.main()
