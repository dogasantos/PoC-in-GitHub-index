#!/usr/bin/env python3
"""Index the CVEs covered by nomi-sec/PoC-in-GitHub.

poc_index.json maps each CVE ID to the raw URL of its upstream JSON file.
Standard library and git only.
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

UPSTREAM_URL = "https://github.com/nomi-sec/PoC-in-GitHub"
RAW_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master"

INDEX_FILE = "poc_index.json"
CHART_FILE = "assets/cves-by-year.svg"
# Upstream has a few IDs with fewer than four digits. They are indexed as they are.
CVE_PATH = re.compile(r"(?:.*/)?(CVE-(\d{4})-(\d+))\.json")

# A sudden drop below this share of the previous index means a broken listing.
MIN_RETAINED = 0.9
MAX_LISTED_CVES = 100

# The chart paints its own background, so it stays readable on any page theme.
CHART_COLORS = {
    "background": "#0d1117", "border": "#30363d", "grid": "#262c36",
    "text": "#f0f6fc", "muted": "#9da7b3", "bar": "#338ced",
}


def list_upstream_files(repository):
    """List every path in the repository without downloading file contents."""
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run(
            ["git", "clone", "--quiet", "--depth", "1", "--filter=blob:none",
             "--no-checkout", "--", repository, directory],
            check=True, timeout=300,
        )
        listing = subprocess.run(
            ["git", "-C", directory, "ls-tree", "-r", "-z", "--name-only", "HEAD"],
            check=True, timeout=60, capture_output=True,
        )
    return listing.stdout.decode("utf-8").split("\0")


def build_index(paths):
    """Return {cve_id: raw_url}, sorted by year and number."""
    found = []
    for path in paths:
        match = CVE_PATH.fullmatch(path)
        if match:
            cve_id, year, number = match.groups()
            found.append((int(year), int(number), cve_id, f"{RAW_URL}/{path}"))
    return {cve_id: url for _, _, cve_id, url in sorted(found)}


def count_by_year(index):
    return dict(sorted(Counter(cve_id.split("-")[1] for cve_id in index).items()))


def check_retention(index, previous):
    if not index:
        raise ValueError("no CVE file found upstream")
    if len(index) < len(previous) * MIN_RETAINED:
        raise ValueError(
            f"upstream has {len(index)} CVEs, previous index had {len(previous)}; "
            "refusing to publish (use --force to override)"
        )


def render_chart(cves_by_year):
    """Render the CVEs-per-year column chart as a standalone SVG."""
    colors = CHART_COLORS
    width, height, left, right, top, bottom = 880, 340, 68, 24, 76, 44
    plot_width, plot_height = width - left - right, height - top - bottom
    baseline = top + plot_height
    peak_year = max(cves_by_year, key=cves_by_year.get)
    last_year = max(cves_by_year)
    step = next(s for s in (10, 50, 100, 500, 1000, 5000, 10000, 50000)
                if s * 5 >= cves_by_year[peak_year])
    ceiling = step * -(-cves_by_year[peak_year] // step)
    slot = plot_width / len(cves_by_year)
    bar = min(24, slot - 6)
    title = "CVEs with a public PoC on GitHub, by CVE year"

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
        'aria-labelledby="title" font-family="system-ui,-apple-system,Segoe UI,sans-serif" '
        'font-size="12">',
        f'<title id="title">{title}</title>',
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="8" '
        f'fill="{colors["background"]}" stroke="{colors["border"]}"/>',
        f'<text x="24" y="36" font-size="15" font-weight="600" fill="{colors["text"]}">'
        f"{title}</text>",
    ]
    for value in range(0, ceiling + 1, step):
        y = baseline - plot_height * value / ceiling
        svg.append(f'<path d="M{left} {y:.1f}H{width - right}" stroke="{colors["grid"]}"/>')
        svg.append(f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" '
                   f'fill="{colors["muted"]}">{value:,}</text>')
    for position, (year, count) in enumerate(cves_by_year.items()):
        x = left + slot * position + (slot - bar) / 2
        bar_height = plot_height * count / ceiling
        radius = min(4, bar_height)
        y = baseline - bar_height
        svg.append(
            f'<path fill="{colors["bar"]}" d="M{x:.1f} {baseline}V{y + radius:.1f}'
            f'q0 -{radius:.1f} {radius:.1f} -{radius:.1f}h{bar - 2 * radius:.1f}'
            f'q{radius:.1f} 0 {radius:.1f} {radius:.1f}V{baseline}z"/>'
        )
        middle = x + bar / 2
        svg.append(f'<text x="{middle:.1f}" y="{baseline + 18}" text-anchor="middle" '
                   f'fill="{colors["muted"]}">’{year[2:]}</text>')
        if year in (peak_year, last_year):
            svg.append(f'<text x="{middle:.1f}" y="{y - 6:.1f}" text-anchor="middle" '
                       f'font-weight="600" fill="{colors["text"]}">{count:,}</text>')
    svg.append("</svg>")
    return "\n".join(svg) + "\n"


def render_summary(cves_by_year):
    years = list(cves_by_year)
    return "\n".join([
        f"| CVEs indexed | CVEs from {years[-1]} | CVE years |",
        "|:---:|:---:|:---:|",
        f"| **{sum(cves_by_year.values()):,}** | **{cves_by_year[years[-1]]:,}** "
        f"| **{years[0]}–{years[-1]}** |",
    ])


def render_year_table(cves_by_year):
    rows = [f"| {year} | {count:,} |" for year, count in reversed(cves_by_year.items())]
    return "\n".join(["| CVE year | CVEs |", "|---|---:|", *rows])


def replace_section(text, name, body):
    """Replace what sits between <!-- name:start --> and <!-- name:end -->."""
    start, end = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
    before, found_start, rest = text.partition(start)
    _, found_end, after = rest.partition(end)
    if not (found_start and found_end):
        raise ValueError(f"README.md is missing the {name} markers")
    return f"{before}{start}\n{body}\n{end}{after}"


def render_release_notes(index, previous):
    lines = [f"{len(index):,} CVEs indexed."]
    for title, cve_ids in (
        ("Added", [cve_id for cve_id in index if cve_id not in previous]),
        ("Removed upstream", [cve_id for cve_id in previous if cve_id not in index]),
    ):
        if cve_ids:
            lines += ["", f"### {title}: {len(cve_ids)}", ""]
            lines += [f"- {cve_id}" for cve_id in cve_ids[:MAX_LISTED_CVES]]
            if len(cve_ids) > MAX_LISTED_CVES:
                lines.append(f"- and {len(cve_ids) - MAX_LISTED_CVES} more")
    lines += ["", f"Data: [nomi-sec/PoC-in-GitHub]({UPSTREAM_URL}) (CC0-1.0)."]
    return "\n".join(lines) + "\n"


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def update(root, paths, notes=None, force=False):
    """Refresh the index, chart and README under root."""
    index_path = root / INDEX_FILE
    previous = json.loads(index_path.read_text(encoding="utf-8")) if index_path.exists() else {}
    index = build_index(paths)
    if not force:
        check_retention(index, previous)
    cves_by_year = count_by_year(index)

    write_text(index_path, json.dumps(index, indent=2))
    write_text(root / CHART_FILE, render_chart(cves_by_year))
    readme = root / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        text = replace_section(text, "summary", render_summary(cves_by_year))
        text = replace_section(text, "years", render_year_table(cves_by_year))
        write_text(readme, text)
    if notes:
        write_text(notes, render_release_notes(index, previous))
    print(f"{len(index)} CVEs indexed, previous index had {len(previous)}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repository", default=UPSTREAM_URL,
                        help="upstream git URL or local clone")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent,
                        help="directory to update (default: this repository)")
    parser.add_argument("--notes", type=Path, help="also write the release notes here")
    parser.add_argument("--force", action="store_true",
                        help="publish even if the index shrank sharply")
    args = parser.parse_args(argv)
    try:
        update(args.root, list_upstream_files(args.repository), args.notes, args.force)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
