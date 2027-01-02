<div align="center">

# PoC-in-GitHub index

**One JSON file that tells you which CVEs have a public PoC on GitHub, and where to read the details.**

[![Generate PoC Index](https://github.com/dogasantos/PoC-in-GitHub-index/actions/workflows/index.yml/badge.svg)](https://github.com/dogasantos/PoC-in-GitHub-index/actions/workflows/index.yml)
[![Latest release](https://img.shields.io/github/v/release/dogasantos/PoC-in-GitHub-index?label=release)](https://github.com/dogasantos/PoC-in-GitHub-index/releases/latest)
[![Data: nomi-sec/PoC-in-GitHub](https://img.shields.io/badge/data-nomi--sec%2FPoC--in--GitHub-blue)](https://github.com/nomi-sec/PoC-in-GitHub)

[Credits](#credits) · [Quick start](#quick-start) · [Format](#format) · [CVEs by year](#cves-by-year) · [Run it yourself](#run-it-yourself)

</div>

<!-- summary:start -->
| CVEs indexed | CVEs from 2027 | CVE years |
|:---:|:---:|:---:|
| **13,408** | **2** | **1999–2027** |
<!-- summary:end -->

<img alt="Column chart of CVEs with a public PoC on GitHub, by CVE year. The counts are in the table under CVEs by year." src="assets/cves-by-year.svg" width="100%">

## Credits

All the data comes from [**nomi-sec/PoC-in-GitHub**](https://github.com/nomi-sec/PoC-in-GitHub). [nomi-sec](https://github.com/nomi-sec) finds the PoC repositories, matches them to CVEs and publishes the result under [CC0-1.0](https://github.com/nomi-sec/PoC-in-GitHub/blob/master/LICENSE). If this index is useful to you, star that project.

Each PoC belongs to its author, who is named in the upstream file for the CVE. This repository only adds a lookup file on top and is an independent project.

> [!WARNING]
> PoC repositories are untrusted code, and some contain malware. Upstream gives the same warning. Read the code first and run it only in an isolated environment.

## Quick start

A GitHub Action rebuilds the index every day at 00:00 UTC. Download it once, then look up as many CVEs as you need:

```bash
curl -sLO https://github.com/dogasantos/PoC-in-GitHub-index/releases/latest/download/poc_index.json
jq -r '."CVE-2021-44228"' poc_index.json
```

Follow the URL to list the PoC repositories, most starred first:

```bash
curl -s "$(jq -r '."CVE-2021-44228"' poc_index.json)" |
  jq -r 'sort_by(-.stargazers_count)[] | "\(.stargazers_count)\t\(.html_url)"'
```

The same in Python, with no dependencies:

```python
import json
from urllib.request import urlopen

INDEX = "https://github.com/dogasantos/PoC-in-GitHub-index/releases/latest/download/poc_index.json"
index = json.load(urlopen(INDEX))

url = index.get("CVE-2021-44228")
if url:
    for repo in json.load(urlopen(url)):
        print(repo["stargazers_count"], repo["html_url"])
```

## Format

`poc_index.json` is a flat object. The key is the CVE ID and the value is the raw URL of the upstream file:

```json
{
  "CVE-2021-44228": "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/2021/CVE-2021-44228.json"
}
```

Each upstream file is an array of GitHub repositories, with fields such as `full_name`, `html_url`, `description`, `stargazers_count` and `pushed_at`.

The file is available from two places:

- [Latest release](https://github.com/dogasantos/PoC-in-GitHub-index/releases/latest/download/poc_index.json). The release notes list the CVEs added and removed.
- [`main` branch](https://raw.githubusercontent.com/dogasantos/PoC-in-GitHub-index/main/poc_index.json)

> [!NOTE]
> The index follows upstream as it is. A few keys, such as `CVE-2014-085`, have fewer than four digits after the year and are not valid CVE IDs. A listed CVE has a repository that upstream matched to it, which does not prove that the PoC works.

## CVEs by year

<details>
<summary>Show the table</summary>

<!-- years:start -->
| CVE year | CVEs |
|---|---:|
| 2027 | 2 |
| 2026 | 4,570 |
| 2025 | 1,683 |
| 2024 | 1,469 |
| 2023 | 1,202 |
| 2022 | 918 |
| 2021 | 834 |
| 2020 | 717 |
| 2019 | 544 |
| 2018 | 444 |
| 2017 | 294 |
| 2016 | 173 |
| 2015 | 133 |
| 2014 | 111 |
| 2013 | 64 |
| 2012 | 43 |
| 2011 | 25 |
| 2010 | 35 |
| 2009 | 28 |
| 2008 | 25 |
| 2007 | 17 |
| 2006 | 14 |
| 2005 | 8 |
| 2004 | 11 |
| 2003 | 7 |
| 2002 | 17 |
| 2001 | 9 |
| 2000 | 5 |
| 1999 | 6 |
<!-- years:end -->

</details>

## Run it yourself

You need Python 3.10 or later and git. There is nothing to install.

```bash
git clone --depth 1 https://github.com/dogasantos/PoC-in-GitHub-index.git
cd PoC-in-GitHub-index
python3 generate_index.py
```

The script lists the upstream files without downloading their contents. It stops without writing when the index would lose more than 10% of its CVEs, and `--force` skips that check.

Run the tests with `python3 -m unittest discover tests`.
