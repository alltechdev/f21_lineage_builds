# SPDX-License-Identifier: GPL-2.0-only
"""Validate both F21 Pro OTA feeds and optionally compare them with GitHub Pages."""

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen

BASE = "https://github.com/alltechdev/f21_lineage_builds/releases/download/"
TARGET = {"f21_edition", "post_build", "post_build_incremental", "os_sdk_level", "os_patch_level"}
SOURCE = {"pre_build", "pre_build_incremental", "pre_timestamp"}
FILE = TARGET | {"filename", "sha256", "size", "url", "ota_property_files"}
BUILD = re.compile(r"Qin/lineage_f21pro/f21pro:17/[A-Za-z0-9._-]+/([A-Za-z0-9._-]+):user(?:debug)?/release-keys")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate field")
    return result


def check_ranges(text, size):
    # Updater parses every token, including those outside the payload.
    spans = {}
    for token in text.split(","):
        match = re.fullmatch(r"([A-Za-z0-9_.-]+):([0-9]+):([0-9]+)", token.strip())
        require(match, "invalid OTA property range")
        name, start, length = match.groups()
        begin, end = int(start), int(start) + int(length)
        require(name not in spans and 0 <= begin < end <= size, "duplicate or out-of-bounds range")
        spans[name] = (begin, end)
    require({"payload.bin", "payload_properties.txt", "payload_metadata.bin", "care_map.pb",
             "metadata", "metadata.pb"} <= spans.keys(), "missing OTA property range")
    start, end = spans.pop("payload_metadata.bin")
    p, q = spans["payload.bin"]
    require(p == start and end < q, "payload metadata must be a prefix of payload.bin")
    ordered = sorted(spans.values())
    require(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), "overlapping ZIP members")


def check_build(fingerprint, incremental):
    match = BUILD.fullmatch(fingerprint)
    require(match and match[1] == incremental, "F21 build and incremental disagree")


def check_release(row, edition, urls, hashes):
    require(type(row) is dict and row.keys() == {"datetime", "files", "type", "version"}, "release fields")
    require(row["type"] == "unofficial" and row["version"] == "24.0", "wrong LineageOS release")
    stamp = row["datetime"]
    require(type(stamp) is int and 0 < stamp < 10**10, "expected UTC seconds")
    files = row["files"]
    require(type(files) is list and files, "missing full OTA")
    sources = set()
    for index, item in enumerate(files):
        # Legacy clients always take files[0]. New clients require one exact source.
        require(type(item) is dict and item.keys() == (FILE | SOURCE if index else FILE),
                "expected full OTA first, followed only by incrementals")
        require(all(type(v) is str for k, v in item.items()
                    if k not in {"size", "os_sdk_level", "pre_timestamp"}), "invalid file field type")
        require(item["f21_edition"] == edition, "wrong edition")
        require(type(item["os_sdk_level"]) is int and item["os_sdk_level"] == 37, "wrong SDK")
        patch = item["os_patch_level"]
        require(str(datetime.date.fromisoformat(patch)) == patch, "invalid patch date")
        check_build(item["post_build"], item["post_build_incremental"])
        name, size = item["filename"], item["size"]
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,190}\.zip", name)
                and not re.search("fastboot|private|test-keys", name, re.I), "expected public OTA ZIP")
        require(type(size) is int and 0 < size < 2**31, "invalid release asset size")
        url, digest = item["url"], item["sha256"]
        if not index:
            prefix = url.rpartition("/")[0] + "/"
            require(re.fullmatch(re.escape(BASE) + r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/", prefix),
                    "expected GitHub release URL")
        require(url == prefix + name and url not in urls, "wrong or reused release URL")
        require(re.fullmatch("[0-9a-f]{64}", digest) and digest not in hashes, "invalid or reused download ID")
        urls.add(url)
        hashes.add(digest)
        check_ranges(item["ota_property_files"], size)
        if index:
            full = files[0]
            require(all(item[k] == full[k] for k in TARGET), "incremental target differs from full OTA")
            require(size < full["size"], "incremental must be smaller than full OTA")
            check_build(item["pre_build"], item["pre_build_incremental"])
            old = item["pre_timestamp"]
            require(type(old) is int and 0 < old < stamp, "invalid source timestamp")
            require(item["pre_build_incremental"] != item["post_build_incremental"], "unchanged build")
            require(item["pre_build"] not in sources, "ambiguous incremental source")
            sources.add(item["pre_build"])


def deployed(name, local):
    # Read one extra byte to distinguish a prefix from the complete file.
    url = "https://alltechdev.github.io/f21_lineage_builds/ota/" + name
    with urlopen(url, timeout=15) as response:
        require(response.status == 200 and response.url == url, "unexpected Pages response")
        require(response.read(len(local) + 1) == local, "published feed differs from local file")


def published_assets(tag):
    # Use the public endpoint so a maintainer's draft access cannot hide a broken link.
    url = "https://api.github.com/repos/alltechdev/f21_lineage_builds/releases/tags/" + tag
    with urlopen(url, timeout=15) as response:
        require(response.status == 200 and response.url == url, "unexpected GitHub response")
        release = json.load(response, object_pairs_hook=unique)
    require(isinstance(release, dict) and release.get("tag_name") == tag and
            release.get("draft") is False and isinstance(release.get("assets"), list),
            "expected a published GitHub release")
    return release["assets"]


def verify_asset(item, assets):
    matches = [a for a in assets if isinstance(a, dict) and a.get("name") == item["filename"]]
    require(len(matches) == 1, "expected exactly one matching release asset")
    asset = matches[0]
    require(asset.get("state") == "uploaded" and asset.get("browser_download_url") == item["url"],
            "release download unavailable or URL differs")
    require(type(asset.get("size")) is int and asset["size"] == item["size"], "asset size differs")
    require(asset.get("digest") == "sha256:" + item["sha256"], "asset SHA-256 differs")


def check(ota, live=False, assets=False):
    urls, hashes, results = set(), set(), []
    feeds, releases = {}, {}
    for edition in ("vanilla", "gapps"):
        name = edition + ".json"
        try:
            path = ota / name
            require(not any(p.is_symlink() for p in (*reversed(path.parents), path)), "unexpected symlink")
            require(path.is_file(), "expected a regular file")
            raw = path.read_bytes()
            feeds[name] = raw
            rows = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
            require(type(rows) is list and len(rows) <= 1, "expected [] or one release")
            if rows:
                check_release(rows[0], edition, urls, hashes)
                if assets:
                    files = rows[0]["files"]
                    tag = files[0]["url"].split("/")[-2]
                    if tag not in releases:
                        releases[tag] = published_assets(tag)
                    for item in files:
                        verify_asset(item, releases[tag])
            count = len(rows[0]["files"]) if rows else 0
            results.append(f"{name}  {count} ZIPs  sha256={hashlib.sha256(raw).hexdigest()}")
        except (OSError, ValueError, RecursionError) as error:
            raise ValueError(f"{name} — {error}") from error
    if live:
        for name, data in feeds.items():
            try:
                deployed(name, data)
            except (OSError, ValueError) as error:
                raise ValueError(f"{name} — {error}") from error
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path("."), help="builds repository root")
    parser.add_argument("--live", action="store_true", help="compare both files with GitHub Pages")
    parser.add_argument("--assets", action="store_true",
                        help="check each ZIP against the public GitHub release before updating Pages")
    args = parser.parse_args()
    try:
        print(*check(args.root / "docs" / "ota", args.live, args.assets), sep="\n")
    except ValueError as exc:
        sys.exit(str(exc))
