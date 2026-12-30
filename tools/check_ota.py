# SPDX-License-Identifier: GPL-2.0-only
"""Validate F21 Pro OTA feeds against local ZIPs, GitHub releases or Pages."""

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from urllib.request import urlopen
import zipfile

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


def proto(data, fields, repeated=()):
    """Read the bounded varints and length-delimited fields in Android 17 ota_metadata.proto."""
    pos = 0

    def number():
        nonlocal pos
        value = 0
        for shift in range(0, 63, 7):
            require(pos < len(data), "truncated metadata.pb")
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                require(not shift or byte != 0, "noncanonical metadata.pb varint")
                return value
        raise ValueError("invalid metadata.pb varint")

    result = {}
    while pos < len(data):
        tag = number()
        require(tag in fields, "unsupported metadata.pb field or wire type")
        name = fields[tag]
        value = number()
        if (tag & 7) == 2:
            end = pos + value
            require(end <= len(data), "truncated metadata.pb field")
            value = data[pos:end]
            pos = end
        if name in repeated:
            result.setdefault(name, []).append(value)
        else:
            require(name not in result, f"duplicate metadata.pb {name}")
            result[name] = value
    return result


def check_state(data, item, stamp, role):
    # Field keys include the protobuf wire type. F21 builds target a single device.
    state = proto(data, {10: "device", 18: "build", 26: "incremental", 32: "timestamp",
                         42: "sdk", 50: "patch", 58: "partitions"}, ("partitions",))
    expected = {"device": b"f21pro"}
    if role == "pre" and "pre_build" not in item:
        require(state == expected, "full OTA has invalid source")
        return
    expected.update(build=item[role + "_build"].encode(),
                    incremental=item[role + "_build_incremental"].encode())
    if role == "post":
        expected.update(timestamp=stamp, sdk=str(item["os_sdk_level"]).encode(),
                        patch=item["os_patch_level"].encode())
    elif "timestamp" in state:
        expected["timestamp"] = stamp
    partitions = state.pop("partitions", [])
    require(state == expected, f"metadata.pb {role} build differs from feed")
    # Android 17 normally omits the global precondition timestamp. F21's
    # dynamic partitions carry the source version independently.
    names = set()
    for entry in partitions:
        part = proto(entry, {10: "name", 18: "device", 26: "build", 34: "version"})
        name = part.pop("name", None)
        identity = dict(device=b"f21pro", build=expected["build"], version=str(stamp).encode())
        require(name not in names and part == identity,
                f"invalid {role} partition identity")
        names.add(name)
    dynamic = {b"product", b"system", b"vendor"}
    require(dynamic <= names <= dynamic | {b"boot"}, f"invalid {role} partition set")


def check_metadata(text, binary, item, stamp, stream, ranges):
    props = {"ota-property-files": ranges, "ota-streaming-property-files": stream}
    expected = {"ota-type": "AB", "ota-required-cache": "0", "pre-device": "f21pro",
                "post-build": item["post_build"], "post-build-incremental": item["post_build_incremental"],
                "post-sdk-level": str(item["os_sdk_level"]), "post-security-patch-level": item["os_patch_level"],
                "post-timestamp": str(stamp), **props}
    if "pre_build" in item:
        expected.update({"pre-build": item["pre_build"], "pre-build-incremental": item["pre_build_incremental"]})
    fields = unique([line.split("=", 1) for line in text.decode("ascii").splitlines() if line])
    for key in props:
        fields[key] = fields.get(key, "").rstrip(" ")
    require(fields == expected, "OTA metadata differs from feed or ZIP")

    ota = proto(binary, {8: "type", 16: "wipe", 24: "downgrade", 34: "properties", 42: "pre",
                         50: "post", 56: "retrofit", 64: "cache", 72: "spl_downgrade"}, ("properties",))
    require(ota.get("type") == 1 and not any(ota.get(k) for k in
            ("wipe", "downgrade", "retrofit", "cache", "spl_downgrade")), "unsafe OTA metadata.pb")
    pairs = []
    for entry in ota.get("properties", []):
        pair = proto(entry, {10: "key", 18: "value"})
        require(pair.keys() == {"key", "value"}, "incomplete metadata.pb property")
        pairs.append((pair["key"].decode("ascii"), pair["value"].decode("ascii").rstrip(" ")))
    require(unique(pairs) == props, "metadata.pb ranges differ from ZIP")
    check_state(ota.get("pre", b""), item, item.get("pre_timestamp"), "pre")
    check_state(ota.get("post", b""), item, stamp, "post")


def verify_zip(path, item, stamp):
    """Compare local headers, Android metadata and feed. Signatures and SHA-256 are separate."""
    require(not any(p.is_symlink() for p in (*reversed(path.parents), path)), "unexpected symlink")
    require(path.is_file() and path.stat().st_size == item["size"], "missing ZIP or wrong size")
    meta = "META-INF/com/android/metadata"
    marker = "META-INF/com/android/f21-ota-edition"
    with path.open("rb") as raw, zipfile.ZipFile(raw) as archive:
        names = archive.namelist()
        require(len(set(names)) == len(names) and "payload_metadata.bin" not in names and
                all(e.orig_filename == e.filename and e.filename.isascii() for e in archive.infolist()),
                "ambiguous ZIP members")
        # Mirror Updater's Utils.getZipEntryOffset, which sums central directory
        # fields. Padding or a data descriptor can change the actual local offset.
        updater_offset = 0
        for entry in archive.infolist():
            updater_offset += 30 + len(entry.filename) + len(entry.extra)
            if entry.filename == "payload.bin":
                break
            updater_offset += entry.compress_size

        members = ["payload.bin", "payload_properties.txt"]
        members.extend(n for n in ("apex_info.pb", "care_map.pb", "care_map.txt", "compatibility.zip")
                       if n in names)
        members.extend([meta, meta + ".pb"])
        ranges = []
        for name in [*members, marker]:
            require(name in names, f"missing {name}")
            entry = archive.getinfo(name)
            raw.seek(entry.header_offset)
            header = raw.read(30)
            require(len(header) == 30 and header[:4] == b"PK\x03\x04", f"bad header for {name}")
            flags, method = struct.unpack_from("<HH", header, 6)
            n, extra = struct.unpack_from("<HH", header, 26)
            require(method == entry.compress_type == zipfile.ZIP_STORED and
                    flags == entry.flag_bits and not flags & 1 and raw.read(n) == name.encode() and
                    entry.file_size == entry.compress_size, f"invalid stored member {name}")
            if not flags & 8:  # No trailing data descriptor
                require(struct.unpack_from("<II", header, 18) == (entry.compress_size, entry.file_size),
                        f"wrong local size for {name}")
            start = raw.tell() + extra
            require(start + entry.file_size <= archive.start_dir, f"truncated {name}")
            if name == marker:
                expected = (item["f21_edition"] + "\n").encode()
                require(entry.file_size == len(expected) and archive.read(entry) == expected, "wrong OTA edition")
                continue
            ranges.append(f"{Path(name).name}:{start}:{entry.file_size}")
            if name == "payload.bin":
                require(start == updater_offset, "Updater payload offset differs from local header")
                require(entry.file_size >= 24, "short payload")
                raw.seek(start)
                magic, version, manifest, signature = struct.unpack(">4sQQI", raw.read(24))
                require(magic == b"CrAU" and version == 2 and manifest and signature, "bad payload header")
                prefix = f"payload_metadata.bin:{start}:{24 + manifest + signature},"

        stream = ",".join(ranges)
        require(item["ota_property_files"].rstrip(" ") == prefix + stream, "feed ranges differ from ZIP")
        require(max(archive.getinfo(n).file_size for n in (meta, meta + ".pb")) <= 65536,
                "oversized OTA metadata")
        check_metadata(archive.read(meta), archive.read(meta + ".pb"), item, stamp, stream, prefix + stream)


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
        # Match the filename checks in docs/downloads.js before publishing either feed.
        other = "gapps" if edition == "vanilla" else "vanilla"
        require(other not in name.lower(), "opposite edition in OTA filename")
        if not index:
            require(not re.search(r"(^|[_.-])(from|incremental|delta)[_.-]", name, re.I),
                    "incremental label in full OTA filename")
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


def check(ota, live=False, assets=False, zips=None):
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
                files = rows[0]["files"]
                if zips is not None:
                    for item in files:
                        try:
                            verify_zip(zips / item["filename"], item, rows[0]["datetime"])
                        except (OSError, ValueError, zipfile.BadZipFile, struct.error) as error:
                            raise ValueError(f"{item['filename']} — {error}") from error
                if assets:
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
    parser.add_argument("--zips", type=Path, metavar="DIR",
                        help="check edition, build metadata and ranges in local OTA ZIPs "
                             "without verifying hashes or signatures")
    args = parser.parse_args()
    try:
        print(*check(args.root / "docs" / "ota", args.live, args.assets, args.zips), sep="\n")
    except ValueError as exc:
        sys.exit(str(exc))
