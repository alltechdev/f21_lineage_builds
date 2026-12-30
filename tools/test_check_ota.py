# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic Pages examples for check_ota.py. No network or release assets."""
import json
from pathlib import Path
import runpy
import struct
import tempfile
import zipfile
import unittest
from unittest.mock import patch
from io import BytesIO

checker = runpy.run_path(str(Path(__file__).with_name("check_ota.py")))
check = checker["check"]


def release(edition):
    fp = "Qin/lineage_f21pro/f21pro:17/BUILD/{}:userdebug/release-keys"
    full = dict(f21_edition=edition, post_build=fp.format("new"), post_build_incremental="new",
                os_patch_level="2026-12-01", os_sdk_level=37, size=8192,
                ota_property_files="payload_metadata.bin:64:256,payload.bin:64:2048,"
                "payload_properties.txt:2200:150,care_map.pb:2400:100,metadata:2600:400,metadata.pb:3100:800")
    delta = dict(full, size=4096, pre_build=fp.format("old"), pre_build_incremental="old",
                 pre_timestamp=1798599998)
    for item, suffix, digit in zip((full, delta), ("full", "from-old"),
                                   "ab" if edition == "vanilla" else "cd"):
        name = f"F21-{edition}-{suffix}.zip"
        item.update(filename=name, url=checker["BASE"] + "alpha/" + name, sha256=digit * 64)
    return [dict(datetime=1798599999, type="unofficial", version="24.0", files=[full, delta])]


def varint(value):
    return bytes([value]) if value < 128 else bytes([128 | (value & 127)]) + varint(value >> 7)


def message(*fields):
    data = bytearray()
    for number, value in fields:
        if isinstance(value, int):
            data += varint(number * 8) + varint(value)
        else:
            raw = value.encode() if isinstance(value, str) else value
            data += varint(number * 8 + 2) + varint(len(raw)) + raw
    return bytes(data)


def state(item, role, stamp, version=None):
    if role == "pre" and "pre_build" not in item:
        return message((1, "f21pro"))
    build = item[role + "_build"]
    result = message((1, "f21pro"), (2, build), (3, item[role + "_build_incremental"]))
    if role == "post":
        result += message((4, stamp), (5, str(item["os_sdk_level"])), (6, item["os_patch_level"]))
    # Releasetools only sets field 4 on the postcondition.
    for name in ("boot", "product", "system", "vendor"):
        result += message((7, message((1, name), (2, "f21pro"), (3, build), (4, str(version or stamp)))))
    return result


def write_ota(path, item, padding=b"", signature=4, stale=False, marker=None, compressed=False,
              legacy=None, binary=None, extra=b"", pre_version=None, bad_ranges=False, pre=None):
    meta = "META-INF/com/android/metadata"
    tag = "META-INF/com/android/f21-ota-edition"
    if marker is None:
        marker = (item["f21_edition"] + "\n").encode()
    delta = "pre_build" in item
    payload = struct.pack(">4sQQI", b"CrAU", 2, 8, signature) + bytes(128 if delta else 4096)
    parts = {"payload.bin": payload, "payload_properties.txt": b"key=value",
             "care_map.pb": b"map", meta: b"", meta + ".pb": b""}
    target = 1798599999
    # Both metadata entries contain their own offsets and sizes.
    for _ in range(8):
        data = BytesIO()
        data.write(padding)
        ranges = []
        with zipfile.ZipFile(data, "w") as archive:
            if marker:
                archive.writestr(tag, marker, zipfile.ZIP_DEFLATED if compressed else zipfile.ZIP_STORED)
            for name, body in parts.items():
                start = data.tell() + 30 + len(name)
                if name == "payload.bin":
                    prefix = f"payload_metadata.bin:{start}:36,"
                ranges.append(f"{Path(name).name}:{start}:{len(body)}")
                archive.writestr(name, body)
        stream = ",".join(ranges)
        props = {"ota-property-files": prefix + stream + "  ", "ota-streaming-property-files": stream}
        text = {"ota-type": "AB", "ota-required-cache": "0", "pre-device": "f21pro",
                "post-build": item["post_build"], "post-build-incremental": item["post_build_incremental"],
                "post-sdk-level": "37", "post-security-patch-level": item["os_patch_level"],
                "post-timestamp": target, **props}
        if delta:
            text.update({"pre-build": item["pre_build"], "pre-build-incremental": item["pre_build_incremental"]})
        text.update(legacy or {})
        metadata = "".join(f"{key}={value}\n" for key, value in text.items()).encode()
        if stale:
            metadata = metadata.replace(b":36,", b":35,")
        if bad_ranges:
            props["ota-property-files"] = "wrong"
        source = state(dict(item, **(pre or {})), "pre", item.get("pre_timestamp"), pre_version)
        pb = message((1, 1), (5, source),
                     (6, state(dict(item, **(binary or {})), "post", target)))
        pb += b"".join(message((4, message((1, k), (2, v)))) for k, v in props.items()) + extra
        if (metadata, pb) == (parts[meta], parts[meta + ".pb"]):
            break
        parts[meta], parts[meta + ".pb"] = metadata, pb
    else:
        raise AssertionError("unstable OTA ranges")
    path.write_bytes(data.getvalue())
    item.update(size=len(data.getvalue()), ota_property_files=prefix + stream)


class FeedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ota = Path(tmp.name)
        self.vanilla = release("vanilla")
        self.full, self.delta = self.vanilla[0]["files"]
        self.write("gapps", release("gapps"))

    def write(self, edition, rows):
        (self.ota / (edition + ".json")).write_text(json.dumps(rows), encoding="utf-8")

    def test_valid(self):
        for rows in ([], self.vanilla, [dict(self.vanilla[0], files=[self.full])]):
            self.write("vanilla", rows)
            self.assertEqual(len(check(self.ota)), 2)

    def test_download_page_filenames(self):
        for edition, index, name in [
            ("vanilla", 0, "F21-GApps-full.zip"),
            ("gapps", 1, "F21-vanilla-from-100.zip"),
            ("vanilla", 0, "F21-vanilla-from-100.zip"),
            ("gapps", 0, "delta.zip"),
            ("gapps", 0, "F21_Incremental_1.zip"),
        ]:
            with self.subTest(name=name):
                rows = release(edition)
                rows[0]["files"][index].update(filename=name, url=checker["BASE"] + "alpha/" + name)
                self.write(edition, rows)
                with self.assertRaisesRegex(ValueError, edition + r"\.json.*filename"):
                    check(self.ota)
                self.write(edition, release(edition))

    def test_bad_incremental(self):
        for change, message in [
            ({"size": 8192}, "smaller"), ({"size": 9000}, "smaller"),
            ({"pre_timestamp": True}, "source timestamp"),
            ({"post_build_incremental": "other"}, "build and incremental"),
            ({"os_patch_level": "2026-11-01"}, "target differs"),
            ({"ota_property_files": "missing"}, "invalid OTA property range"),
            ({"url": self.full["url"]}, "release URL"),
            ({"sha256": "c" * 64}, "reused download ID"),
        ]:
            with self.subTest(change=change):
                self.vanilla[0]["files"] = [self.full, dict(self.delta, **change)]
                self.write("vanilla", self.vanilla)
                with self.assertRaisesRegex(ValueError, message):
                    check(self.ota)

    def test_local_ranges(self):
        self.write("gapps", [])
        self.vanilla[0]["files"] = [self.full]
        path = self.ota / self.full["filename"]
        write_ota(path, self.full)
        self.write("vanilla", self.vanilla)
        self.assertEqual(check(self.ota, zips=self.ota), check(self.ota))
        broken = bytearray(path.read_bytes())
        struct.pack_into("<I", broken, 18, 1)
        path.write_bytes(broken)
        with self.assertRaisesRegex(ValueError, "wrong local size"):
            check(self.ota, zips=self.ota)
        for options, message in [({"stale": True}, "OTA metadata"), ({"signature": 5}, "feed ranges"),
                                 ({"padding": b"pad"}, "Updater payload offset"), ({}, "feed ranges")]:
            with self.subTest(options=options):
                write_ota(path, self.full, **options)
                if not options:
                    text = self.full["ota_property_files"]
                    self.full["ota_property_files"] = text.replace(":36,", ":35,")
                self.write("vanilla", self.vanilla)
                check(self.ota)
                with self.assertRaisesRegex(ValueError, message):
                    check(self.ota, zips=self.ota)

    def test_local_metadata(self):
        for edition in ("vanilla", "gapps"):
            rows = release(edition)
            for item in rows[0]["files"]:
                write_ota(self.ota / item["filename"], item)
            self.write(edition, rows)
        self.assertEqual(check(self.ota, zips=self.ota), check(self.ota))
        self.write("gapps", [])
        cases = [
            ({"marker": b""}, "missing .*edition"),
            ({"marker": b"gapps\n"}, "wrong OTA edition"),
            ({"marker": b"vanilla "}, "wrong OTA edition"),
            ({"compressed": True}, "invalid stored member"),
            ({"legacy": {"pre-device": "other"}}, "OTA metadata"),
            ({"legacy": {"post-build-incremental": "other"}}, "OTA metadata"),
            ({"legacy": {"post-timestamp": "1798599998"}}, "OTA metadata"),
            ({"legacy": {"post-sdk-level": "36"}}, "OTA metadata"),
            ({"legacy": {"post-security-patch-level": "2026-11-01"}}, "OTA metadata"),
            ({"legacy": {"pre-build": "unexpected"}}, "OTA metadata"),
            ({"binary": {"post_build": "other"}}, "post build"),
            ({"binary": {"os_sdk_level": 36}}, "post build"),
            ({"binary": {"os_patch_level": "2026-11-01"}}, "post build"),
            ({"bad_ranges": True}, "metadata.pb ranges"),
            ({"extra": message((1, 1))}, "duplicate metadata.pb"),
            ({"extra": message((8, 1))}, "unsafe OTA metadata.pb"),
            ({"extra": message((2, b"yes"))}, "wire type"),
            ({"extra": b"\x22\x7f"}, "truncated metadata.pb"),
            ({"extra": b"\x80" * 10}, "varint"),
        ]
        for number, key in ((2, "ota-wipe"), (3, "ota-downgrade"),
                            (7, "ota-retrofit-dynamic-partitions"), (9, "spl-downgrade")):
            cases.append(({"legacy": {key: "yes"}}, "OTA metadata"))
            cases.append(({"extra": message((number, 1))}, "unsafe OTA metadata.pb"))
        self.vanilla[0]["files"] = [self.full]
        for options, message_pattern in cases:
            with self.subTest(options=options):
                write_ota(self.ota / self.full["filename"], self.full, **options)
                self.write("vanilla", self.vanilla)
                check(self.ota)
                with self.assertRaisesRegex(ValueError, message_pattern):
                    check(self.ota, zips=self.ota)

    def test_local_source(self):
        self.write("gapps", [])
        write_ota(self.ota / self.full["filename"], self.full)
        for options, error in [
            ({"pre_version": 1798599997}, "pre partition"),
            ({"pre": {"pre_build": "wrong"}}, "pre build"),
            ({"marker": b"gapps\n"}, "wrong OTA edition"),
            ({"legacy": {"pre-build-incremental": "wrong"}}, "OTA metadata"),
            ({"extra": message((5, state(self.full, "pre", None)))}, "duplicate metadata.pb"),
        ]:
            with self.subTest(options=options):
                write_ota(self.ota / self.delta["filename"], self.delta, **options)
                self.write("vanilla", self.vanilla)
                with self.assertRaisesRegex(ValueError, error):
                    check(self.ota, zips=self.ota)

    def test_release_assets(self):
        self.write("vanilla", self.vanilla)
        files = self.vanilla[0]["files"] + release("gapps")[0]["files"]
        assets = [dict(name=f["filename"], state="uploaded", digest="sha256:" + f["sha256"],
                       size=f["size"], browser_download_url=f["url"]) for f in files]
        release_data = dict(tag_name="alpha", draft=False, prerelease=True, assets=assets)
        calls = []

        def serve(url, timeout):
            calls.append(url)
            buf = BytesIO(json.dumps(release_data).encode())
            buf.url, buf.status = url, 200
            return buf

        with patch.dict(check.__globals__, urlopen=serve):
            self.assertEqual(check(self.ota, assets=True), check(self.ota))
            self.assertEqual(len(calls), 1)
            for change in ({"digest": None}, {"digest": assets[0]["digest"]}, {"state": "new"},
                           {"browser_download_url": self.full["url"]}, {"size": 1}, {"size": True}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    release_data["assets"] = assets[:-1] + [dict(assets[-1], **change)]
                    check(self.ota, assets=True)
            for listing in (assets[:-1], assets + [assets[1]]):
                release_data["assets"] = listing
                with self.assertRaisesRegex(ValueError, "exactly one"):
                    check(self.ota, assets=True)
            release_data.update(draft=True, assets=assets)
            with self.assertRaisesRegex(ValueError, "published GitHub release"):
                check(self.ota, assets=True)

    def test_deployment(self):
        self.write("vanilla", self.vanilla)
        raw = (self.ota / "vanilla.json").read_bytes()

        def serve(url, timeout):
            buf = BytesIO(raw if url.endswith("vanilla.json") else (self.ota / "gapps.json").read_bytes())
            buf.url, buf.status = url, 200
            return buf

        with patch.dict(check.__globals__, urlopen=serve):
            self.assertEqual(check(self.ota, live=True), check(self.ota))
            raw += b" "
            with self.assertRaisesRegex(ValueError, "vanilla.json .* differs"):
                check(self.ota, live=True)
            raw = raw[:-2]
            with self.assertRaisesRegex(ValueError, "vanilla.json .* differs"):
                check(self.ota, live=True)

    def test_roles(self):
        clone = dict(self.delta, filename="another.zip", sha256="e" * 64,
                     url=checker["BASE"] + "alpha/another.zip")
        for files, message in [([self.delta, self.full], "full OTA first"),
                               ([self.full, self.delta, clone], "ambiguous"),
                               ([dict(self.full, f21_edition="gapps")], "wrong edition"),
                               ([dict(self.full, filename="F21-fastboot.zip")], "public OTA")]:
            with self.subTest(message=message):
                self.write("vanilla", [dict(self.vanilla[0], files=files)])
                with self.assertRaisesRegex(ValueError, message):
                    check(self.ota)


if __name__ == "__main__":
    unittest.main()
