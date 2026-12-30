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


def write_ota(path, item, padding=b"", signature=4, stale=False):
    # Fixed-size metadata lets the second pass include its own range.
    meta = "META-INF/com/android/metadata"
    payload = struct.pack(">4sQQI", b"CrAU", 2, 8, signature) + bytes(128)
    parts = {"payload.bin": payload, "payload_properties.txt": b"key=value",
             "care_map.pb": b"map", meta: bytes(512), meta + ".pb": b"proto"}
    for _ in range(2):
        data = BytesIO()
        data.write(padding)
        ranges = []
        with zipfile.ZipFile(data, "w") as archive:
            for name, body in parts.items():
                start = data.tell() + 30 + len(name)
                if name == "payload.bin":
                    prefix = f"payload_metadata.bin:{start}:36,"
                ranges.append(f"{Path(name).name}:{start}:{len(body)}")
                archive.writestr(name, body)
        stream = ",".join(ranges)
        metadata = (f"ota-type=AB\nota-property-files={prefix}{stream}  \n"
                    f"ota-streaming-property-files={stream}").encode()
        if stale:
            metadata = metadata.replace(b":36,", b":35,")
        parts[meta] = metadata.ljust(512)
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
