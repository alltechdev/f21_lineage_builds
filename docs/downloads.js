// SPDX-License-Identifier: GPL-2.0-only
// The release workflow checks the signed ZIPs. Only display the full OTA in files[0].
const base = "https://github.com/alltechdev/f21_lineage_builds/releases/download/";
const target = ["f21_edition", "post_build", "post_build_incremental", "os_sdk_level", "os_patch_level"];
const source = ["pre_build", "pre_build_incremental", "pre_timestamp"];
const fields = [...target, "filename", "sha256", "size", "url", "ota_property_files"];

function check(valid) {
  if (!valid) throw new Error("Invalid OTA feed");
}

function exact(obj, keys) {
  check(Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj, k)));
}

function build(text, id) {
  const match = /^Qin\/lineage_f21pro\/f21pro:17\/[\w.-]+\/([\w.-]+):user(?:debug)?\/release-keys$/.exec(text);
  check(match && match[1] === id);
}

function ranges(text, size) {
  const spans = new Map();
  for (const token of text.split(",")) {
    const [, name, offset, length] = /^([\w.-]+):(\d+):(\d+)$/.exec(token.trim());
    const end = +offset + +length;
    check(!spans.has(name) && end > +offset && end <= size);
    spans.set(name, [+offset, end]);
  }
  const [start, end] = spans.get("payload_metadata.bin");
  const [a, b] = spans.get("payload.bin");
  check(start === a && end < b);
  check(["payload_properties.txt", "care_map.pb", "metadata", "metadata.pb"].every(n => spans.has(n)));
  spans.delete("payload_metadata.bin");
  const ordered = [...spans.values()].sort((x, y) => x[0] - y[0]);
  check(ordered.every(([offset], i) => !i || ordered[i - 1][1] <= offset));
}

async function readFeed(edition) {
  const response = await fetch("ota/" + edition + ".json", {
    mode: "same-origin", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(10000)
  });
  check(response.status === 200);
  const raw = await response.text();
  const rows = JSON.parse(raw);
  check(Array.isArray(rows) && rows.length <= 1);
  if (!rows.length) return null;
  const row = rows[0];
  exact(row, ["datetime", "files", "type", "version"]);
  check(row.type === "unofficial" && row.version === "24.0");
  check(Number.isInteger(row.datetime) && row.datetime > 0 && row.datetime < 1e10);
  check(Array.isArray(row.files) && row.files.length);
  const [full] = row.files;
  // None of the allowed values contain quotes. Count keys before JSON.parse discards duplicates.
  check(raw.match(/"\s*:/g).length === 4 + row.files.length * fields.length + (row.files.length - 1) * source.length);
  const tag = full.url.split("/").at(-2);
  check(/^[A-Za-z0-9][\w.-]{0,99}$/.test(tag));
  const urls = new Set(), hashes = new Set(), sources = new Set();
  row.files.forEach((file, i) => {
    const keys = i ? [...fields, ...source] : fields;
    exact(file, keys);
    check(keys.every(k => ["size", "os_sdk_level", "pre_timestamp"].includes(k) || typeof file[k] === "string"));
    const {filename, size, sha256, url, os_patch_level: patch} = file;
    check(file.f21_edition === edition && file.os_sdk_level === 37);
    check(!patch.startsWith("0000") && /^\d{4}-\d\d-\d\d$/.test(patch) && new Date(patch).toISOString().slice(0, 10) === patch);
    build(file.post_build, file.post_build_incremental);
    check(/^[A-Za-z0-9][\w.-]{0,190}\.zip$/.test(filename) && !/fastboot|private|test-keys/i.test(filename));
    check(!(edition === "vanilla" ? /gapps/i : /vanilla/i).test(filename));
    if (!i) check(!/(^|[_.-])(from|incremental|delta)[_.-]/i.test(filename));
    check(Number.isInteger(size) && size > 0 && size < 2 ** 31);
    check(url === base + tag + "/" + filename && !urls.has(url));
    check(/^[a-f0-9]{64}$/.test(sha256) && !hashes.has(sha256));
    urls.add(url);
    hashes.add(sha256);
    ranges(file.ota_property_files, size);
    if (i) {
      check(target.every(key => file[key] === full[key]) && size < full.size);
      build(file.pre_build, file.pre_build_incremental);
      check(Number.isInteger(file.pre_timestamp) && file.pre_timestamp > 0 && file.pre_timestamp < row.datetime);
      check(file.pre_build_incremental !== full.post_build_incremental && !sources.has(file.pre_build));
      sources.add(file.pre_build);
    }
  });
  return {full, urls, hashes, date: new Date(row.datetime * 1000).toISOString().slice(0, 10)};
}

function render(edition, result) {
  const box = document.getElementById(edition);
  if (result.status !== "fulfilled") {
    box.textContent = "Couldn’t check for updates. Try GitHub Releases below.";
  } else if (!result.value) {
    box.textContent = "No update published yet.";
  } else {
    const {full, date} = result.value;
    const link = document.createElement("a");
    link.className = "primary";
    link.href = full.url;
    link.textContent = "Download " + (edition === "vanilla" ? "Vanilla" : "GApps") + " ZIP";
    const info = document.createElement("p");
    info.textContent = "Built " + date + " UTC · " + full.size.toLocaleString("en-US") + " bytes";
    const hash = document.createElement("code");
    hash.textContent = full.sha256;
    box.append(link, info, "SHA-256", hash);
  }
}

const editions = ["vanilla", "gapps"];
Promise.allSettled(editions.map(readFeed)).then(results => {
  const [a, b] = results.map(r => r.value);
  const shared = a && b && ["urls", "hashes"].some(key => [...a[key]].some(v => b[key].has(v)));
  editions.forEach((edition, i) => render(edition, shared ? {} : results[i]));
});
