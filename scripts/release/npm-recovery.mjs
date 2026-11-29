#!/usr/bin/env node
//
// One-release npm recovery for v0.5.1.
//
// The 0.5.1 tag run published crates.io and pub.dev but the npm ecosystem
// failed with ENEEDAUTH, so the ten npm packages stayed at 0.4.4 while the
// other five publications went live. This helper backfills exactly those ten
// versions from the bytes the release already attested.
//
// It is deliberately not a general publisher. Every tarball is pinned in
// scripts/release/npm-recovery-0.5.1.json with two identities: payloadSha256 is
// the SHA-256 of the uncompressed tar (contents, paths, modes, order) and is
// identical on every platform; integrity is the SHA-512 SRI of the compressed
// .tgz, which depends on the zlib build and is regenerated on the runner that
// publishes. Both are checked, so a content change and a compression change are
// reported differently. The reviewed payload hashes came from the attested
// release assets; the SRI pins came from two identical packs on that runner.
//
//   pack once with scripts disabled -> compare to the pinned SHA-512 SRI ->
//   probe all ten -> publish the exact .tgz files (platforms, then launcher) ->
//   bounded read-only SRI readback -> 15/15 exact-version gate -> finalize.
//
// A package that is already byte-identical is skipped, never rewritten. A
// package whose registry bytes differ, whose metadata errors, or whose latest
// version is newer than this release stops the run before anything is written.
// Publishing an older version never moves npm's `latest` backwards, and this
// script refuses to try: it relies on npm's own stale-version guard.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";

const REGISTRY = (process.env.NPM_RECOVERY_REGISTRY ?? "https://registry.npmjs.org").replace(
  /\/$/,
  "",
);
const NPM = process.env.NPM_RECOVERY_NPM ?? process.env.NPM_CONFIG_NPM_PATH ?? "npm";
const TOKEN_ENV = [
  "NODE_AUTH_TOKEN",
  "NPM_TOKEN",
  "NPM_AUTH_TOKEN",
  "NPM_CONFIG_TOKEN",
  "NPM_CONFIG__AUTH_TOKEN",
  "npm_config_token",
  "npm_config__authToken",
];

function fail(message) {
  console.error(message);
  process.exit(1);
}

function parseArgs(argv) {
  const args = {};
  for (let index = 0; index < argv.length; index += 1) {
    const key = argv[index];
    if (!key.startsWith("--")) continue;
    const value = argv[index + 1];
    if (value === undefined || value.startsWith("--")) {
      args[key.slice(2)] = true;
      continue;
    }
    args[key.slice(2)] = value;
    index += 1;
  }
  return args;
}

function compareVersions(left, right) {
  const parse = (value) =>
    value
      .split("-")[0]
      .split(".")
      .map((part) => Number.parseInt(part, 10) || 0);
  const a = parse(left);
  const b = parse(right);
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) return a[index] - b[index];
  }
  return 0;
}

function sriOf(bytes) {
  return `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
}

function loadManifest(path) {
  const manifest = JSON.parse(readFileSync(path, "utf8"));
  if (!/^v\d+\.\d+\.\d+$/.test(manifest.tag ?? "")) fail(`manifest: invalid tag ${manifest.tag}`);
  if (!/^[0-9a-f]{40}$/.test(manifest.commit ?? ""))
    fail(`manifest: invalid commit ${manifest.commit}`);
  if (!/^\d+\.\d+\.\d+$/.test(manifest.version ?? ""))
    fail(`manifest: invalid version ${manifest.version}`);
  const packages = manifest.packages;
  if (!Array.isArray(packages) || packages.length !== 10)
    fail("manifest: expected exactly 10 packages");

  const names = new Set();
  for (const entry of packages) {
    if (!/^@monosecret\/[a-z0-9-]+$/.test(entry.name ?? ""))
      fail(`manifest: invalid name ${entry.name}`);
    if (names.has(entry.name)) fail(`manifest: duplicate package ${entry.name}`);
    names.add(entry.name);
    if (!/^sha512-[A-Za-z0-9+/]+=*$/.test(entry.integrity ?? ""))
      fail(`manifest: invalid integrity for ${entry.name}`);
    if (!/^[0-9a-f]{64}$/.test(entry.payloadSha256 ?? ""))
      fail(`manifest: invalid payloadSha256 for ${entry.name}`);
    if (!Number.isInteger(entry.bytes) || entry.bytes <= 0)
      fail(`manifest: invalid size for ${entry.name}`);
    if (!entry.directory) fail(`manifest: missing directory for ${entry.name}`);
  }

  // Platforms carry the binaries and must land before the launcher that
  // resolves them through optionalDependencies.
  const launcherIndex = packages.findIndex((entry) => entry.name === "@monosecret/cli");
  if (launcherIndex !== packages.length - 1)
    fail("manifest: @monosecret/cli must be the last package");
  for (let index = 0; index < launcherIndex; index += 1) {
    if (packages[index].name.startsWith("@monosecret/cli-")) continue;
    if (packages[index].name === "@monosecret/skill") continue;
    fail(`manifest: unexpected package before the launcher: ${packages[index].name}`);
  }

  return manifest;
}

function encodeName(name) {
  return name.replace("/", "%2f");
}

async function fetchMetadata(name) {
  let response;
  try {
    response = await fetch(`${REGISTRY}/${encodeName(name)}`, {
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(20_000),
    });
  } catch (error) {
    return { state: "error", detail: `request failed: ${error.message}` };
  }
  if (response.status === 404) return { state: "absent", detail: "HTTP 404" };
  if (!response.ok) return { state: "error", detail: `HTTP ${response.status}` };
  let body;
  try {
    body = await response.json();
  } catch (error) {
    return { state: "error", detail: `invalid JSON: ${error.message}` };
  }
  // A 200 is not evidence unless it is this package's document. An empty or
  // wrong-name body is uncertain state, never "absent": publishing on top of it
  // could overwrite a different package's history or mask a proxy error.
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return { state: "error", detail: "metadata is not an object" };
  }
  if (body.name !== name) {
    return {
      state: "error",
      detail: `metadata name ${JSON.stringify(body.name)} does not match ${name}`,
    };
  }
  if (
    body.versions !== undefined &&
    (typeof body.versions !== "object" || body.versions === null)
  ) {
    return { state: "error", detail: "metadata versions is not an object" };
  }
  return { state: "ok", body };
}

function classify(metadata, entry, version) {
  if (metadata.state !== "ok") return metadata;
  const published = metadata.body?.versions?.[version];
  if (published) {
    if (published.name !== entry.name || published.version !== version) {
      return {
        state: "conflicting",
        detail: `version document identity ${JSON.stringify(published.name)}@${JSON.stringify(published.version)} does not match`,
      };
    }
    const integrity = published.dist?.integrity;
    if (integrity === entry.integrity) return { state: "matching", detail: "byte-identical" };
    return { state: "conflicting", detail: `registry integrity ${integrity ?? "missing"} differs` };
  }
  const latest = metadata.body?.["dist-tags"]?.latest;
  const versions = Object.keys(metadata.body?.versions ?? {});
  const newest = versions.sort(compareVersions).at(-1);
  if (
    (latest && compareVersions(latest, version) > 0) ||
    (newest && compareVersions(newest, version) > 0)
  ) {
    return {
      state: "overtaken",
      detail: `newer version exists (latest ${latest ?? "none"}, newest ${newest})`,
    };
  }
  return { state: "absent", detail: "not published" };
}

async function probe(manifest) {
  const results = [];
  for (const entry of manifest.packages) {
    const metadata = await fetchMetadata(entry.name);
    const classification = classify(metadata, entry, manifest.version);
    results.push({ entry, ...classification });
    console.log(
      `${classification.state.toUpperCase()} ${entry.name} ${manifest.version}: ${classification.detail}`,
    );
  }
  return results;
}

function unsafe(results) {
  return results.filter((result) => !["absent", "matching"].includes(result.state));
}

function sleep(milliseconds) {
  return new Promise((resolveSleep) => setTimeout(resolveSleep, milliseconds));
}

function cleanEnv() {
  const env = { ...process.env };
  for (const key of TOKEN_ENV) delete env[key];
  return env;
}

function payloadSha256Of(bytes) {
  return createHash("sha256").update(gunzipSync(bytes)).digest("hex");
}

function verifyPayload(entry, bytes) {
  let payload;
  try {
    payload = payloadSha256Of(bytes);
  } catch (error) {
    fail(`tarball for ${entry.name} is not a readable gzip stream: ${error.message}`);
  }
  if (payload !== entry.payloadSha256) {
    fail(
      `tarball contents for ${entry.name} changed: payload ${payload} != ${entry.payloadSha256}`,
    );
  }
}

function packOne(entry, outDir, version) {
  const before = new Set(readdirSync(outDir));
  const result = spawnSync("pnpm", ["pack", "--pack-destination", outDir], {
    cwd: entry.directory,
    encoding: "utf8",
    env: { ...cleanEnv(), NPM_CONFIG_IGNORE_SCRIPTS: "true" },
  });
  if (result.status !== 0) fail(`pack failed for ${entry.name}: ${result.stderr || result.stdout}`);
  const created = readdirSync(outDir).filter((file) => file.endsWith(".tgz") && !before.has(file));
  if (created.length !== 1) fail(`pack for ${entry.name} produced ${created.length} tarballs`);
  const tarball = join(outDir, created[0]);
  const bytes = readFileSync(tarball);
  const integrity = sriOf(bytes);
  if (bytes.byteLength !== entry.bytes) {
    fail(`pack for ${entry.name} wrote ${bytes.byteLength} bytes, expected ${entry.bytes}`);
  }
  verifyPayload(entry, bytes);
  if (integrity !== entry.integrity) {
    fail(
      `pack for ${entry.name} tar payload matches the reviewed contents, but its gzip SRI ` +
        `${integrity} differs from the pinned ${entry.integrity}; regenerate the SRI on this runner`,
    );
  }
  console.log(
    `PACK ${entry.name} ${version} ${integrity} ${bytes.byteLength} payload=${entry.payloadSha256}`,
  );
  return { name: entry.name, tarball, integrity, bytes: bytes.byteLength };
}

async function readback(entry, version) {
  const attempts = Number.parseInt(process.env.NPM_RECOVERY_READBACK_ATTEMPTS ?? "10", 10);
  const delay = Number.parseInt(process.env.NPM_RECOVERY_READBACK_DELAY_MS ?? "3000", 10);
  let last = { state: "error", detail: "not attempted" };
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const metadata = await fetchMetadata(entry.name);
    last = classify(metadata, entry, version);
    if (last.state === "matching") return last;
    if (last.state === "conflicting") return last;
    console.log(
      `READBACK ${entry.name} attempt ${attempt}/${attempts}: ${last.state} (${last.detail})`,
    );
    if (attempt < attempts) await sleep(delay);
  }
  return last;
}

async function publish(manifest, packedPath) {
  const packed = JSON.parse(readFileSync(packedPath, "utf8"));
  const byName = new Map(packed.map((item) => [item.name, item]));
  for (const entry of manifest.packages) {
    const item = byName.get(entry.name);
    if (!item) fail(`packed manifest is missing ${entry.name}`);
    if (item.integrity !== entry.integrity || item.bytes !== entry.bytes) {
      fail(`packed bytes for ${entry.name} do not match the reviewed manifest`);
    }
    // Re-read the bytes the publish command will upload. packed.json is only a
    // record; a tarball replaced after packing must stop the run before the
    // first write.
    const bytes = readFileSync(item.tarball);
    if (bytes.byteLength !== entry.bytes) {
      fail(`tarball for ${entry.name} is ${bytes.byteLength} bytes, expected ${entry.bytes}`);
    }
    verifyPayload(entry, bytes);
    if (sriOf(bytes) !== entry.integrity) {
      fail(`tarball for ${entry.name} no longer matches the reviewed integrity`);
    }
  }

  // Probe every package before the first write so a conflicting registry
  // state cannot leave a half-backfilled release.
  const initial = await probe(manifest);
  if (unsafe(initial).length > 0) {
    fail("registry state is not safe to publish; nothing was written");
  }

  let published = 0;
  let skipped = 0;
  for (const entry of manifest.packages) {
    // Re-probe immediately before the write: another writer may have published
    // this version (skip) or moved the package (refuse) since the first probe.
    const current = classify(await fetchMetadata(entry.name), entry, manifest.version);
    if (current.state === "matching") {
      skipped += 1;
      continue;
    }
    if (current.state !== "absent") {
      fail(`${entry.name} changed state before publishing: ${current.state} (${current.detail})`);
    }
    const item = byName.get(entry.name);
    console.log(`PUBLISH ${entry.name} ${manifest.version} ${item.tarball}`);
    // No --tag: npm publishes to its default `latest` tag, and npm's own
    // stale-version guard refuses to move latest backwards.
    const child = spawnSync(
      NPM,
      [
        "publish",
        item.tarball,
        "--access",
        "public",
        "--provenance",
        "--ignore-scripts",
        "--registry",
        REGISTRY,
      ],
      { encoding: "utf8", env: cleanEnv() },
    );
    if (child.stdout) process.stdout.write(child.stdout);
    if (child.stderr) process.stderr.write(child.stderr);

    // npm can exit non-zero after the bytes landed. Trust the registry, not
    // the exit code: a matching readback means the publication is complete.
    const observed = await readback(entry, manifest.version);
    if (observed.state !== "matching") {
      fail(`publish of ${entry.name} ${manifest.version} did not land: ${observed.detail}`);
    }
    published += 1;
  }

  const final = await probe(manifest);
  if (unsafe(final).length > 0) fail("registry state is inconsistent after publishing");
  for (const result of final) {
    if (result.state !== "matching") fail(`missing publication: ${result.entry.name}`);
    const metadata = await fetchMetadata(result.entry.name);
    const latest = metadata.body?.["dist-tags"]?.latest;
    if (latest && compareVersions(latest, manifest.version) < 0) {
      fail(`${result.entry.name} latest is ${latest}, behind ${manifest.version}`);
    }
  }
  console.log(`publish: ${published} published, ${skipped} skipped, 0 failed`);
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);
  const required = (key) => {
    if (!args[key]) fail(`missing --${key}`);
    return args[key];
  };

  if (command === "check") {
    const manifest = loadManifest(required("manifest"));
    const tag = required("tag");
    const commit = required("commit");
    if (manifest.tag !== tag) fail(`manifest tag ${manifest.tag} does not match ${tag}`);
    if (manifest.commit !== commit)
      fail(`manifest commit ${manifest.commit} does not match ${commit}`);
    console.log(`check: ${tag} at ${commit}, ${manifest.packages.length} packages`);
    return;
  }

  if (command === "pack") {
    const manifest = loadManifest(required("manifest"));
    const outDir = resolve(required("out"));
    mkdirSync(outDir, { recursive: true });
    const ignoreScripts = spawnSync("pnpm", ["config", "get", "ignore-scripts"], {
      encoding: "utf8",
      env: { ...cleanEnv(), NPM_CONFIG_IGNORE_SCRIPTS: "true" },
    });
    if ((ignoreScripts.stdout ?? "").trim() !== "true") {
      fail("pnpm config get ignore-scripts did not report true");
    }
    const packed = [];
    for (const entry of manifest.packages) packed.push(packOne(entry, outDir, manifest.version));
    writeFileSync(join(outDir, "packed.json"), `${JSON.stringify(packed, null, 2)}\n`);
    console.log(`pack: ${packed.length} tarballs match the reviewed integrity`);
    return;
  }

  if (command === "probe") {
    const manifest = loadManifest(required("manifest"));
    const results = await probe(manifest);
    if (unsafe(results).length > 0) fail("registry state is not safe to publish");
    return;
  }

  if (command === "publish") {
    const manifest = loadManifest(required("manifest"));
    await publish(manifest, resolve(required("packed")));
    return;
  }

  if (command === "verify") {
    const manifest = loadManifest(required("manifest"));
    const results = await probe(manifest);
    const missing = results.filter((result) => result.state !== "matching");
    if (missing.length > 0)
      fail(
        `verify: ${manifest.packages.length - missing.length}/${manifest.packages.length} match`,
      );
    return;
  }

  if (command === "latest") {
    const version = required("version");
    const releasesPath = required("releases");
    if (!existsSync(releasesPath)) fail(`releases file not found: ${releasesPath}`);
    const releases = JSON.parse(readFileSync(releasesPath, "utf8"));
    const newer = releases.some((release) => {
      if (release.isDraft || release.isPrerelease) return false;
      const match = /^v(\d+\.\d+\.\d+)$/.exec(release.tagName ?? "");
      return match ? compareVersions(match[1], version) > 0 : false;
    });
    console.log(newer ? "false" : "true");
    return;
  }

  fail(`unknown command: ${command}`);
}

main().catch((error) => fail(error.stack ?? String(error)));
