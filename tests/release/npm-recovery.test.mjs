#!/usr/bin/env node
//
// Focused regression tests for scripts/release/npm-recovery.mjs.
//
// A local HTTP registry and fake pnpm/npm executables stand in for the real
// ones, so the suite covers the recovery's decisions without a registry write:
// probing, byte-identical skips, conflicts, overtaken versions, publish order,
// ambiguous npm exits, and the GitHub latest decision.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { fileURLToPath } from "node:url";

const repoRoot = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const helper = join(repoRoot, "scripts/release/npm-recovery.mjs");
const realManifest = JSON.parse(
  readFileSync(join(repoRoot, "scripts/release/npm-recovery-0.5.1.json"), "utf8"),
);

function sriOf(bytes) {
  return `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function makeFixture() {
  const dir = mkdtempSync(join(tmpdir(), "npm-recovery-"));
  const packages = realManifest.packages.map((entry, index) => {
    const payload = Buffer.from(`${entry.name}@${realManifest.version}:${index}`);
    const bytes = gzipSync(payload);
    const tarball = join(
      dir,
      `${entry.name.replace("@", "").replace("/", "-")}-${realManifest.version}.tgz`,
    );
    writeFileSync(tarball, bytes);
    return {
      name: entry.name,
      tarball,
      integrity: sriOf(bytes),
      payloadSha256: sha256Hex(payload),
      bytes: bytes.byteLength,
    };
  });
  const manifest = {
    ...realManifest,
    packages: packages.map((item) => ({ ...item, directory: "npm/fake" })),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest));
  writeFileSync(join(dir, "packed.json"), JSON.stringify(packages));
  return { dir, manifest, packages };
}

async function startRegistry() {
  const state = { packages: new Map(), published: [], override: new Map() };
  const server = createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    if (request.method === "POST" && url.pathname === "/__publish") {
      let body = "";
      request.on("data", (chunk) => {
        body += chunk;
      });
      request.on("end", () => {
        const payload = JSON.parse(body);
        state.published.push(payload.name);
        const versions = state.packages.get(payload.name) ?? new Map();
        versions.set(payload.version, payload.integrity);
        state.packages.set(payload.name, versions);
        response.writeHead(200).end("{}");
      });
      return;
    }
    const name = decodeURIComponent(url.pathname.slice(1));
    const override = state.override.get(name);
    if (override !== undefined) {
      response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(override));
      return;
    }
    const versions = state.packages.get(name);
    if (!versions) {
      response
        .writeHead(404, { "content-type": "application/json" })
        .end(JSON.stringify({ error: "not found" }));
      return;
    }
    const sorted = [...versions.keys()].sort();
    response.writeHead(200, { "content-type": "application/json" }).end(
      JSON.stringify({
        name,
        "dist-tags": { latest: sorted.at(-1) },
        versions: Object.fromEntries(
          [...versions].map(([version, integrity]) => [
            version,
            { name, version, dist: { integrity } },
          ]),
        ),
      }),
    );
  });
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  return {
    state,
    url: `http://127.0.0.1:${server.address().port}`,
    async close() {
      await new Promise((resolveClose) => server.close(resolveClose));
    },
  };
}

// The mock registry lives in this process, so the helper must run async:
// spawnSync would block the event loop that serves its requests.
function runHelper(args, env) {
  return new Promise((resolveRun) => {
    const child = spawn(process.execPath, [helper, ...args], { env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("close", (status) => resolveRun({ status, stdout, stderr }));
  });
}

function seed(fixture, registry, names) {
  for (const item of fixture.packages) {
    if (!names.includes(item.name)) continue;
    const versions = registry.state.packages.get(item.name) ?? new Map();
    versions.set(fixture.manifest.version, item.integrity);
    registry.state.packages.set(item.name, versions);
  }
}

test("probe accepts absent and byte-identical packages", async () => {
  const fixture = makeFixture();
  const registry = await startRegistry();
  try {
    seed(fixture, registry, ["@monosecret/cli"]);
    const result = await runHelper(["probe", "--manifest", join(fixture.dir, "manifest.json")], {
      NPM_RECOVERY_REGISTRY: registry.url,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /MATCHING @monosecret\/cli 0\.5\.1/);
    assert.match(result.stdout, /ABSENT @monosecret\/skill 0\.5\.1/);
  } finally {
    await registry.close();
  }
});

test("probe rejects a conflicting registry integrity", async () => {
  const fixture = makeFixture();
  const registry = await startRegistry();
  try {
    registry.state.packages.set("@monosecret/skill", new Map([["0.5.1", "sha512-different"]]));
    const result = await runHelper(["probe", "--manifest", join(fixture.dir, "manifest.json")], {
      NPM_RECOVERY_REGISTRY: registry.url,
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /not safe to publish/);
    assert.match(result.stdout, /CONFLICTING @monosecret\/skill/);
  } finally {
    await registry.close();
  }
});

test("probe rejects a newer version (overtaken latest)", async () => {
  const fixture = makeFixture();
  const registry = await startRegistry();
  try {
    registry.state.packages.set("@monosecret/skill", new Map([["0.6.0", "sha512-newer"]]));
    const result = await runHelper(["probe", "--manifest", join(fixture.dir, "manifest.json")], {
      NPM_RECOVERY_REGISTRY: registry.url,
    });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /OVERTAKEN @monosecret\/skill/);
    assert.match(result.stderr, /not safe to publish/);

    // Two repository-controlled publishes must leave the newer publication as
    // latest. The recovery refuses before writing, so the final state still
    // points at 0.6.0 and no write was attempted.
    const metadata = await (await fetch(`${registry.url}/@monosecret%2fskill`)).json();
    assert.equal(metadata["dist-tags"].latest, "0.6.0");
    assert.equal(registry.state.published.length, 0);
  } finally {
    await registry.close();
  }
});

test("publish skips matching packages and orders platforms before the launcher", async () => {
  const fixture = makeFixture();
  const registry = await startRegistry();
  try {
    const binDir = join(fixture.dir, "bin");
    mkdirSync(binDir);
    writeFileSync(
      join(binDir, "npm"),
      `#!/usr/bin/env node
const { readFileSync } = require("node:fs");
const { createHash } = require("node:crypto");
const { gunzipSync } = require("node:zlib");
const fs = require("node:fs");
if (process.env.NPM_RECOVERY_ARGV_LOG) fs.appendFileSync(process.env.NPM_RECOVERY_ARGV_LOG, process.argv.slice(2).join(" ") + String.fromCharCode(10));
const payload = JSON.parse(gunzipSync(readFileSync(process.argv[3])).toString("utf8"));
const integrity = "sha512-" + createHash("sha512").update(readFileSync(process.argv[3])).digest("base64");
fetch(process.env.NPM_RECOVERY_REGISTRY + "/__publish", {
  method: "POST",
  body: JSON.stringify({ name: payload.name, version: payload.version, integrity }),
}).then((response) => process.exit(response.ok ? 0 : 1));
`,
      { mode: 0o755 },
    );
    // The fixture tarballs are plain strings, so make each one carry its name.
    for (const item of fixture.packages) {
      const payload = Buffer.from(
        JSON.stringify({ name: item.name, version: fixture.manifest.version }),
      );
      const bytes = gzipSync(payload);
      writeFileSync(item.tarball, bytes);
      item.integrity = sriOf(bytes);
      item.payloadSha256 = sha256Hex(payload);
      item.bytes = bytes.byteLength;
    }
    const manifest = {
      ...fixture.manifest,
      packages: fixture.packages.map((item) => ({ ...item, directory: "npm/fake" })),
    };
    writeFileSync(join(fixture.dir, "manifest.json"), JSON.stringify(manifest));
    writeFileSync(join(fixture.dir, "packed.json"), JSON.stringify(fixture.packages));
    seed(fixture, registry, ["@monosecret/skill"]);
    const argvLog = join(fixture.dir, "argv.log");
    const result = await runHelper(
      [
        "publish",
        "--manifest",
        join(fixture.dir, "manifest.json"),
        "--packed",
        join(fixture.dir, "packed.json"),
      ],
      {
        NPM_RECOVERY_REGISTRY: registry.url,
        NPM_RECOVERY_NPM: join(binDir, "npm"),
        NPM_RECOVERY_ARGV_LOG: argvLog,
        NPM_RECOVERY_READBACK_ATTEMPTS: "2",
        NPM_RECOVERY_READBACK_DELAY_MS: "0",
      },
    );
    assert.equal(result.status, 0, result.stderr);
    assert.equal(registry.state.published.at(-1), "@monosecret/cli");
    assert.equal(registry.state.published.includes("@monosecret/skill"), false);
    const argv = readFileSync(argvLog, "utf8");
    assert.equal(argv.includes("--tag"), false, "publish must rely on npm's default latest tag");
    assert.match(argv, /--provenance/);
    assert.match(result.stdout, /publish: 9 published, 1 skipped, 0 failed/);
  } finally {
    await registry.close();
  }
});

test("publish treats a non-zero npm exit whose bytes landed as complete", async () => {
  const fixture = makeFixture();
  const registry = await startRegistry();
  try {
    const binDir = join(fixture.dir, "bin");
    mkdirSync(binDir);
    writeFileSync(
      join(binDir, "npm"),
      `#!/usr/bin/env node
const { readFileSync } = require("node:fs");
const { createHash } = require("node:crypto");
const { gunzipSync } = require("node:zlib");
const fs = require("node:fs");
if (process.env.NPM_RECOVERY_ARGV_LOG) fs.appendFileSync(process.env.NPM_RECOVERY_ARGV_LOG, process.argv.slice(2).join(" ") + String.fromCharCode(10));
const payload = JSON.parse(gunzipSync(readFileSync(process.argv[3])).toString("utf8"));
const integrity = "sha512-" + createHash("sha512").update(readFileSync(process.argv[3])).digest("base64");
fetch(process.env.NPM_RECOVERY_REGISTRY + "/__publish", {
  method: "POST",
  body: JSON.stringify({ name: payload.name, version: payload.version, integrity }),
}).then(() => process.exit(1));
`,
      { mode: 0o755 },
    );
    for (const item of fixture.packages) {
      const payload = Buffer.from(
        JSON.stringify({ name: item.name, version: fixture.manifest.version }),
      );
      const bytes = gzipSync(payload);
      writeFileSync(item.tarball, bytes);
      item.integrity = sriOf(bytes);
      item.payloadSha256 = sha256Hex(payload);
      item.bytes = bytes.byteLength;
    }
    const manifest = {
      ...fixture.manifest,
      packages: fixture.packages.map((item) => ({ ...item, directory: "npm/fake" })),
    };
    writeFileSync(join(fixture.dir, "manifest.json"), JSON.stringify(manifest));
    writeFileSync(join(fixture.dir, "packed.json"), JSON.stringify(fixture.packages));
    const result = await runHelper(
      [
        "publish",
        "--manifest",
        join(fixture.dir, "manifest.json"),
        "--packed",
        join(fixture.dir, "packed.json"),
      ],
      {
        NPM_RECOVERY_REGISTRY: registry.url,
        NPM_RECOVERY_NPM: join(binDir, "npm"),
        NPM_RECOVERY_READBACK_ATTEMPTS: "2",
        NPM_RECOVERY_READBACK_DELAY_MS: "0",
      },
    );
    assert.equal(result.status, 0, result.stderr);
    assert.equal(registry.state.published.length, 10);
  } finally {
    await registry.close();
  }
});

test("publish refuses a tarball replaced after packing", async () => {
  const fixture = makeFixture();
  const registry = await startRegistry();
  try {
    // Same length, different bytes: the payload/gzip checks must catch it.
    writeFileSync(fixture.packages[0].tarball, "x".repeat(fixture.packages[0].bytes));
    const result = await runHelper(
      [
        "publish",
        "--manifest",
        join(fixture.dir, "manifest.json"),
        "--packed",
        join(fixture.dir, "packed.json"),
      ],
      {
        NPM_RECOVERY_REGISTRY: registry.url,
        NPM_RECOVERY_READBACK_ATTEMPTS: "1",
        NPM_RECOVERY_READBACK_DELAY_MS: "0",
      },
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /(not a readable gzip stream|changed|no longer matches)/);
    assert.equal(registry.state.published.length, 0);
  } finally {
    await registry.close();
  }
});

test("probe treats malformed or wrong-name metadata as uncertain", async () => {
  const fixture = makeFixture();
  const registry = await startRegistry();
  try {
    registry.state.override.set("@monosecret/skill", {});
    let result = await runHelper(["probe", "--manifest", join(fixture.dir, "manifest.json")], {
      NPM_RECOVERY_REGISTRY: registry.url,
    });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /ERROR @monosecret\/skill/);

    registry.state.override.set("@monosecret/skill", { name: "somebody-else", versions: {} });
    result = await runHelper(["probe", "--manifest", join(fixture.dir, "manifest.json")], {
      NPM_RECOVERY_REGISTRY: registry.url,
    });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /ERROR @monosecret\/skill/);
  } finally {
    await registry.close();
  }
});

test("latest stays false when a newer release exists", async () => {
  const dir = mkdtempSync(join(tmpdir(), "npm-recovery-latest-"));
  const releases = (tags) =>
    tags.map((tagName) => ({ tagName, isDraft: false, isPrerelease: false }));
  writeFileSync(join(dir, "older.json"), JSON.stringify(releases(["v0.5.1", "v0.5.0"])));
  writeFileSync(join(dir, "newer.json"), JSON.stringify(releases(["v0.5.1", "v0.6.0"])));
  const older = await runHelper([
    "latest",
    "--version",
    "0.5.1",
    "--releases",
    join(dir, "older.json"),
  ]);
  const newer = await runHelper([
    "latest",
    "--version",
    "0.5.1",
    "--releases",
    join(dir, "newer.json"),
  ]);
  assert.equal(older.status, 0);
  assert.equal(older.stdout.trim(), "true");
  assert.equal(newer.stdout.trim(), "false");
});
