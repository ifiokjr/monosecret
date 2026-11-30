import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { packageNameToDirName, platforms } from "../../scripts/npm/build-packages.js";

for (const { packageName, binaryName } of platforms.filter((platform) => platform.os !== "win32")) {
  test(`packed ${packageName} executable runs`, { skip: process.platform === "win32" }, (t) => {
    const dir = mkdtempSync(join(tmpdir(), "monosecret-pack-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const manifest = new URL(
      `../../npm/${packageNameToDirName(packageName)}/package.json`,
      import.meta.url,
    );
    copyFileSync(manifest, join(dir, "package.json"));
    mkdirSync(join(dir, "bin"));
    // pnpm chooses the archive mode independently of this staged executable's mode.
    writeFileSync(join(dir, "bin", binaryName), "#!/bin/sh\necho packed-cli\n", { mode: 0o755 });

    execFileSync("pnpm", ["pack"], { cwd: dir });
    const archives = readdirSync(dir).filter((file) => file.endsWith(".tgz"));
    assert.equal(archives.length, 1);
    execFileSync("tar", ["-xzf", archives[0]], { cwd: dir });
    const output = execFileSync(join(dir, "package", "bin", binaryName), { encoding: "utf8" });
    assert.equal(output.trim(), "packed-cli");
  });
}
