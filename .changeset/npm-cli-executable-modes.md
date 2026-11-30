---
"@monosecret/cli": fix
"@monosecret/cli-darwin-arm64": fix
"@monosecret/cli-darwin-x64": fix
"@monosecret/cli-linux-arm64-gnu": fix
"@monosecret/cli-linux-arm64-musl": fix
"@monosecret/cli-linux-x64-gnu": fix
"@monosecret/cli-linux-x64-musl": fix
---

# Ship executable npm CLI binaries

The 0.5.x platform tarballs stored `bin/monosecret` as mode 0644, so
`@monosecret/cli` found the native binary and then failed with
`spawnSync ... EACCES` on macOS and Linux. pnpm packs every member as 0644
unless the publish manifest names it in `bin` or
`publishConfig.executableFiles`; the chmod in `build-packages.js` only reached
the staging copy that npm's older packer preserved.

Declare `bin/monosecret` in `publishConfig.executableFiles` for every Unix
platform package, and pack each one in CI to check the archive mode and run the
extracted CLI.
