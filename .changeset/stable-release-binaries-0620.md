---
"rust:monosecret": patch
---

# Harden release binaries against RUSTSEC-2026-0620

Release jobs now force `RUSTUP_TOOLCHAIN=stable`, assert that the active and cross-sysroot `rustc` are stable, and refuse to upload unless every `curve25519-dalek` build-script output carries a backend cfg with no `cargo:rustc-cfg=nightly` and no AVX-512 cfg. The CLI archives and C ABI payloads are staged first and only the verified roster is uploaded.

This is a **binary distribution mitigation**, not a dependency repair. The published release archives and npm platform packages for x86-64 no longer take the affected backend, but source consumers of the crates still resolve `curve25519-dalek` 4.1.3 through `age` 0.12 and `pgp` 0.20: no fixed 4.x release exists (4.2.0 remains in the affected range), and the fixed 5.1.0 needs `ed25519-dalek` 3 / `x25519-dalek` 3 with upstream `age` and `pgp` releases that require `^5`. Source-consumer exposure is tracked in https://github.com/ifiokjr/monosecret/issues/123.
