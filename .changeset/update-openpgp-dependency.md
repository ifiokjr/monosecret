---
"rust:monosecret": fix
---

# Update the OpenPGP dependency

Upgrade `pgp` from 0.20.0 to 0.22.1 to include the fix for
[CVE-2026-152081](https://github.com/advisories/GHSA-4vxg-2w9c-g4c9).

Require `serde_json` 1.0.157 to address RUSTSEC-2026-0649, RUSTSEC-2026-0650
and RUSTSEC-2026-0659. Refresh the locked Serde crates to 1.0.230 to avoid
the yanked 1.0.229 release.
