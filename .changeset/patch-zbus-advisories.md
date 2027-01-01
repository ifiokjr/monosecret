---
"rust:monosecret": fix
---

# Patch zbus advisories in the keyring backend

Upgrade `zbus` to 5.19.3 and `zvariant` to 5.15.3 so the Secret Service
keyring backend no longer ships the deadlock, panic, and denial-of-service
issues reported in RUSTSEC-2026-0724, RUSTSEC-2026-0740, RUSTSEC-2026-0741,
and RUSTSEC-2026-0752.
