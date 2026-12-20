---
"rust:monosecret": feat
"@monosecret/skill": fix
"@monosecret/client": fix
---

# Sync upstream SecretSpec fixes and SDK features

- Sanitize dotenv diagnostics, conceal 1Password values, and harden secret-file access on Windows.
- Preserve provider deletion diagnostics and keep signal handling alive through shutdown.
- Add read-only inline resolution, declaration introspection, and nested Vault field extraction.
