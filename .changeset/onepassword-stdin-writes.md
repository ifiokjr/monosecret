---
"rust:monosecret": fix
---

# Keep 1Password secret values out of command arguments

Monosecret now updates both referenced items and convention-based notes by
passing the full edited item to `op` over stdin. Write errors omit CLI output
that could expose secrets. Edit Login and passkey items in 1Password to avoid
losing passkeys.
