---
"rust:monosecret": feat
"@monosecret/skill": fix
---

# Add Cargo, AWS, and Terraform credential helpers

Port the upstream SecretSpec credential helpers so Cargo registries, AWS
profiles, and Terraform CLI hosts can read tokens from the user default
provider. `monosecret cargo`, `monosecret aws`, and `monosecret terraform`
register the helpers and keep stored credentials separate from configuration
changes.
