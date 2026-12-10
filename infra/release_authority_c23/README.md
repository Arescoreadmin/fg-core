# Release authority providers — Terraform specification (C2.3A)

**Specification only. Never applied.** FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3A
(FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001, D-4 Stage C2.3 amendment).

- Replay register: DynamoDB table in a **register account**, used by
  `api/release_register_dynamodb.py`.
- Independent recovery anchor: S3 bucket with Versioning and Object Lock in a
  separate **anchor account**, used by `api/release_anchor_s3.py`.
- One writer role per account, assumable only by the dedicated migrator
  principal (never the API runtime). Writers cannot update, delete, restore,
  bypass retention or change configuration.
- Budgets: notification only, at a planning ceiling. AWS Budgets does not cap
  spending.

There is no backend and no state. Provisioning, `terraform init` against real
accounts, `plan`, `apply`, retention activation and real-service testing are
Stage **C2.3C** and need a separate founder authorization
(`provisioning_authorization`). COMPLIANCE retention is irreversible and needs
its own approval (`compliance_mode_authorization`).

Design, trust assumptions, administrative separation and the cost model:
`docs/security/FG_PRODUCTION_RELEASE_AUTHORITY_001C2_3A.md`.
Static safety checks: `tests/test_release_authority_c23_terraform_spec.py`.
