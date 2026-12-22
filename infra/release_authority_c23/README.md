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

## C2.3C credential and identity binding

Each provider reads its own named AWS profile (`register_aws_profile`,
`anchor_aws_profile`; both required, not `default`, must differ), so one
ambient credential set cannot serve both accounts. Before planning, unset
`AWS_PROFILE`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
`AWS_SESSION_TOKEN` so environment credentials cannot override the profiles.

Each provider must run as a session of its authorized operator role
(`register_operator_role_name`, `anchor_operator_role_name`) in its own
account. `aws_caller_identity` postconditions fail the plan otherwise: other
roles (including administrator roles), IAM users, root and swapped identities
are refused. `allowed_account_ids` and the account-separation preconditions
still apply. Role and account are compared literally after a fixed
structural ARN match, so characters such as `.` or `+` in a role name never
widen it. Do not use `-target` for a C2.3C plan: targeted plans can skip the
identity data sources, leaving only `allowed_account_ids`.

This binds the **session identity only**. An assumed-role ARN does not prove
how the upstream credentials that assumed the role were issued; that stays a
custody control (founder-issued temporary STS, no permanent keys).

Offline regression tests (mock providers, plan only, no credentials):
`terraform init -backend=false && terraform test` in this directory.
