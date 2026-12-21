# caik: Keys

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

`caik` is the Keys piece of the `cai` family: credential references,
certificates and their rotation metadata. Tools ask for a bucket (kind
and tier), never a model, and `caik` answers with a reference — the name
of an environment variable or a file — never with a secret value.

## The rule

`caik` never stores, prints or routes key material. No file in this
repository holds a real key, token or certificate secret. A credential
is referenced by name only; the value stays in the environment or in a
file outside the repository, and a harness card names an environment
variable (`secret_env`), never a value.

## Key reference format

A registry is a TOML file containing `[[keys]]` entries. Each entry is a
typed, secret-free reference: it names where a secret lives and how it
rotates. It never holds key material, and `caik` rejects values that
look like secret material (without echoing them).

```toml
[[keys]]
id = "openai-main"
kind = "api-key"

[keys.holder]
env = { name = "EXAMPLE_API_KEY" }

[keys.rotation]
interval_days = 90
last_rotated = "2026-01-15"
warn_before_days = 14
```

Fields:

- `id` (required): lowercase identifier matching `[a-z0-9][a-z0-9-]*`.
  Must be unique within the registry.
- `kind` (required): one of `api-key`, `oauth-token`, `certificate`,
  `ssh-key`.
- `holder` (required): exactly one location form (see below).
- `rotation` (optional): rotation metadata (see below). Unknown fields
  are rejected (`deny_unknown_fields`).

### Holder forms

Exactly one of:

| Form | TOML | Meaning |
|---|---|---|
| Environment variable | `[keys.holder]` / `env = { name = "EXAMPLE_API_KEY" }` | The secret is read from the named environment variable. Name must match `[A-Z][A-Z0-9_]*`. |
| sops path | `[keys.holder]` / `sops_path = { path = "secrets/deploy-cert.yaml" }` | A relative path inside a sops-managed secrets tree. |
| File path | `[keys.holder]` / `file = { path = "keys/builder/id_ed25519" }` | A relative path to a file holding the secret (expected mode `0600`). |

Path rules for `sops_path` and `file`: relative only (no leading `/`, no
`..` component, no backslash). Empty names/paths are rejected. Holder
path values are not printed by subcommands (only the key id is named in
errors).

### Rotation defaults

`rotation` may be omitted. Defaults when fields are omitted:

- `interval_days = 90`
- `warn_before_days = 14`
- `last_rotated` absent (meaning never rotated)

Validation: `interval_days` must not be `0`; `warn_before_days` must be
less than or equal to `interval_days`; `last_rotated`, when present,
must be a strict `YYYY-MM-DD` calendar date (invalid month/day and
non-leap Feb 29 are rejected).

## CLI

```sh
caik --version
caik check <file.toml> [--json]
caik due <file.toml> [--today YYYY-MM-DD] [--json]
```

`caik check` loads a registry, validates every reference, and reports a
count. It never prints secret values or holder path values.

Exit codes (one contract shared by `check` and `due`):

| Code | Meaning |
|---|---|
| `0` | Success (`check`: valid registry; `due`: all keys fresh). |
| `1` | Validation/data failure (invalid registry contents, unreadable registry, or other data error), or `due` found at least one key due soon, overdue, or never rotated. |
| `2` | Usage failure (missing file argument, unknown subcommand/option shape, unexpected argument, missing/invalid `--today` value). |

Errors are structured as `error: <kind>: <subject>` on stderr (kind and
id/subject only; no offending value is echoed).

## Rotation reporting

Report rotation status from declared registry metadata alone:

```sh
caik due keys.toml
caik due keys.toml --today 2026-05-01
caik due keys.toml --today 2026-05-01 --json
```

- **Metadata only:** `caik due` performs pure civil-date arithmetic over
  `last_rotated`, `interval_days`, and `warn_before_days`. No rotation is
  performed, no secret store is accessed, and output contains key ids and
  day counts only — never holder paths or values.
- **Reproducible checks:** pass `--today YYYY-MM-DD` (or `--today=YYYY-MM-DD`)
  to pin the reference date. When omitted, the current UTC system date is
  used.
- **Output:** non-fresh keys are listed sorted by id (`<id> overdue by Nd`,
  `<id> due in Nd`, `<id> never rotated`), followed by `ok: N fresh`; fresh
  keys appear only in the count. `--json` emits
  `{"today":"YYYY-MM-DD","due":[...],"overdue":[...],"never_rotated":[...],"fresh":N}`
  derived from the same report type.
- **Exit codes:** follows the shared exit-code contract table above
  (`0` when all keys are fresh; `1` when any key needs attention or on
  registry/data errors; `2` on usage errors including missing or invalid
  `--today`).

## Not here

| Item | Where it belongs |
|---|---|
| Key material | The environment or a file outside this repository |
| Deployment settings | the server repository, `configs/ai.nix` |
| Building on deploy | Never: `nixai` deploys the published release and never compiles |

Settings stay in infra `configs/ai.nix`; `nixai` deploys the published
release and never compiles.

## Build and check

```sh
cargo fmt --all -- --check
cargo test --locked --all-targets
cargo clippy --all-targets --locked -- -D warnings
```

The static release binary is built by `.ci/caik-release-build.sh`
(declared in `.ci/release.toml`); see `SECURITY.md` for the reporting
channel.

## Licence

LGPL-3.0-only WITH LGPL-3.0-linking-exception. See `LICENSE` and
`LICENSES/`.
