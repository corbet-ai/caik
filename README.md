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
