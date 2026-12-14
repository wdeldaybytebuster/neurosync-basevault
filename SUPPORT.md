# Support

## Questions and ideas

Use GitHub Discussions when it is enabled, or open an issue with the question
label. Describe the goal, the harness, and what you already tried. Do not include
secret values.

## Bug reports

Use the **Bug report** issue form. Include:

- Operating system and version
- `node --version`
- Harness name and version
- The exact command or MCP tool call that failed
- The error text, with secrets and tokens removed
- The output of `BaseVault doctor` (redact your username and private paths)

## Beta feedback and harness compatibility

Use the **Beta Tester & Harness Compatibility** issue form. It asks for the same
details and marks the report with `beta-feedback`.

## Security issues

Do not open a public issue, discussion, or pull request.

Follow [SECURITY.md](SECURITY.md) and use GitHub private reporting:

<https://github.com/wdeldaybytebuster/neurosync-basevault/security/advisories/new>

Never send a real vault, passphrase, key code, agent token, or secret value.
Reproduce with a throwaway vault and dummy credentials.

## Documentation

- [README](README.md)
- [Quickstart](docs/QUICKSTART.md)
- [Harness setup](docs/HARNESS-SETUP.md)
- [User manual](docs/USER-MANUAL.md)
- [Security model](docs/SECURITY-MODEL.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)

## What to expect

This is a community Beta maintained by one person. Support is best effort. There
is no SLA. Security reports and reproducible bugs are handled first.

## Before you ask

1. Run `BaseVault doctor`.
2. Run `BaseVault status` and confirm the vault is unlocked.
3. Run `list_secrets` and confirm the exact secret name.
4. Check that the destination origin is allowlisted for that secret.
5. Search existing issues and discussions.
