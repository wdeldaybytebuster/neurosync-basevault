# Contributing — NeuroSync BaseVault

Thanks for helping improve NeuroSync BaseVault (`BaseVault` / `Secrets`). The project is deliberately small: Node.js
24, zero runtime dependencies, no build step, and no network access in tests.

## Before you start

- Read [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). Changes that touch
  crypto, authorization, origin checks, outbound requests, or file writes need
  extra care and tests.
- For a security issue, follow [SECURITY.md](SECURITY.md) instead of opening a
  public issue or pull request.
- For a behavior change, open an issue first so the approach can be agreed on.

## Development setup

```bash
git clone https://github.com/wdeldaybytebuster/neurosync-basevault.git
cd neurosync-basevault
node --version        # 24 or newer
node --test
```

There is nothing to install: no `npm install`, no lockfile, no native build.
Run the CLI directly from the checkout:

```bash
node bin/secrets.mjs --help
node bin/secrets.mjs connect --list
```

The installer is only needed to test the installed layout:

```bash
bash -n install.sh
```

To debug the daemon directly from a checkout, run:

```bash
npm start   # node src/daemon-main.mjs
```

Unlike `BaseVault`, this starts the daemon in the foreground in the current
terminal and does not open a browser. Stop it with `Ctrl+C`.

## Making changes

- Keep the runtime dependency-free. Use `node:` built-ins.
- Follow the existing style: ES modules, two-space indent, single quotes,
  semicolons, explicit error handling.
- Keep secret handling out of logs, errors, URLs, argv, and test output.
- New behavior needs a test. Bug fixes need a regression test that fails before
  the fix.
- Tests must use temporary directories (`fs.mkdtemp`) and must never read or
  write the live state directory or `$HOME` backups.
- Do not add personal paths, usernames, machine names, emails, or tokens to code,
  docs, fixtures, or examples. Use `$HOME`, `/home/you/...`, `acme-api`,
  `acme_cloudflare_token`, and `your-org/example-repo`.
- No `git init`, no vendored dependencies, no generated lockfiles.

## Verification

Run all of these before opening a pull request:

```bash
node --test
node --check bin/secrets.mjs
node --check src/*.mjs
node --check public/*.js
bash -n install.sh
```

The CI workflow runs `node --test` and `bash -n install.sh` on the Node version
in `.nvmrc`.

## Pull requests

- Describe the problem, the change, and how you verified it.
- Call out security-relevant behavior: authorization, crypto, origins, outbound
  requests, filesystem writes, or token handling.
- Keep unrelated refactors out of the same pull request.
- Update docs when user-visible behavior changes: `README.md`, `docs/`, the
  skill in `skills/secrets-vault/`, and `docs/HARNESS-SETUP.md` for new clients.
- By contributing you agree your work is licensed under the MIT License.

## Adding a harness

`Secrets connect` lives in `src/connect.mjs`. To add a client:

1. Add an entry to `HARNESSES` with its scopes and format.
2. Add path resolution to `defaultConfigPath`.
3. Build the correct entry shape in `buildMcpEntry`; add TOML handling if needed.
4. Add the label to `CONNECT_HARNESSES` in `public/lib.js` so the token dialog
   lists it.
5. Add tests in `test/cli.test.mjs` for merge preservation, `0600` mode, token
   secrecy, and idempotence.
6. Document it in `docs/HARNESS-SETUP.md` and
   `skills/secrets-vault/references/HARNESS_CONFIGS.md`.

## Code of conduct

Be respectful and specific. Critique code and ideas, not people. Harassment,
doxxing, and publishing another person's credentials are not tolerated.
