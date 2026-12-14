## What changed

<!-- One or two sentences. Link the issue with "Fixes #123" when there is one. -->

## Why

<!-- The problem this solves. Include the user impact. -->

## How I verified it

<!-- Exact commands and the result. Do not paste secrets or tokens. -->

- [ ] `node --test`
- [ ] `node --check` on changed `.mjs` / `.js` files
- [ ] `bash -n install.sh`
- [ ] Manual check of the changed behavior

## Checklist

- [ ] No runtime dependencies added; Node.js built-ins only
- [ ] Version remains `3.1.0` and encrypted vault schema remains `v2` (unless this is a release PR)
- [ ] No secret values, agent tokens, passphrases, key codes, personal paths, usernames, or emails
- [ ] Tests added or updated for the change
- [ ] Documentation updated when behavior or setup changed
- [ ] UI changes include a screenshot or a clear description, with no real secrets visible

## Security

<!-- Does this touch crypto, authorization, origin allowlists, outbound requests, file writes, or token handling? -->
<!-- If yes, describe the risk and the tests that cover it. Report vulnerabilities privately per SECURITY.md. -->

- [ ] This pull request does not disclose a security vulnerability in public
