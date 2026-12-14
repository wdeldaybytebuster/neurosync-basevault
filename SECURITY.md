# Security policy

## Supported versions

Security fixes are applied to the latest release on the default branch. There is
no long-term support branch.

| Version | Supported |
| --- | --- |
| 3.1.x | Yes |
| < 3.1 | No |

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a vulnerability.**

Use GitHub's private reporting:

1. Go to <https://github.com/wdeldaybytebuster/neurosync-basevault/security/advisories/new>.
2. Describe the issue, impact, and reproduction steps.
3. Include the version, OS, Node.js version, and relevant configuration with
   secrets removed.

If private advisories are unavailable, open a minimal public issue asking for a
private contact channel; do not include exploit details.

**Never send a real vault, passphrase, key code, agent token, or secret value.**
Reproduce with a throwaway vault and dummy credentials.

## What to include

- Affected component: daemon, web UI, MCP server, CLI, installer, or `connect`.
- Preconditions and attacker model (local user, browser origin, malicious MCP
  client, compromised destination, etc.).
- Minimal reproduction or proof of concept using dummy data.
- Observed vs expected behavior.
- Whether the issue exposes plaintext, bypasses an allowlist or project scope,
  escapes the loopback boundary, or writes a file with unsafe permissions.

## Scope

In scope:

- Cryptographic design and implementation in `src/`
- Authentication and authorization for the UI, MCP capability token, and agent
  tokens
- Origin allowlists, SSRF defenses, DNS rebinding, and outbound vetting
- Browser security: Host/Origin checks, CSRF, CSP, cookie flags
- File permissions, atomic writes, backup/restore, and migration
- `Secrets connect` config merges and token handling
- Installer staging, swap, and link behavior

Out of scope:

- Attacks that require root, malware, or a compromised user account
- A destination service logging or misusing a credential you allowed
- Clipboard managers retaining copied values
- Metadata privacy (names and origins are intentionally plaintext)
- Weak passphrases or a key code stored next to the vault
- Denial of service against your own local machine by your own account
- Vulnerabilities in Node.js, the browser, or git themselves

## Our process

- We aim to acknowledge within 3 business days and to provide a remediation
  plan or timeline within 10 business days.
- We will credit reporters in the advisory unless you ask to remain anonymous.
- Please give us a reasonable window to ship a fix before public disclosure; we
  aim for 90 days or sooner by mutual agreement.
- We may publish a GitHub Security Advisory and a patched release.

## Safe harbor

We will not pursue legal action for good-faith research that:

- Stays within your own machine and your own vault,
- Avoids privacy violations, data destruction, and service disruption,
- Does not access other users' data or real credentials,
- Gives us reasonable time to fix the issue before disclosure.

## Hardening checklist for users

- Lock the vault when finished; the daemon key has no inactivity timeout.
- Use one agent token per agent and only the projects it needs.
- Allowlist exact origins per secret; avoid provider-wide entries.
- Keep backups and unlock credentials separate.
- Rotate the master key and revoke tokens after any suspected exposure.
- Run the latest release and a supported Node.js version.
