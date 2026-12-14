# Roadmap

This roadmap separates the permanent MIT Core from future paid products. Dates
are targets, not promises. Security fixes and correctness come before new
features.

## Principles

- The Core stays MIT and local-first.
- No plaintext secret ever reaches an agent context.
- Zero runtime dependencies in the Core.
- Every release keeps the encrypted vault schema readable, or ships a tested
  migration.
- Paid products add team features. They do not remove Core features.

## Core - permanently MIT

### v3.1 Beta - current

- Public Beta `v3.1.0-beta.3` (self-documenting MCP guide & consumer guardrails, multi-secret outbound body & form injection, concurrency/daemon hardening, token hygiene).
- 3-pane Sovereign Obsidian UI and Warm Sovereign Paper theme.
- 13 harness integrations and 8 skill directories.
- `doctor`, `stop`, `audit`, and `--no-browser`.
- MCP annotations and empty `resources/list` / `prompts/list`.
- Marketplace manifests for Glama, Gemini CLI, and Cursor.

### v3.2 - stability

- Beta feedback triage and harness compatibility fixes.
- Clearer diagnostics in `doctor` and the UI.
- More regression tests for origin allowlists, agent scopes, and migrations.
- Documentation pass for every supported harness.
- Optional: publish an npm package for the MCP server, with no runtime
  dependencies, for clients that prefer `npx`.

### v3.3 - reach

- Additional MCP clients as they add marketplace or extension formats.
- Optional signed release artifacts and checksums.
- Accessibility and keyboard-navigation review of the 3-pane UI.
- Performance work on large vaults: lazy rendering and faster search.

### Later Core candidates

- Read-only audit export for compliance reviews.
- Team-friendly but still local project templates.
- Additional credential injection methods that keep plaintext out of agent
  context.

## Paid - future NeuroSync Pro and modular Suite

These are explorations. They are not built, priced, or promised.

- Organization policy: shared project policy, approval flows, and role-based
  access for teams that run many agents.
- Managed distribution: signed installers, fleet configuration, and update
  channels.
- Modular Suite add-ons that reuse the BaseVault trust model for other local
  agent infrastructure.
- Commercial support and security review engagements.

The boundary is simple: anything published in this repository under MIT stays
MIT. Paid work is separate code and separate services.

## How to influence the roadmap

- Report Beta results with the Beta feedback issue form.
- Open a feature request with the problem, not only the solution.
- Join discussions for design questions.
- Sponsor the work through [SPONSORS.md](SPONSORS.md).

## Status legend

- **Current**: in the latest release.
- **Next**: planned for the next minor release.
- **Candidate**: under consideration, no commitment.
- **Exploration**: paid or long-range idea, not scheduled.
