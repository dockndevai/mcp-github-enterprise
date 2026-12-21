# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses semver.

## [0.2.1] - 2026-11-30

### Maintenance
- Weekly dependency/security maintenance: bumped `@types/node` 26.6.6 -> 26.6.11 and `vitest` 5.1.0 -> 5.1.2 (in-range patch/minor). This absorbs Dependabot PR #6 (`vitest` 5.1.0 -> 5.1.1), which auto-closes.
- `npm audit` (prod and full) reported 0 vulnerabilities before and after; no fixes were needed.
- GitHub Actions workflows already pin `actions/checkout`/`actions/setup-node` at `v7`; no change needed.
- Security: fixed 1 critical advisory in the transitive `cross-spawn` dependency via `npm audit fix` (`cross-spawn` 7.0.6 -> 7.1.2): GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f. `npm audit` is now clean (0 vulnerabilities).
- `npm outdated` reported nothing else in range to bump; no open Dependabot PRs; GitHub Actions pins unchanged (already current).

### Maintenance — 2026-12-14
- Weekly dependency/security maintenance: bumped `@types/node` 26.6.11 -> 26.6.12 and `tsx` 4.23.13 -> 4.23.16 (in-range patch).
- `npm audit` (prod/moderate+ and full/high+) reported 0 vulnerabilities before and after; no fixes needed.
- No open Dependabot PRs; GitHub Actions workflows already pin `actions/checkout`/`actions/setup-node` at `v7` and `codeql-action` at `v4` — no change needed.
- No major-version bumps available in range; nothing left for a human on this pass.

### Maintenance — 2026-12-21
- Weekly dependency/security maintenance: `npm audit --omit=dev --audit-level=moderate` and `npm audit --audit-level=high` both reported 0 vulnerabilities before and after; no fixes needed.
- Bumped `@modelcontextprotocol/sdk` 1.32.2 -> 1.32.3 and `typescript` 7.0.2 -> 7.1.2 (both in-range patch bumps within their existing `^` ranges; lockfile-only, no `package.json` change needed).
- No open Dependabot PRs. GitHub Actions workflows already pin `actions/checkout`/`actions/setup-node` at `v7`, `codeql-action` at `v4`, `gitleaks-action` at `v3` and `action-gh-release` at `v3` — no change needed.
- No new major-version bumps available in range; nothing further left for a human on this pass.

## [0.2.0] - 2026-11-11

### Security
- Strict mode (`*_REQUIRE_HUMAN_APPROVAL`) now refuses an action whose target's version cannot be read (it used to proceed unpinned), and the approval prompt no longer calls reversible changes (moves, config changes) irreversible.
- **Approval prompts are fully reviewable.** Arguments are shown in full up to 16 000 characters (previously cut at 1500, so a padded prefix could hide the tail of a long statement); a longer action is refused instead of approved blind. Secret redaction in prompts matches whole words (`bypass`/`tokenizer` are no longer shown as `[redacted]`).
- laya-guard now receives the secret-redacted arguments (`canonicalArgs`) instead of `JSON.stringify(args)`, so credentials in tool arguments no longer reach the guard prompt, the guard daemon, or its log.
- **Approval no longer fails open on timeout.** The human-approval prompt used the MCP SDK's default
  60 s request timeout, and a timeout fell through to "approved" (the `GHE_ALLOW_DELETE` gate had already
  passed). A prompt nobody answered therefore auto-approved a destructive operation. A timeout is now a
  refusal, and the wait defaults to 5 minutes.
- **Org-wide security writes now need a human.** `update_org_settings` (the same fields `harden_org_settings`
  already prompted for), `create_org_ruleset`, `protect_branch`, `set_actions_permissions` and
  `update_repo_security` ran with no confirmation. They now prompt, show `current → new` per field, pin the
  approval to the state shown (refusing if it changed during the prompt), return before any prompt under
  `GHE_DRY_RUN`, and are refused without a prompt under `GHE_REQUIRE_HUMAN_APPROVAL=true` when the client cannot
  elicit. `create_repository` is prompted only for a `public` or `internal` repository (see below); a private one stays
  unprompted.
- **`create_repository` asks a human before creating a `public` or `internal` repository.** A private repository
  (the default) is still created without a prompt. The prompt shows the repository, visibility and description; it
  returns before prompting under `GHE_DRY_RUN`, and the call is refused under `GHE_REQUIRE_HUMAN_APPROVAL=true` when
  the client cannot elicit.
- `harden_org_settings` now shows `current → new` for every field it writes (like `update_org_settings`), marks
  unchanged ones, and lists `overrides` keys it ignored. The prompt used to show only a field count.
- `set_actions_permissions` sent a body with only `allowed_actions` when that was all the caller gave, but GitHub's
  `PUT /orgs/{org}/actions/permissions` requires `enabled_repositories`. It now fills it from the org's current
  policy (read-modify-write, pinned to the state the prompt showed), and sends `sha_pinning_required` back unchanged
  when GitHub reports it. If the current policy cannot be read and `enabled_repositories` was not given, it refuses
  instead of sending an invalid request.

### Added
- **Approvals are bound to the exact action.** The prompt shows the tool, the full (secret-redacted)
  arguments and a fingerprint; every approval and refusal is written to the audit log as
  `"audit":"approval"` with the fingerprint, resource version and `approvedBy` (`human` / `flag-only`).
  This applies to every confirmation, including the ones laya-guard raises.
- **Approvals are bound to the target's version.** `delete_repository`, `remove_member`, `delete_team`,
  `delete_org_ruleset`, `delete_webhook`, `harden_org_settings`, `set_member_role` (to `admin`) and
  `create_webhook` read a version token before the prompt and again after the human answers, and refuse if it
  changed (see SECURITY.md for what each token covers).
- `GHE_REQUIRE_HUMAN_APPROVAL=true` — refuse destructive / high-impact ops when the client cannot elicit.
- `delete_repository` asks the human to type the repository's `org/repo`.

### Fixed
- `protect_branch` read `requiredStatusChecks`, which was not in its input schema (so the SDK dropped it
  before the handler ran); only `requireStatusChecks` worked. Both spellings are now in the schema and are merged
  if given together.
- The server advertised version `0.1.0` over MCP while the package was `0.1.1`. It now reads its version
  from `package.json` at runtime, and a test fails if the advertised version, `package.json`, `server.json`
  or `package-lock.json` diverge.

Tracking issue: https://github.com/dockndevai/mcp-core/issues/1

## [0.1.1] - 2026-11-06

### Changed
- Republish to escape an npm staging-limbo on the `0.1.0` upload (npm reported
  success but committed only a `0.0.0-stage` placeholder, so the version never
  became installable or registrable). No code changes from `0.1.0`.

## [0.1.0] - 2026-11-06

### Added
- Initial release. MCP stdio server for GitHub Enterprise (Cloud & Server).
- Safe-by-default governance: access modes (read-only → read-write → admin),
  org allowlist, protected orgs, delete gating, typed confirmation, dry-run,
  JSON audit log, optional laya-guard AI risk gate.
- **38 tools** across read / write / admin:
  - Discovery & audit: `whoami`, `get_rate_limit`, `list_organizations`,
    `get_organization`, `list_members`, `list_teams`, `list_security_managers`,
    `list_repositories`, `get_repository`, `get_branch_protection`,
    `list_org_rulesets`, `list_webhooks`, `get_audit_log`.
  - Security posture: `assess_org_posture` (scores an org against the baseline),
    `recommend_enterprise_setup` (staged secure-setup template), security-alert
    listings (secret-scanning values redacted, Dependabot, code-scanning).
  - Actions / CI: `get_actions_permissions`, `list_self_hosted_runners`,
    `list_runner_groups`, `get_actions_cache_usage`, `list_workflows`.
  - Hardening & management (write): `harden_org_settings`, `update_org_settings`,
    `set_actions_permissions`, `create_team`, `set_member_role`,
    `create_org_ruleset`, `protect_branch`, `update_repo_security`,
    `create_webhook`.
  - Admin: `create_repository`, and gated destructive `delete_repository`,
    `remove_member`, `delete_team`, `delete_org_ruleset`, `delete_webhook`.
- Secret redaction for webhook configs and secret-scanning alerts.
- REST client with keyset auto-pagination (Link header) and rate-limit surfacing.
- Bundled skills: `github-enterprise-admin` (setup template + guardrails) and
  `github-actions-optimization` (pipeline optimization, caching, runners on
  Kubernetes via actions-runner-controller).
