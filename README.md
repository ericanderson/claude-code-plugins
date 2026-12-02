# EA's Claude Plugins

Claude Code plugin marketplace and plugin host.

## Usage

Add this marketplace:

```bash
/plugin marketplace add ericanderson/claude-code-plugins
```

Install a plugin:

```bash
/plugin install <plugin-name>@ea-cc
```

## Plugins

- **cleanroom** — Launch isolated background agents for unbiased codebase analysis
- **git** — Detects GitHub vs Forgejo from the repo origin and steers Claude to the right CLI (`gh` vs `fj`). Ships the `forgejo-issue` and `forgejo-pr` skills, a `forgejo-api.sh` REST helper for things `fj` can't do (milestones), and a `PreToolUse` hook that blocks wrong-CLI calls before they hit the network.
- **gitleaks-redact** — Stops secrets from leaking into Claude Code by accident, such as a token in `cat .env`, a log file or a command's output. A `PostToolUse` hook scans every tool result with [gitleaks](https://github.com/gitleaks/gitleaks) and replaces each detected secret with `[REDACTED:<rule-id>]` before Claude sees it. It works for any tool, MCP tools included, because it keeps the result's structure and only rewrites the text inside it. If a secret can't be replaced in place, the result is withheld instead: every string becomes a notice, except short fixed-value fields such as `type`, which the tool's output shape needs. It's a safety net for mistakes, not a security boundary: anyone who wants a secret in Claude's context can still get it there.

  Needs `gitleaks` and `jq` on `PATH`. Without them, or when gitleaks errors, it lets output through. A self-test at session start runs the hook on a fake token and warns you when redaction isn't working. Uses `$CLAUDE_PROJECT_DIR/.gitleaks.toml` when present, otherwise gitleaks' usual lookup (`GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML`, defaults). Honours `gitleaks:allow` comments, so a project can silence false positives such as fake tokens in its tests. A custom config should keep `[extend] useDefault = true` unless you mean to replace the default rules. Limits:
  - It controls only what Claude sees. The command still ran, and its original output stays in Claude Code's telemetry and probably in the transcript on disk.
  - **Failed tool calls are not redacted.** A Bash command that exits non-zero goes to `PostToolUseFailure`, and Claude Code lets that event add context but not replace the error text. Claude sees the secret. The hook then tells Claude not to repeat or use it, and tells you so you can rotate it. This is the largest gap.
  - It covers only what gitleaks' rules detect. Secrets encoded in base64 or similar are not decoded, so they aren't caught.
  - gitleaks can miss a secret that falls on its internal read boundary, around 90 KB into a long output with no blank lines.
  - Secrets in JSON object keys aren't scanned, and redaction can edit base64 image data that happens to contain a match.
  - Output that never passes through `PostToolUse` isn't covered: Monitor events, background-task notifications, @-file mentions. Another plugin that rewrites tool output can also undo this one.

  Tests: `bash plugins/gitleaks-redact/tests/redact-tool-output.test.sh`. Its "Known gaps" section pins the limits above, so a test that starts failing there means a gap may have closed.

## Contributing: this is a public repo

Everything here — code, commit messages, PR and issue text — is public. Don't commit private repo or project names, personal hostnames or IPs, local paths, usernames, emails, tokens, or details of other projects. Use placeholders such as `example.org` and `owner/repo` in examples and tests.

Claude Code sessions in this repo get a guard (`.claude/hooks/public-repo-guard.sh`, wired up in `.claude/settings.json`). Before `git commit`, `git push`, or a publishing `gh` command, it scans what would become public: the command, any body/notes/input file it names, added lines and file names (staged and unstaged for a commit; every local commit no remote has, plus tag messages, for a push or `gh pr create`). It checks all of that against a private denylist and blocks on a match; otherwise it adds a public-repo checklist to Claude's context. The denylist is deliberately kept outside the repo — one case-insensitive regex per line in `~/.config/claude/public-repo-denylist` (override with `PUBLIC_REPO_DENYLIST`); an invalid line blocks publishing until fixed. Tests: `bash .claude/hooks/public-repo-guard.test.sh`. `Edit` deny rules in `.claude/settings.json` stop Claude from editing `.claude/hooks/**` and the project settings files, so it can't change or disable the guard; edit those yourself.

## Maintaining

- Each plugin's `.claude-plugin/plugin.json` is the single source for its `description`; `marketplace.json` entries carry only `name` and `source`.
- Plugins deliberately have no `version`, so installs track commits and a merge to `main` reaches users without a version bump (`claude plugin update <name>@ea-cc`). Ignore `claude plugin validate`'s "No version specified" warning.
