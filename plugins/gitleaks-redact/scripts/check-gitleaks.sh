#!/usr/bin/env bash
# SessionStart hook: tell the user when redaction is off.
#
# redact-tool-output.sh fails open: without gitleaks or jq, or when gitleaks
# errors (an old version without `gitleaks stdin`, a broken
# ~/.config/gitleaks-redact/gitleaks.toml), it lets tool output through
# untouched. This checks the tools exist, then runs the redaction hook on a fake
# GitHub token and prints a systemMessage if it didn't come back redacted.

set -uo pipefail

missing=()
command -v gitleaks >/dev/null 2>&1 || missing+=(gitleaks)
command -v jq >/dev/null 2>&1 || missing+=(jq)

if [[ ${#missing[@]} -gt 0 ]]; then
  # Built with printf rather than jq, since jq may be the thing that's missing.
  # The message contains no characters that need JSON escaping.
  printf '{"systemMessage": "gitleaks-redact: %s not found, so tool output is NOT being redacted. Install it (for example: brew install %s)."}\n' \
    "${missing[*]}" "${missing[*]}"
  exit 0
fi

# Self-test. The token is assembled at runtime so no literal token sits in the
# repo for secret scanners to flag.
token="ghp_""0sElFtEsT0sElFtEsT0sElFtEsT0sElFtEsT"
out="$(jq -n --arg o "token=$token" \
    '{hook_event_name: "PostToolUse", tool_name: "Bash", tool_input: {},
      tool_response: {stdout: $o, stderr: "", interrupted: false, isImage: false}}' \
  | "$(dirname "$0")/redact-tool-output.sh" 2>/dev/null)"

if printf '%s' "$out" | jq -e '.hookSpecificOutput.updatedToolOutput.stdout | test("^token=\\[REDACTED:")' >/dev/null 2>&1; then
  exit 0
fi

version="$(gitleaks version 2>/dev/null | head -n 1)"
jq -cn --arg v "${version:-unknown}" '{systemMessage:
  "gitleaks-redact: self-test failed (a test GitHub token was not redacted), so tool output is probably NOT being redacted. Check that gitleaks \($v) supports `gitleaks stdin`, and that ~/.config/gitleaks-redact/gitleaks.toml, if you have one, is valid and keeps the default rules."}'
exit 0
