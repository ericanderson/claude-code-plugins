#!/usr/bin/env bash
# SessionStart hook: tell the user when redaction is off.
#
# redact-tool-output.sh fails open: without gitleaks or jq it lets tool output
# through untouched. This prints a systemMessage so that isn't silent.

set -uo pipefail

missing=()
command -v gitleaks >/dev/null 2>&1 || missing+=(gitleaks)
command -v jq >/dev/null 2>&1 || missing+=(jq)

[[ ${#missing[@]} -eq 0 ]] && exit 0

# Built with printf rather than jq, since jq may be the thing that's missing.
# The message contains no characters that need JSON escaping.
printf '{"systemMessage": "gitleaks-redact: %s not found, so tool output is NOT being redacted. Install it (for example: brew install %s)."}\n' \
  "${missing[*]}" "${missing[*]}"
exit 0
