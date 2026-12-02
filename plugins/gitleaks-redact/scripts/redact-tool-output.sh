#!/usr/bin/env bash
# PostToolUse hook: replace secrets that gitleaks finds in a tool's output with
# [REDACTED:<rule-id>] before Claude sees it.
#
# Reads the hook JSON on stdin. Collects every string in .tool_response, scans
# them with `gitleaks stdin`, and on a finding prints
# hookSpecificOutput.updatedToolOutput: the same structure with each secret
# replaced inside every string. Keeping the structure is what makes the
# replacement valid for any tool. Claude Code ignores an updatedToolOutput that
# doesn't match the tool's output shape and passes the original through.
#
# After replacing, it scans again. If gitleaks still finds anything (a secret
# split across strings, or one that isn't literally in the text), or anything
# fails once a secret has been found, it withholds the output instead: every
# string becomes a notice, except empty strings and short lowercase words such
# as "text" or "create". Those are the fixed-value fields (type, mode) that the
# tool's output shape requires, so keeping them keeps the replacement valid.
#
# Also registered for PostToolUseFailure. That event can't replace the error
# text Claude sees (it accepts only additionalContext), so on a finding it
# warns Claude not to reuse the secret and tells the user to consider rotating
# it.
#
# Nothing in the project can change detection. gitleaks runs from an empty
# directory with GITLEAKS_CONFIG and GITLEAKS_CONFIG_TOML unset (a project's
# Claude settings can set environment variables), its ignore file pointed at
# that empty directory, and `gitleaks:allow` comments ignored (attacker text can
# share a line with a secret). The only config it loads is the user's own,
# ~/.config/gitleaks-redact/gitleaks.toml, when that exists.
#
# Fails open: without jq or gitleaks, or if the first gitleaks run errors, the
# output passes through untouched. check-gitleaks.sh runs a self-test at
# session start and warns when redaction isn't working.
#
# Tests: bash plugins/gitleaks-redact/tests/redact-tool-output.test.sh

set -euo pipefail

command -v jq >/dev/null 2>&1 || exit 0
command -v gitleaks >/dev/null 2>&1 || exit 0

input="$(cat)"

empty="$(mktemp -d "${TMPDIR:-/tmp}/gitleaks-redact.XXXXXX")" || exit 0
trap 'rmdir "$empty" 2>/dev/null || true' EXIT
unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML

# Decode depth 0 so every reported secret appears literally in the text and can
# be replaced. A secret gitleaks found by decoding base64 would not.
gitleaks_args=(stdin --no-banner --log-level error --report-format json
  --report-path - --exit-code 0 --max-decode-depth 0
  --ignore-gitleaks-allow --gitleaks-ignore-path "$empty")
user_config="${HOME:-}/.config/gitleaks-redact/gitleaks.toml"
if [[ -n "${HOME:-}" && -f "$user_config" ]]; then
  gitleaks_args+=(--config "$user_config")
fi

# scan: gitleaks findings for the text on stdin, as a JSON array. Fails if
# gitleaks errors or prints something other than an array.
#
# The text starts with a newline because gitleaks sniffs the first bytes of
# stdin and silently skips input that looks like a binary file. Without it, a
# Bash stdout starting with "MZ" or "%PDF" would hide every secret after it.
scan() {
  local out
  out="$(cd "$empty" && { printf '\n'; cat; } | gitleaks "${gitleaks_args[@]}" 2>/dev/null)" || return 1
  printf '%s' "$out" | jq -e 'type == "array"' >/dev/null 2>&1 || return 1
  printf '%s' "$out"
}

strings_filter='[.. | strings] | join("\n")'

# Rule IDs can come from a config file and tool names from an MCP server, and
# both go into text Claude treats as trusted. Keep only safe characters.
clean_def='def clean: tostring | gsub("[^A-Za-z0-9._-]"; "_") | .[0:64];'

event="$(printf '%s' "$input" | jq -r '.hook_event_name // "PostToolUse"')"

# A failed call's text is in .error, not .tool_response.
source_field=.tool_response
[[ "$event" == PostToolUseFailure ]] && source_field=.error

findings="$(printf '%s' "$input" | jq -r "$source_field | $strings_filter" 2>/dev/null | scan)" || exit 0
count="$(printf '%s' "$findings" | jq 'length')"
[[ "$count" -gt 0 ]] || exit 0
rules="$(printf '%s' "$findings" | jq -r "$clean_def"'[.[].RuleID // "secret" | clean] | unique | join(", ")')"

# PostToolUseFailure accepts only additionalContext, so Claude has already
# seen the error text unredacted. The best this hook can do is tell Claude not
# to reuse the secret, and tell the user so they can rotate it.
if [[ "$event" == PostToolUseFailure ]]; then
  printf '%s' "$input" | jq -c --arg rules "$rules" --arg n "$count" "$clean_def"'
    (.tool_name // "tool" | clean) as $tool
    | {
        systemMessage: "gitleaks-redact: a failed \($tool) call printed \($n) secret(s) (rules: \($rules)). Claude Code does not let hooks redact failed tool output, so Claude saw it. Consider rotating it.",
        hookSpecificOutput: {
          hookEventName: "PostToolUseFailure",
          additionalContext: "gitleaks-redact: this failed tool output contains \($n) secret(s) (rules: \($rules)) that could not be redacted. Do not repeat, copy, store or use them; refer to them by rule name only."
        } }'
  exit 0
fi

notice="[output withheld by gitleaks-redact: $count secret(s) detected that could not be redacted]"
withheld_context="gitleaks-redact withheld this tool output: gitleaks detected $count secret(s) (rules: $rules) that it could not redact in place. The files and command output themselves are unchanged."

# withhold_filter: replace every string in the value except empty strings and
# short lowercase words, which are the output shape's fixed-value fields.
# shellcheck disable=SC2016  # jq variables, not shell ones
withhold_filter='walk(if type == "string" and (test("^([a-z][a-z_]{0,15})?$") | not) then $m else . end)'

# withhold: print the withheld version of the original output. Used when the
# redacted output still shows a finding, and from the ERR trap, so an
# unexpected failure after a finding doesn't let the original through. The
# trap fires only at top level (no `set -E`): inside a command substitution it
# would print into the variable being assigned instead of to Claude Code.
withhold() {
  printf '%s' "$input" | jq -c --arg m "$notice" --arg ev "$event" --arg ctx "$withheld_context" "
    { hookSpecificOutput: {
        hookEventName: \$ev,
        updatedToolOutput: (.tool_response | $withhold_filter),
        additionalContext: \$ctx } }"
}
trap 'trap - ERR; withhold; exit 0' ERR

# Literal text to replace, longest first so a shorter secret can't split a
# longer one. jq's `//` only skips null/false, so test for "" explicitly.
secrets="$(printf '%s' "$findings" | jq -c "$clean_def"'
  [ .[]
    | { secret: (if (.Secret // "") != "" then .Secret else (.Match // "") end),
        rule: (.RuleID // "secret" | clean) }
    | select(.secret != "") ]
  | unique_by(.secret)
  | sort_by(-(.secret | length))')"

# The list goes in through a file rather than an argument: thousands of
# findings would exceed the argument size limit and make jq fail.
# split/join replaces literal text; gsub would read the secret as a regex.
redacted="$(printf '%s' "$input" | jq -c --slurpfile s <(printf '%s' "$secrets") '
  .tool_response | walk(
    if type == "string"
    then reduce $s[0][] as $f (.; split($f.secret) | join("[REDACTED:\($f.rule)]"))
    else . end)')"

# Safety net: if anything is still detected, or the rescan fails, withhold.
if ! recheck="$(printf '%s' "$redacted" | jq -r "$strings_filter" | scan)" \
  || [[ "$(printf '%s' "$recheck" | jq 'length')" -gt 0 ]]; then
  withhold
  exit 0
fi

printf '%s' "$redacted" | jq -c --arg ev "$event" \
  --arg ctx "gitleaks-redact replaced $count secret(s) (rules: $rules) in this tool output with [REDACTED:<rule>]. The files and command output themselves are unchanged." \
  '{ hookSpecificOutput: { hookEventName: $ev, updatedToolOutput: ., additionalContext: $ctx } }'
