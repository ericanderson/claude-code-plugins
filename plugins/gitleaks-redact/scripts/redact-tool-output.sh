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
# it reported but that isn't literally in the text), every string is withheld
# instead.
#
# Also registered for PostToolUseFailure. That event can't replace the error
# text Claude sees (it accepts only additionalContext), so on a finding it
# warns Claude not to reuse the secret and tells the user to consider rotating
# it.
#
# Fails open: without jq or gitleaks, or if the first gitleaks run errors, the
# output passes through untouched. check-gitleaks.sh warns at session start
# when a tool is missing.
#
# Config: $CLAUDE_PROJECT_DIR/.gitleaks.toml is used when present; otherwise
# gitleaks' own lookup (GITLEAKS_CONFIG, GITLEAKS_CONFIG_TOML, defaults).
#
# Tests: bash plugins/gitleaks-redact/tests/redact-tool-output.test.sh

set -euo pipefail

command -v jq >/dev/null 2>&1 || exit 0
command -v gitleaks >/dev/null 2>&1 || exit 0

input="$(cat)"

# Decode depth 0 so every reported secret appears literally in the text and can
# be replaced. A secret gitleaks found by decoding base64 would not.
gitleaks_args=(stdin --no-banner --log-level error --report-format json
  --report-path - --exit-code 0 --max-decode-depth 0)
if [[ -n "${CLAUDE_PROJECT_DIR:-}" && -f "$CLAUDE_PROJECT_DIR/.gitleaks.toml" ]]; then
  gitleaks_args+=(--config "$CLAUDE_PROJECT_DIR/.gitleaks.toml")
fi

# scan: gitleaks findings for the text on stdin, as a JSON array. Fails if
# gitleaks errors or prints something other than an array.
scan() {
  local out
  out="$(gitleaks "${gitleaks_args[@]}" 2>/dev/null)" || return 1
  printf '%s' "$out" | jq -e 'type == "array"' >/dev/null 2>&1 || return 1
  printf '%s' "$out"
}

strings_filter='[.. | strings] | join("\n")'

event="$(printf '%s' "$input" | jq -r '.hook_event_name // "PostToolUse"')"

# A failed call's text is in .error, not .tool_response.
source_field=.tool_response
[[ "$event" == PostToolUseFailure ]] && source_field=.error

findings="$(printf '%s' "$input" | jq -r "$source_field | $strings_filter" 2>/dev/null | scan)" || exit 0
count="$(printf '%s' "$findings" | jq 'length')"
[[ "$count" -gt 0 ]] || exit 0
rules="$(printf '%s' "$findings" | jq -r '[.[].RuleID // "secret"] | unique | join(", ")')"

# PostToolUseFailure accepts only additionalContext, so Claude has already
# seen the error text unredacted. The best this hook can do is tell Claude not
# to reuse the secret, and tell the user so they can rotate it.
if [[ "$event" == PostToolUseFailure ]]; then
  tool="$(printf '%s' "$input" | jq -r '.tool_name // "tool"')"
  jq -cn --arg rules "$rules" --arg n "$count" --arg tool "$tool" '{
    systemMessage: "gitleaks-redact: a failed \($tool) call printed \($n) secret(s) (rules: \($rules)). Claude Code does not let hooks redact failed tool output, so Claude saw it. Consider rotating it.",
    hookSpecificOutput: {
      hookEventName: "PostToolUseFailure",
      additionalContext: "gitleaks-redact: this failed tool output contains \($n) secret(s) (rules: \($rules)) that could not be redacted. Do not repeat, copy, store or use them; refer to them by rule name only."
    } }'
  exit 0
fi

# Literal text to replace, longest first so a shorter secret can't split a
# longer one. jq's `//` only skips null/false, so test for "" explicitly.
secrets="$(printf '%s' "$findings" | jq -c '
  [ .[]
    | { secret: (if (.Secret // "") != "" then .Secret else (.Match // "") end),
        rule: (.RuleID // "secret") }
    | select(.secret != "") ]
  | unique_by(.secret)
  | sort_by(-(.secret | length))')"

# split/join replaces literal text; gsub would read the secret as a regex.
result="$(printf '%s' "$input" | jq -c --argjson s "$secrets" --arg ev "$event" '
  { hookSpecificOutput: {
      hookEventName: $ev,
      updatedToolOutput: (.tool_response | walk(
        if type == "string"
        then reduce $s[] as $f (.; split($f.secret) | join("[REDACTED:\($f.rule)]"))
        else . end)) } }')"

context="gitleaks-redact replaced $count secret(s) (rules: $rules) in this tool output with [REDACTED:<rule>]. The files and command output themselves are unchanged."

# Safety net: if anything is still detected, or the rescan fails, withhold
# every string rather than pass a secret through.
recheck="$(printf '%s' "$result" | jq -r ".hookSpecificOutput.updatedToolOutput | $strings_filter" | scan)" || recheck=error
if [[ "$recheck" == error ]] || [[ "$(printf '%s' "$recheck" | jq 'length')" -gt 0 ]]; then
  notice="[output withheld by gitleaks-redact: $count secret(s) detected that could not be redacted]"
  result="$(printf '%s' "$result" | jq -c --arg m "$notice" '
    .hookSpecificOutput.updatedToolOutput |= walk(if type == "string" then $m else . end)')"
  context="gitleaks-redact withheld this tool output: gitleaks detected $count secret(s) (rules: $rules) that it could not redact in place. The files and command output themselves are unchanged."
fi

printf '%s' "$result" | jq -c --arg ctx "$context" '.hookSpecificOutput.additionalContext = $ctx'
