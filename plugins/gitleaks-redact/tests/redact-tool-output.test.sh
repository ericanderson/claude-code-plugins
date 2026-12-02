#!/usr/bin/env bash
# Tests for scripts/redact-tool-output.sh and scripts/check-gitleaks.sh.
# Run: bash plugins/gitleaks-redact/tests/redact-tool-output.test.sh
#
# Needs jq and gitleaks. Fake secrets are assembled at runtime so this file
# holds no literal token for secret scanners to flag.

set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
hook="$root/scripts/redact-tool-output.sh"
check="$root/scripts/check-gitleaks.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/gitleaks-redact-test.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

for tool in jq gitleaks; do
  command -v "$tool" >/dev/null 2>&1 || { echo "SKIP: $tool not installed"; exit 1; }
done

pat="ghp_""1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R"
pat2="ghp_""9Z8y7X6w5V4u3T2s1R0q9P8o7N6m5L4k3J2i"
aws="AKIA""Z7Q3XGHJKLMNPQRS"
key_body="$(printf 'MIIEpAIBAAKCAQEA%064d\n' 0 | tr 0 x)
$(printf 'q%.0s' {1..64})
$(printf 'Z%.0s' {1..64})"
pem="-----BEGIN ""RSA PRIVATE KEY-----
$key_body
-----END ""RSA PRIVATE KEY-----"

pass=0
fail=0
hook_env=()   # extra `env` arguments for the next run calls
out=""
code=0

# run <tool_response JSON>: runs the hook, sets $out and $code.
run() {
  out="$(jq -n --argjson r "$1" \
      '{hook_event_name: "PostToolUse", tool_name: "Bash", tool_input: {}, tool_response: $r}' \
    | env ${hook_env[@]+"${hook_env[@]}"} "$hook" 2>/dev/null)"
  code=$?
}

ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL: %s\n  %s\n  output: %s\n' "$1" "$2" "$out"; }

# expect_passthrough <desc>: exit 0 with no output (Claude sees the original).
expect_passthrough() {
  if [[ "$code" -eq 0 && -z "$out" ]]; then ok; else bad "$1" "want exit 0 and no output, got exit $code"; fi
}

# expect_jq <desc> <filter>: exit 0 and the filter is true of the output.
expect_jq() {
  if [[ "$code" -eq 0 ]] && printf '%s' "$out" | jq -e "$2" >/dev/null 2>&1; then
    ok
  else
    bad "$1" "want exit 0 and: $2 (got exit $code)"
  fi
}

# expect_no_secret <desc> <secret>: the output doesn't contain the secret.
expect_no_secret() {
  if [[ "$out" != *"$2"* ]]; then ok; else bad "$1" "secret still in output"; fi
}

bash_resp() { jq -n --arg o "$1" '{stdout: $o, stderr: "", interrupted: false, isImage: false}'; }

# Bash-shaped response.
run "$(bash_resp "token=$pat
ok line")"
expect_jq 'bash stdout redacted' \
  '.hookSpecificOutput.updatedToolOutput.stdout == "token=[REDACTED:github-pat]\nok line"'
expect_jq 'bash shape kept' \
  '.hookSpecificOutput.updatedToolOutput | (.stderr == "" and .interrupted == false and .isImage == false and (keys | length) == 4)'
expect_jq 'event name echoed' '.hookSpecificOutput.hookEventName == "PostToolUse"'
expect_jq 'context names the rule' '.hookSpecificOutput.additionalContext | test("github-pat")'
expect_no_secret 'bash secret gone' "$pat"

# Nested shapes (Read-like, MCP-like).
run "$(jq -n --arg c "1	key: $pat" '{type: "text", file: {filePath: "/x/.env", content: $c, numLines: 1}}')"
expect_jq 'nested object redacted' \
  '.hookSpecificOutput.updatedToolOutput.file.content == "1\tkey: [REDACTED:github-pat]" and .hookSpecificOutput.updatedToolOutput.file.numLines == 1'
run "$(jq -n --arg t "aws_access_key_id = $aws" '[{type: "text", text: $t}]')"
expect_jq 'array redacted' \
  '.hookSpecificOutput.updatedToolOutput[0].text == "aws_access_key_id = [REDACTED:aws-access-token]"'

# Plain string response.
run "$(jq -n --arg s "error: bad token $pat" '$s')"
expect_jq 'string response redacted' '.hookSpecificOutput.updatedToolOutput == "error: bad token [REDACTED:github-pat]"'

# Clean output passes through.
run "$(bash_resp 'hello world')"
expect_passthrough 'clean output'
run 'null'
expect_passthrough 'null response'

# Several secrets, repeated secrets.
run "$(bash_resp "a=$pat b=$pat2 c=$pat")"
expect_jq 'two secrets, one repeated' \
  '.hookSpecificOutput.updatedToolOutput.stdout == "a=[REDACTED:github-pat] b=[REDACTED:github-pat] c=[REDACTED:github-pat]"'
expect_no_secret 'first secret gone' "$pat"
expect_no_secret 'second secret gone' "$pat2"

# Same secret in two fields.
run "$(jq -n --arg a "$pat" '{stdout: $a, stderr: ("x " + $a), interrupted: false, isImage: false}')"
expect_jq 'secret in two fields' \
  '.hookSpecificOutput.updatedToolOutput | (.stdout == "[REDACTED:github-pat]" and .stderr == "x [REDACTED:github-pat]")'

# Multi-line private key.
run "$(bash_resp "before
$pem
after")"
expect_jq 'private key redacted' \
  '.hookSpecificOutput.updatedToolOutput.stdout | (startswith("before\n") and endswith("\nafter") and test("REDACTED:private-key"))'
expect_no_secret 'private key body gone' "$(printf 'q%.0s' {1..64})"

# Text that looks like a regex is replaced literally.
run "$(bash_resp "x $pat.* y")"
expect_jq 'literal replacement' '.hookSpecificOutput.updatedToolOutput.stdout == "x [REDACTED:github-pat].* y"'

# PostToolUseFailure: the error text can't be replaced, so warn instead.
# run_failure <error string>: like run, with the failure event's input shape.
run_failure() {
  out="$(jq -n --arg e "$1" \
      '{hook_event_name: "PostToolUseFailure", tool_name: "Bash", tool_input: {command: "x"}, error: $e, is_interrupt: false}' \
    | env ${hook_env[@]+"${hook_env[@]}"} "$hook" 2>/dev/null)"
  code=$?
}
run_failure "Exit code 1
token=$pat"
expect_jq 'failure: warns Claude' \
  '.hookSpecificOutput | (.hookEventName == "PostToolUseFailure" and (.additionalContext | test("github-pat")) and has("updatedToolOutput") == false)'
expect_jq 'failure: tells the user' '.systemMessage | test("failed Bash call") and test("github-pat")'
expect_no_secret 'failure: warning does not repeat the secret' "$pat"
run_failure "Exit code 1
Error: Cannot find module 'express'"
expect_passthrough 'failure without a secret'

# gitleaks missing: fail open.
mkdir -p "$tmp/nogitleaks"
ln -s "$(command -v jq)" "$tmp/nogitleaks/jq"
hook_env=(PATH="$tmp/nogitleaks:/usr/bin:/bin")
run "$(bash_resp "token=$pat")"
expect_passthrough 'gitleaks missing'

# gitleaks failing or printing junk: fail open.
mkdir -p "$tmp/badgl" "$tmp/junkgl"
printf '#!/bin/sh\ncat >/dev/null\nexit 1\n' > "$tmp/badgl/gitleaks"
printf '#!/bin/sh\ncat >/dev/null\necho not json\n' > "$tmp/junkgl/gitleaks"
chmod +x "$tmp/badgl/gitleaks" "$tmp/junkgl/gitleaks"
hook_env=(PATH="$tmp/badgl:$PATH")
run "$(bash_resp "token=$pat")"
expect_passthrough 'gitleaks exits 1'
hook_env=(PATH="$tmp/junkgl:$PATH")
run "$(bash_resp "token=$pat")"
expect_passthrough 'gitleaks prints junk'

# Safety net: a finding that isn't literally in the text withholds everything.
mkdir -p "$tmp/stubgl"
printf '#!/bin/sh\ncat >/dev/null\necho %s\n' \
  "'[{\"RuleID\":\"stub\",\"Secret\":\"not-in-the-text\"}]'" > "$tmp/stubgl/gitleaks"
chmod +x "$tmp/stubgl/gitleaks"
hook_env=(PATH="$tmp/stubgl:$PATH")
run "$(bash_resp 'some output')"
expect_jq 'unredactable finding withholds output' \
  '.hookSpecificOutput.updatedToolOutput | (.stdout | startswith("[output withheld")) and (.stderr | startswith("[output withheld")) and .interrupted == false'
expect_jq 'withheld context says so' '.hookSpecificOutput.additionalContext | test("withheld")'
hook_env=()

# check-gitleaks.sh
out="$("$check")"; code=$?
expect_passthrough 'check: all present'
out="$(env PATH="$tmp/nogitleaks:/usr/bin:/bin" "$check")"; code=$?
expect_jq 'check: gitleaks missing warns' '.systemMessage | test("gitleaks not found")'

printf '%d passed, %d failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
