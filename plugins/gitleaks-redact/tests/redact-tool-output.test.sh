#!/usr/bin/env bash
# Tests for scripts/redact-tool-output.sh and scripts/check-gitleaks.sh.
# Run: bash plugins/gitleaks-redact/tests/redact-tool-output.test.sh
#
# Needs jq and gitleaks. Fake secrets are assembled at runtime so this file
# holds no literal token for secret scanners to flag.
#
# Tests run from an empty directory with the gitleaks and project environment
# variables unset, so a config near the caller doesn't change the results.
#
# The last section, "Known gaps", pins behaviour that is NOT what we want but
# that the hook can't or doesn't fix yet. Those tests pass while the gap
# exists. If one starts failing, the gap may have closed: update the test and
# the README's limits together.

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

# Isolated working directory and environment (see the header).
work="$tmp/work"
project="$tmp/project"   # a project with its own .gitleaks.toml, for config tests
mkdir -p "$work" "$project"
cd "$work" || exit 1
unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML CLAUDE_PROJECT_DIR
project_config="$project/.gitleaks.toml"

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

# run_failure <error string>: like run, with the PostToolUseFailure input shape.
run_failure() {
  out="$(jq -n --arg e "$1" \
      '{hook_event_name: "PostToolUseFailure", tool_name: "Bash", tool_input: {command: "x"}, error: $e, is_interrupt: false}' \
    | env ${hook_env[@]+"${hook_env[@]}"} "$hook" 2>/dev/null)"
  code=$?
}

ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL: %s\n  %s\n  output: %.400s\n' "$1" "$2" "$out"; }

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

# stub_gitleaks <name> <shell body>: a fake gitleaks in $tmp/<name>, which
# reads and discards stdin first.
stub_gitleaks() {
  mkdir -p "$tmp/$1"
  printf '#!/bin/sh\ncat >/dev/null\n%s\n' "$2" > "$tmp/$1/gitleaks"
  chmod +x "$tmp/$1/gitleaks"
}

### Redaction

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

### Regressions (from the PR #16 reviews)

# 1. gitleaks skips stdin that starts like a binary file. Output starting with
#    one of those signatures must still be scanned.
for prefix in 'MZ,Mozambique' '%PDF-1.4' 'MSCF' '{\rtf1' "$(printf 'PK\003\004')" "$(printf '\177ELF')"; do
  run "$(bash_resp "$prefix
GITHUB_TOKEN=$pat")"
  expect_jq "binary-looking prefix $(printf '%q' "${prefix:0:4}") still scanned" \
    '.hookSpecificOutput.updatedToolOutput.stdout | endswith("GITHUB_TOKEN=[REDACTED:github-pat]")'
done

# 2. Thousands of findings used to go to jq as one argument, which hit the
#    argument size limit, crashed the hook and let the original through.
#    15,000 was enough on macOS; Linux's 128 KiB per-argument cap needs ~1,800.
many="$(awk 'BEGIN { srand(42); c = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  for (i = 0; i < 15000; i++) { s = "ghp_"; for (j = 0; j < 36; j++) s = s substr(c, int(rand() * 62) + 1, 1); print "t=" s } }')"
run "$(bash_resp "$many")"
expect_jq '15,000 findings: hook still answers' '.hookSpecificOutput.updatedToolOutput.stdout | type == "string"'
if [[ "$out" =~ ghp_[A-Za-z0-9]{36} ]]; then bad '15,000 findings: no token survives' "found ${BASH_REMATCH[0]:0:8}…"; else ok; fi
unset many

# 2b. Any unexpected failure after a finding withholds instead of failing open.
#     A non-string Secret makes the replacement step's jq fail.
stub_gitleaks crashgl "echo '[{\"RuleID\":\"stub\",\"Secret\":12345}]'"
hook_env=(PATH="$tmp/crashgl:$PATH")
run "$(bash_resp "token=$pat")"
expect_jq 'failure after a finding withholds' \
  '.hookSpecificOutput.updatedToolOutput.stdout | startswith("[output withheld")'
expect_no_secret 'failure after a finding: secret gone' "$pat"
hook_env=()

# 3. Project config: $CLAUDE_PROJECT_DIR/.gitleaks.toml is used, so a project
#    can add rules or allowlist its own fake tokens.
cat > "$project_config" <<'EOF'
[extend]
useDefault = true

[[rules]]
id = "custom rule). Not an identifier: ~/x"
regex = '''CUSTOMTOKEN[0-9]{8}'''
EOF
hook_env=(CLAUDE_PROJECT_DIR="$project")
run "$(bash_resp "x CUSTOMTOKEN12345678 y $pat")"
expect_jq 'project config: custom rule applied, defaults kept' \
  '.hookSpecificOutput.updatedToolOutput.stdout | (test("CUSTOMTOKEN") | not) and test("REDACTED:github-pat")'

# 4. Rule IDs reach the marker and Claude's context only as identifier
#    characters.
expect_jq 'rule id cleaned in the marker' \
  '.hookSpecificOutput.updatedToolOutput.stdout | test("^x \\[REDACTED:[A-Za-z0-9._-]{1,64}\\] y")'
expect_jq 'rule id cleaned in additionalContext' \
  '.hookSpecificOutput.additionalContext | (test("Not an identifier") | not) and (test("~") | not)'
run_failure "Exit code 1
x CUSTOMTOKEN12345678"
expect_jq 'rule id cleaned in the failure warnings' \
  '(.systemMessage + .hookSpecificOutput.additionalContext) | (test("Not an identifier") | not) and (test("~") | not)'
hook_env=()

# gitleaks' own config lookup still works when the project has no config.
hook_env=(GITLEAKS_CONFIG="$project_config")
run "$(bash_resp "x CUSTOMTOKEN12345678 y")"
expect_jq 'GITLEAKS_CONFIG honoured' '.hookSpecificOutput.updatedToolOutput.stdout | test("CUSTOMTOKEN") | not'
hook_env=()
rm -f "$project_config"

# 5. `gitleaks:allow` on a line silences it, for fake tokens a project means to
#    keep.
run "$(bash_resp "token=$pat # gitleaks:allow")"
expect_passthrough 'gitleaks:allow honoured'
run "$(bash_resp "token=$pat # gitleaks:allow
other=$pat2")"
expect_jq 'gitleaks:allow covers only its own line' \
  '.hookSpecificOutput.updatedToolOutput.stdout | test("other=\\[REDACTED:github-pat\\]")'

# 6. Withholding keeps the output's fixed-value fields, so the result still
#    matches the tool's shape. A Write of a PEM key splits it across
#    structuredPatch lines, which can't be replaced in place.
write_resp="$(jq -n --arg c "$pem" '{type: "create", filePath: "/x/key.pem", content: $c,
  structuredPatch: [{oldStart: 1, oldLines: 0, newStart: 1, newLines: 5,
    lines: ($c | split("\n") | map("+" + .))}], originalFile: null}')"
run "$write_resp"
expect_jq 'withheld Write keeps type and numbers' \
  '.hookSpecificOutput.updatedToolOutput | (.type == "create" and .originalFile == null and .structuredPatch[0].newLines == 5)'
expect_jq 'withheld Write hides the content' \
  '.hookSpecificOutput.updatedToolOutput | (.content | startswith("[output withheld")) and (.filePath | startswith("[output withheld"))'
expect_no_secret 'withheld Write: key body gone' "$(printf 'q%.0s' {1..64})"

# A finding that isn't literally in the text also withholds, keeping shape.
stub_gitleaks stubgl "echo '[{\"RuleID\":\"stub\",\"Secret\":\"not-in-the-text\"}]'"
hook_env=(PATH="$tmp/stubgl:$PATH")
run "$(jq -n '{type: "text", file: {filePath: "/x/.env", content: "some output", numLines: 1}}')"
expect_jq 'unredactable finding withholds, keeping shape' \
  '.hookSpecificOutput.updatedToolOutput | (.type == "text" and (.file.content | startswith("[output withheld")) and .file.numLines == 1)'
expect_jq 'withheld context says so' '.hookSpecificOutput.additionalContext | test("withheld")'
hook_env=()

### Failure warnings (PostToolUseFailure)

run_failure "Exit code 1
token=$pat"
expect_jq 'failure: warns Claude' \
  '.hookSpecificOutput | (.hookEventName == "PostToolUseFailure" and (.additionalContext | test("github-pat")))'
expect_jq 'failure: tells the user' '.systemMessage | test("failed Bash call") and test("github-pat")'
expect_no_secret 'failure: warnings do not repeat the secret' "$pat"
run_failure "Exit code 1
Error: Cannot find module 'express'"
expect_passthrough 'failure without a secret'

### Fail open (by design: check-gitleaks.sh warns instead)

mkdir -p "$tmp/nogitleaks"
ln -s "$(command -v jq)" "$tmp/nogitleaks/jq"
hook_env=(PATH="$tmp/nogitleaks:/usr/bin:/bin")
run "$(bash_resp "token=$pat")"
expect_passthrough 'gitleaks missing'
stub_gitleaks badgl 'exit 1'
stub_gitleaks junkgl 'echo not json'
hook_env=(PATH="$tmp/badgl:$PATH")
run "$(bash_resp "token=$pat")"
expect_passthrough 'gitleaks exits 1'
hook_env=(PATH="$tmp/junkgl:$PATH")
run "$(bash_resp "token=$pat")"
expect_passthrough 'gitleaks prints junk'
printf 'this is [[[ not toml\n' > "$project_config"
hook_env=(CLAUDE_PROJECT_DIR="$project")
run "$(bash_resp "token=$pat")"
expect_passthrough 'broken project config'
hook_env=()

### check-gitleaks.sh

out="$("$check")"; code=$?
expect_passthrough 'check: self-test passes'
out="$(env PATH="$tmp/nogitleaks:/usr/bin:/bin" "$check")"; code=$?
expect_jq 'check: gitleaks missing warns' '.systemMessage | test("gitleaks not found")'
out="$(env PATH="$tmp/badgl:$PATH" "$check")"; code=$?
expect_jq 'check: failing gitleaks warns' '.systemMessage | test("self-test failed")'
out="$(env CLAUDE_PROJECT_DIR="$project" "$check")"; code=$?
expect_jq 'check: broken project config warns' '.systemMessage | test("self-test failed")'
rm -f "$project_config"

### Known gaps (see the header: these pin current, unwanted behaviour)

# GAP: failed tool calls can't be redacted. PostToolUseFailure accepts only
# additionalContext, so Claude sees the raw error text; the hook can only warn.
run_failure "Exit code 1
token=$pat"
expect_jq 'GAP failed call: no replacement output, Claude sees the secret' \
  '.hookSpecificOutput | has("updatedToolOutput") | not'

# GAP: object keys are never scanned (matters for structured MCP output).
run "$(jq -n --arg k "$pat" '{structured: {($k): 1}}')"
expect_passthrough 'GAP object key: secret in a key passes through'

# GAP: encoded secrets aren't detected (decode depth is 0 so every finding can
# be replaced literally).
run "$(bash_resp "$(printf 'token=%s' "$pat" | base64)")"
expect_passthrough 'GAP base64: encoded secret passes through'

# GAP: redaction can edit base64 image data, which may corrupt the image.
run "$(jq -n --arg b "iVBORw0KGgo/$aws/AAAA" '{type: "image", file: {base64: $b, type: "image/png"}}')"
expect_jq 'GAP image: base64 data is edited' \
  '.hookSpecificOutput.updatedToolOutput.file.base64 | test("REDACTED")'

printf '%d passed, %d failed\n' "$pass" "$fail"
[[ "$fail" -eq 0 ]]
