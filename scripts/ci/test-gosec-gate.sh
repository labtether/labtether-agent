#!/usr/bin/env bash
# Checks scripts/check-gosec-allowlist.sh against stand-in gosec and go
# commands. Guards two faults:
# 1. gosec v2.29.0 could not read Go 1.27 packages, reported only "Golang
#    errors" and zero issues, and passed with five type-based findings hidden.
# 2. Line-number allowlists broke on unrelated edits above a finding while not
#    binding the entry to the enclosing symbol, token hash, and occurrence.
set -Eeuo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REAL_GO="$(command -v go)"
tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/labtether-gosec-gate.XXXXXX")"
trap 'rm -rf -- "${tmp_dir}"' EXIT

root="${tmp_dir}/repo"
mkdir -p "${root}/scripts/ci/gosec-match" "${root}/security" "${root}/a" "${root}/b" "${tmp_dir}/bin"
cp "${PROJECT_ROOT}/scripts/check-gosec-allowlist.sh" "${root}/scripts/"
cp "${PROJECT_ROOT}/scripts/ci/gosec-match/main.go" "${root}/scripts/ci/gosec-match/"

cat >"${tmp_dir}/bin/gosec" <<'EOF'
#!/usr/bin/env bash
cat "${FAKE_DIR}/gosec.json"
cat "${FAKE_DIR}/gosec.log" >&2
EOF
cat >"${tmp_dir}/bin/go" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "list" ]]; then
  cat "\${FAKE_DIR}/go-list.txt"
  exit 0
fi
exec "${REAL_GO}" "\$@"
EOF
chmod +x "${tmp_dir}/bin/gosec" "${tmp_dir}/bin/go"

failures=0
scenario() { # scenario <name> <want: pass|fail> <expect_text> <json> <imported dirs...>
  local name=$1 want=$2 expect=$3 json=$4
  shift 4
  printf '%s\n' "${root}/a" "${root}/b" >"${tmp_dir}/go-list.txt"
  printf '%s\n' "${json}" >"${tmp_dir}/gosec.json"
  : >"${tmp_dir}/gosec.log"
  local dir
  for dir in "$@"; do
    printf '[gosec] 2026/11/16 00:00:00 Import directory: %s\n' "${dir}" >>"${tmp_dir}/gosec.log"
  done
  local got=pass
  if ! PATH="${tmp_dir}/bin:${PATH}" FAKE_DIR="${tmp_dir}" \
    bash "${root}/scripts/check-gosec-allowlist.sh" >"${tmp_dir}/out.txt" 2>&1; then
    got=fail
  fi
  if [[ "${got}" == "${want}" ]] && { [[ -z "${expect}" ]] || grep -Fq "${expect}" "${tmp_dir}/out.txt"; }; then
    printf 'PASS: %s\n' "${name}"
  else
    printf 'FAIL: %s (gate said %s, want %s, expect %q)\n' "${name}" "${got}" "${want}" "${expect}" >&2
    sed 's/^/  /' "${tmp_dir}/out.txt" >&2
    failures=$((failures + 1))
  fi
}

# Build a Go fixture with a const, a pointer-receiver method, and a multi-line
# call starting on line 100 and ending on line 104.
write_fixture() {
  local pad_lines=$1 comment_tail=$2 mode_arg=$3 extra_read=$4
  local target="${root}/a/sample.go"
  {
    printf 'package a\n\nimport "os"\n\n'
    local i
    for ((i = 0; i < pad_lines; i++)); do
      printf '// padding %d\n' "${i}"
    done
    printf 'const statusCode = "status_code_example" %s\n\n' "${comment_tail}"
    printf 'type reader struct{}\n\n'
    printf 'func (r *reader) load(path string) ([]byte, error) {\n'
    printf '\tdata, err := os.ReadFile(path) %s\n' "${comment_tail}"
    if [[ "${extra_read}" == "dup" ]]; then
      printf '\t{\n\t\tdata, err := os.ReadFile(path)\n\t\t_, _ = data, err\n\t}\n'
    fi
    printf '\treturn data, err\n'
    printf '}\n'
  } >"${target}"

  local target_open=100
  if [[ "${pad_lines}" -gt 0 ]]; then
    target_open=$((100 + pad_lines))
  fi
  local current_lines
  current_lines="$(wc -l <"${target}" | tr -d '[:space:]')"
  local need=$((target_open - 2 - current_lines))
  local j
  for ((j = 0; j < need; j++)); do
    printf '\n' >>"${target}"
  done
  cat >>"${target}" <<EOF
func openDest(dst string) (*os.File, error) {
	return os.OpenFile(
		dst,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL,
		${mode_arg},
	) ${comment_tail}
}
EOF
}

write_allowlist() {
  local target="${root}/security/gosec_allowlist.tsv"
  printf '# rule_id\tpath\tsymbol\tcode_hash\toccurrence\tjustification\n' >"${target}"
}

clean='{"Golang errors":{},"Issues":[],"Stats":{"found":0}}'
blind='{"Golang errors":{"/repo/a/x.go":[{"line":4,"column":2,"error":"export data version 5 is greater than maximum supported version 4"}]},"Issues":[],"Stats":{"found":0}}'

write_allowlist
scenario "every package analysed, no findings" pass "" "${clean}" "${root}/a" "${root}/b"
scenario "gosec cannot load the code" fail "Go errors" "${blind}" "${root}/a" "${root}/b"
scenario "a package was not analysed" fail "did not analyse every Go package" "${clean}" "${root}/a"

# Generate 6-column allowlist from the base fixture (const at 5, method read at 10, openDest at 100-104).
write_fixture 0 "" "0o644" "none"
legacy_tsv="${tmp_dir}/legacy.tsv"
cat >"${legacy_tsv}" <<EOF
# format: rule_id<TAB>path<TAB>line<TAB>justification
G101	a/sample.go	5	Machine-readable status string.
G304	a/sample.go	10	Validated path in fixture.
G302	a/sample.go	100-104	Public fixture output mode.
EOF
"${REAL_GO}" run "${root}/scripts/ci/gosec-match/main.go" --root "${root}" --emit-key "${legacy_tsv}" >"${root}/security/gosec_allowlist.tsv"
grep -Fq '<const:statusCode>' "${root}/security/gosec_allowlist.tsv" || {
  echo "FAIL: emit-key did not produce <const:statusCode>" >&2
  failures=$((failures + 1))
}
grep -Fq '(*reader).load' "${root}/security/gosec_allowlist.tsv" || {
  echo "FAIL: emit-key did not produce (*reader).load" >&2
  failures=$((failures + 1))
}

json_base="{\"Golang errors\":{},\"Issues\":[
  {\"rule_id\":\"G101\",\"file\":\"${root}/a/sample.go\",\"line\":\"5\",\"column\":\"7\"},
  {\"rule_id\":\"G304\",\"file\":\"${root}/a/sample.go\",\"line\":\"10\",\"column\":\"15\"},
  {\"rule_id\":\"G302\",\"file\":\"${root}/a/sample.go\",\"line\":\"100-104\",\"column\":\"9\"}
]}"
scenario "multi-line range 100-104 matches baseline" pass "3 reviewed findings" "${json_base}" "${root}/a" "${root}/b"

# Shift lines down by adding 5 comment lines above statusCode (5->10, 10->15, 100-104->105-109).
write_fixture 5 "" "0o644" "none"
json_shifted="{\"Golang errors\":{},\"Issues\":[
  {\"rule_id\":\"G101\",\"file\":\"${root}/a/sample.go\",\"line\":\"10\",\"column\":\"7\"},
  {\"rule_id\":\"G304\",\"file\":\"${root}/a/sample.go\",\"line\":\"15\",\"column\":\"15\"},
  {\"rule_id\":\"G302\",\"file\":\"${root}/a/sample.go\",\"line\":\"105-109\",\"column\":\"9\"}
]}"
scenario "shifted line passes" pass "3 reviewed findings" "${json_shifted}" "${root}/a" "${root}/b"

# Edit inline comments on flagged lines and trailing line of multi-line range.
write_fixture 5 "// #nosec updated" "0o644" "none"
scenario "comment edit passes" pass "3 reviewed findings" "${json_shifted}" "${root}/a" "${root}/b"

# Modify a code token inside the multi-line range (0o644 -> 0o666).
write_fixture 0 "" "0o666" "none"
scenario "modified code token fails" fail "unallowlisted findings detected" "${json_base}" "${root}/a" "${root}/b"

# Duplicate identical call in the same method (occurrence 1 allowed, occurrence 2 rejected).
write_fixture 0 "" "0o644" "dup"
json_dup="{\"Golang errors\":{},\"Issues\":[
  {\"rule_id\":\"G101\",\"file\":\"${root}/a/sample.go\",\"line\":\"5\",\"column\":\"7\"},
  {\"rule_id\":\"G304\",\"file\":\"${root}/a/sample.go\",\"line\":\"10\",\"column\":\"15\"},
  {\"rule_id\":\"G304\",\"file\":\"${root}/a/sample.go\",\"line\":\"12\",\"column\":\"15\"},
  {\"rule_id\":\"G302\",\"file\":\"${root}/a/sample.go\",\"line\":\"100-104\",\"column\":\"9\"}
]}"
scenario "duplicate identical call fails" fail "unallowlisted findings detected" "${json_dup}" "${root}/a" "${root}/b"

# Remove one finding so the allowlist holds a stale entry.
write_fixture 0 "" "0o644" "none"
json_stale="{\"Golang errors\":{},\"Issues\":[
  {\"rule_id\":\"G101\",\"file\":\"${root}/a/sample.go\",\"line\":\"5\",\"column\":\"7\"},
  {\"rule_id\":\"G304\",\"file\":\"${root}/a/sample.go\",\"line\":\"10\",\"column\":\"15\"}
]}"
scenario "stale entry fails" fail "stale allowlist entries detected" "${json_stale}" "${root}/a" "${root}/b"

if [[ "${failures}" -ne 0 ]]; then
  exit 1
fi
