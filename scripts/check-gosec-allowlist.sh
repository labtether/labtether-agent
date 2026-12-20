#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ALLOWLIST_FILE="${ROOT_DIR}/security/gosec_allowlist.tsv"
MATCHER_SRC="${ROOT_DIR}/scripts/ci/gosec-match/main.go"

if [[ ! -f "${ALLOWLIST_FILE}" ]]; then
  echo "missing allowlist: ${ALLOWLIST_FILE}" >&2
  exit 1
fi

if [[ ! -f "${MATCHER_SRC}" ]]; then
  echo "missing gosec matcher: ${MATCHER_SRC}" >&2
  exit 1
fi

if ! command -v gosec >/dev/null 2>&1; then
  echo "gosec not found in PATH." >&2
  echo "install the version pinned in .github/workflows/ci.yml:" >&2
  echo "  go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0" >&2
  exit 1
fi

tmp_json="$(mktemp)"
tmp_err="$(mktemp)"
tmp_expected="$(mktemp)"
tmp_analysed="$(mktemp)"
tmp_matcher="$(mktemp)"
cleanup() {
  rm -f "${tmp_json}" "${tmp_err}" "${tmp_expected}" "${tmp_analysed}" \
    "${tmp_matcher}"
}
trap cleanup EXIT

(
  cd "${ROOT_DIR}"
  GOOS=linux GOARCH=amd64 gosec -fmt=json ./... >"${tmp_json}" 2>"${tmp_err}" || true
)

if ! jq -e '.' "${tmp_json}" >/dev/null 2>&1; then
  echo "gosec check failed: scanner did not produce valid JSON output" >&2
  tail -n 20 "${tmp_err}" >&2 || true
  exit 1
fi

# A gosec built with an older golang.org/x/tools cannot read packages from a
# newer Go release. It then reports "Golang errors", skips type-based analysis
# and this gate passed while most rules saw nothing (found 2026-11-16).
# Fail unless gosec type-checked every package that `go list ./...` gives.
go_error_count="$(jq '[(.["Golang errors"] // {})[] | length] | add // 0' "${tmp_json}")"
if [[ "${go_error_count}" != "0" ]]; then
  echo "gosec check failed: gosec could not load the code (${go_error_count} Go errors)" >&2
  jq -r '(.["Golang errors"] // {}) | to_entries[] | .key as $f | .value[] | "\($f):\(.line): \(.error)"' \
    "${tmp_json}" | head -n 5 >&2 || true
  echo "Use a gosec release built for this Go version." >&2
  exit 1
fi

if grep -F "Error building the SSA representation" "${tmp_err}" >&2; then
  echo "gosec check failed: gosec skipped analysis of the packages above" >&2
  exit 1
fi

(cd "${ROOT_DIR}" && GOOS=linux GOARCH=amd64 go list -f '{{.Dir}}' ./...) | LC_ALL=C sort -u >"${tmp_expected}"
sed -n 's/^.*Import directory: //p' "${tmp_err}" | LC_ALL=C sort -u >"${tmp_analysed}"
not_analysed="$(comm -23 "${tmp_expected}" "${tmp_analysed}")"
if [[ ! -s "${tmp_expected}" || -n "${not_analysed}" ]]; then
  echo "gosec check failed: gosec did not analyse every Go package" >&2
  echo "expected $(wc -l <"${tmp_expected}" | tr -d '[:space:]'), analysed $(wc -l <"${tmp_analysed}" | tr -d '[:space:]')" >&2
  printf '%s\n' "${not_analysed}" | head -n 20 >&2 || true
  exit 1
fi
package_count="$(wc -l <"${tmp_expected}" | tr -d '[:space:]')"

go build -o "${tmp_matcher}" "${MATCHER_SRC}"
finding_count="$("${tmp_matcher}" --root "${ROOT_DIR}" --json "${tmp_json}" --allowlist "${ALLOWLIST_FILE}")"
echo "gosec allowlist check passed (${package_count} packages, ${finding_count} reviewed findings)."
