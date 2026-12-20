#!/usr/bin/env bash
set -euo pipefail

src_dir="${SRC_DIR:-/tmp/labtether-agent-test-binaries/windows-amd64}"
stage="${RUNNER_TEMP}/windows-test-stage"
mkdir -p "${stage}/bin" "${stage}/work"
: > "${stage}/manifest.tsv"
module="github.com/labtether/labtether-agent/"
declare -A seen=()
while IFS= read -r pkg; do
  [[ -n "${pkg}" ]] || continue
  rel="${pkg#"${module}"}"
  src_name="${rel##*/}.test.exe"
  src="${src_dir}/${src_name}"
  if [[ -n "${seen[${src_name}]:-}" ]]; then
    echo "::error::Duplicate test binary ${src_name} for ${seen[${src_name}]} and ${rel}"
    exit 1
  fi
  seen["${src_name}"]="${rel}"
  test -f "${src}" || { echo "::error::Missing ${src} for ${pkg}"; exit 1; }
  name="$(tr '/' '_' <<< "${rel}").test.exe"
  cp "${src}" "${stage}/bin/${name}"
  mkdir -p "${stage}/work/${rel}"
  if [[ -d "${rel}/testdata" ]]; then
    cp -R "${rel}/testdata" "${stage}/work/${rel}/testdata"
  fi
  printf '%s\tbin/%s\twork/%s\n' "${rel}" "${name}" "${rel}" >> "${stage}/manifest.tsv"
done < <(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./cmd/labtether-agent ./internal/agentcore/... ./internal/agentplatform/...)
test -s "${stage}/manifest.tsv"
