#!/bin/bash
# Hosted mapped-kernel checks are not public release approval.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo HOLD_HOSTED_ONLY; exit 2; }
[[ "${GITHUB_REPOSITORY:-}" == piyushdaiya/finserv-agent-gateway ]] || { echo HOLD_CANONICAL_REPO; exit 2; }
# Reuse owner-provided digest and existing variable name; exact value, not arbitrary digest.
[[ "${R14_POSTGRES_IMAGE:-}" == 'postgres@sha256:1c59e2c3c818eaa0f0628f695b36e7c9e362d6b219b36a54a32df645cbd7e1af' ]] || { echo HOLD_POSTGRES_IMAGE_PIN; exit 2; }
/bin/bash scripts/ci/bootstrap-source.sh
[[ "$(go version | awk '{print $3}')" == go1.26.12 ]] || exit 2
[[ "$(sha256sum go.mod|awk '{print $1}')" == 1a4ed29c35fbeda549d96bc4fd46af78186ed63ad004a5ce62bfed6fc873bf26 ]] || exit 2
[[ "$(sha256sum go.sum|awk '{print $1}')" == 141fbf979cfd7d5f69b611721e6ff517c952f67ad3e6f5f909aedb9a2190252e ]] || exit 2
[[ -z "$(git status --porcelain)" ]] || exit 2
EVIDENCE="$(mktemp -d "${RUNNER_TEMP:?}/r14-evidence.XXXXXX")"
git write-tree > "$EVIDENCE/candidate-tree.txt"
go version > "$EVIDENCE/go-version.log"
echo "R14_HOSTED_TREE=$(cat "$EVIDENCE/candidate-tree.txt")"
echo "R14_HOSTED_COMMIT=$(git rev-parse HEAD)"
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOPRIVATE='' GONOSUMDB='' GONOPROXY='' GOINSECURE=''
python3 -m venv "$EVIDENCE/python"
source "$EVIDENCE/python/bin/activate"
python3 -m pip install --disable-pip-version-check --no-deps \
  'PyYAML==6.0.3' 'jsonschema==4.26.0' 'attrs==26.2.0' \
  'jsonschema-specifications==2025.9.1' 'referencing==0.37.0' \
  'rpds-py==2026.12.2' 'typing_extensions==4.15.0'
python3 -m pip check
run() {
  local name="$1"
  shift
  if "$@" > "$EVIDENCE/$name.log" 2>&1; then
    echo "PASS_R14_HOSTED_$name"
  else
    echo "HOLD_R14_HOSTED_$name"
    tail -n 35 "$EVIDENCE/$name.log"
    return 2
  fi
}
# JSON test stream must be stdout only, with stderr kept independently.
run_json() {
  local name="$1"
  shift
  if "$@" > "$EVIDENCE/$name.log" 2> "$EVIDENCE/$name.stderr"; then
    echo "PASS_R14_HOSTED_$name"
  else
    echo "HOLD_R14_HOSTED_$name"
    tail -n 35 "$EVIDENCE/$name.log"
    tail -n 15 "$EVIDENCE/$name.stderr"
    return 2
  fi
}
run contracts python3 -B scripts/r1/qualify_contracts.py .
run module-download go mod download all
run module-verify go mod verify
go list -m -json all > "$EVIDENCE/module-graph.json"
python3 -B scripts/r14/dependency_inventory.py --graph "$EVIDENCE/module-graph.json" --output "$EVIDENCE/dependency-inventory.json"
[[ "$(sha256sum go.mod|awk '{print $1}')" == 1a4ed29c35fbeda549d96bc4fd46af78186ed63ad004a5ce62bfed6fc873bf26 ]] || exit 2
[[ "$(sha256sum go.sum|awk '{print $1}')" == 141fbf979cfd7d5f69b611721e6ff517c952f67ad3e6f5f909aedb9a2190252e ]] || exit 2
export GOPROXY=off
gofmt -l internal/kernel > "$EVIDENCE/gofmt.log"
[[ ! -s "$EVIDENCE/gofmt.log" ]] || exit 2
run vet go vet ./...
run_json unit-json go test -json -count=1 ./...
run race go test -race -count=1 ./...
run coverage go test -count=1 -covermode=atomic -coverprofile="$EVIDENCE/coverage.out" ./...
run coverage-summary go tool cover -func="$EVIDENCE/coverage.out"
while read -r name target; do
  run "$name-list" go test ./internal/kernel -run='^$' -list="^${target}$"
  grep -Fx "$target" "$EVIDENCE/$name-list.log" >/dev/null
  run "$name" go test ./internal/kernel -run='^$' -fuzz="^${target}$" -fuzztime=30s -parallel=2
done <<'TARGETS'
fuzz-json FuzzStrictDecode
fuzz-policy FuzzPolicyLoad
fuzz-replay FuzzR11EvidenceParser
fuzz-default-evidence FuzzR12Evidence
fuzz-history FuzzR13History
TARGETS
run benchmark go test ./internal/kernel -run='^$' -bench='^BenchmarkAssessment$' -benchmem -benchtime=200ms -count=3
# Fresh synthetic DB inside a disposable hosted container.
name="finserv-r14-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
PASS="$(python3 -c 'import secrets;print(secrets.token_hex(32))')"
echo "::add-mask::$PASS"
export POSTGRES_PASSWORD="$PASS"
container="$(docker run -d --rm --name "$name" -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_USER=finserv_r14 -e POSTGRES_DB=finserv_r1_test_hosted "$R14_POSTGRES_IMAGE")"
trap 'docker stop "$container" >/dev/null 2>&1 || true' EXIT
unset POSTGRES_PASSWORD
for attempt in $(seq 1 30); do docker exec "$container" pg_isready -U finserv_r14 -d finserv_r1_test_hosted >/dev/null 2>&1 && break; sleep 2; done
docker exec "$container" pg_isready -U finserv_r14 -d finserv_r1_test_hosted >/dev/null
port="$(docker port "$container" 5432/tcp | awk -F: '$1=="127.0.0.1" {print $2}')"
[[ "$port" =~ ^[0-9]+$ ]] || exit 2
export FINSERV_R11_TEST_DSN="postgresql://finserv_r14:${PASS}@127.0.0.1:${port}/finserv_r1_test_hosted?sslmode=disable"
unset PASS
R13_REPLAY_FIXTURE_WRITE="$EVIDENCE/synthetic-history.private.json" run_json postgres-json go test -json -count=1 -run='^TestPostgresR1[1234]' ./internal/kernel
run_json postgres-race-json go test -json -race -count=1 -run='^TestPostgresR1[1234]' ./internal/kernel
run combined-coverage go test -count=1 -covermode=atomic -coverprofile="$EVIDENCE/combined-coverage.out" ./...
run combined-coverage-summary go tool cover -func="$EVIDENCE/combined-coverage.out"
unset FINSERV_R11_TEST_DSN
test -f "$EVIDENCE/synthetic-history.private.json"
R13_REPLAY_FIXTURE_READ="$EVIDENCE/synthetic-history.private.json" python3 -B scripts/r13/offline_exec.py go test -json -count=1 -run='^TestR13OfflineReplayArtifact$' ./internal/kernel > "$EVIDENCE/offline-json.log" 2> "$EVIDENCE/offline.stderr" || { mv "$EVIDENCE/offline-json.log" "$EVIDENCE/offline-hold.log"; echo HOLD_OFFLINE; }
python3 -B scripts/r14/evidence_receipt.py --repo "$PWD" --evidence "$EVIDENCE"
python3 -B scripts/r14/security.py --repo "$PWD" --output "$EVIDENCE/security" || echo HOLD_SECURITY_SCAN
python3 -B scripts/r14/acceptance.py --repo "$PWD" --evidence "$EVIDENCE" --security "$EVIDENCE/security" --require-mapped
echo "R14_HOSTED_RUNNER_RECEIPT_SHA256=$(sha256sum "$EVIDENCE/runner-evidence.json"|awk '{print $1}')"
echo "R14_HOSTED_SECURITY_RECEIPT_SHA256=$(sha256sum "$EVIDENCE/security/security.json"|awk '{print $1}')"
echo "R14_HOSTED_ACCEPTANCE_SHA256=$(sha256sum "$EVIDENCE/acceptance.json"|awk '{print $1}')"
echo PASS_HOSTED_MAPPED_KERNEL_EVIDENCE_NOT_FULL_RELEASE
echo HOLD_RELEASE_OPEN_CASES_INDEPENDENT_REVIEW_AND_PROVENANCE
