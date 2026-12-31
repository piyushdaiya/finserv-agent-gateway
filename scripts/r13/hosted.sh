#!/bin/bash
# Runs only on an exact trusted-event GitHub-hosted checkout, never on OptiPlex.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo HOLD_HOSTED_ONLY; exit 2; }
[[ "${GITHUB_REPOSITORY:-}" == piyushdaiya/finserv-agent-gateway ]] || { echo HOLD_CANONICAL_REPO; exit 2; }
[[ "${R13_POSTGRES_IMAGE:-}" =~ ^postgres@sha256:[0-9a-f]{64}$ ]] || { echo HOLD_APPROVED_POSTGRES_REGISTRY_DIGEST_REQUIRED; exit 2; }
/bin/bash scripts/ci/bootstrap-source.sh
[[ "$(go version | awk '{print $3}')" == go1.26.7 ]] || exit 2
[[ "$(sha256sum go.sum|awk '{print $1}')" == 092c58bca6fe11238869064604a2e88ae692493c62ad3ef5b1f35261d79951e2 ]] || exit 2
[[ -z "$(git status --porcelain)" ]] || exit 2
EVIDENCE="$(mktemp -d "${RUNNER_TEMP:?}/r13-evidence.XXXXXX")"
git write-tree > "$EVIDENCE/candidate-tree.txt"
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOFLAGS=-mod=readonly GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
# Pin Python validation-only dependencies to the previously recorded Mac
# versions; typing_extensions covers the Linux runner's older Python.
python3 -m venv "$EVIDENCE/python"
source "$EVIDENCE/python/bin/activate"
python3 -m pip install --disable-pip-version-check --no-deps \
  'PyYAML==6.0.3' 'jsonschema==4.26.0' 'attrs==26.2.0' \
  'jsonschema-specifications==2025.9.1' 'referencing==0.37.0' \
  'rpds-py==2026.12.2' 'typing_extensions==4.15.0'
python3 -m pip check
python3 -B scripts/r1/qualify_contracts.py .
go mod download all
go mod verify
[[ "$(sha256sum go.sum|awk '{print $1}')" == 092c58bca6fe11238869064604a2e88ae692493c62ad3ef5b1f35261d79951e2 ]] || exit 2
export GOPROXY=off
[[ -z "$(gofmt -l internal/kernel)" ]] || exit 2
go vet ./...
go test -json -count=1 ./... > "$EVIDENCE/unit-json.log"
go test -race -count=1 ./...
for target in FuzzStrictDecode FuzzPolicyLoad FuzzR11EvidenceParser FuzzR12Evidence FuzzR13History; do
  go test ./internal/kernel -run='^$' -list="^${target}$" | grep -Fx "$target"
  go test ./internal/kernel -run='^$' -fuzz="^${target}$" -fuzztime=30s -parallel=2
done
# A dedicated hosted container; no existing database or host configuration touched.
name="finserv-r13-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
PASS="$(python3 -c 'import secrets;print(secrets.token_hex(32))')"
echo "::add-mask::$PASS"
export POSTGRES_PASSWORD="$PASS"
container="$(docker run -d --rm --name "$name" -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_USER=finserv_r13 -e POSTGRES_DB=finserv_r1_test_hosted "$R13_POSTGRES_IMAGE")"
trap 'docker stop "$container" >/dev/null 2>&1 || true' EXIT
unset POSTGRES_PASSWORD
for attempt in $(seq 1 30); do docker exec "$container" pg_isready -U finserv_r13 -d finserv_r1_test_hosted >/dev/null 2>&1 && break; sleep 2; done
docker exec "$container" pg_isready -U finserv_r13 -d finserv_r1_test_hosted >/dev/null
port="$(docker port "$container" 5432/tcp | awk -F: '$1=="127.0.0.1" {print $2}')"
[[ "$port" =~ ^[0-9]+$ ]] || exit 2
export FINSERV_R11_TEST_DSN="postgresql://finserv_r13:${PASS}@127.0.0.1:${port}/finserv_r1_test_hosted?sslmode=disable"
unset PASS
R13_REPLAY_FIXTURE_WRITE="$EVIDENCE/synthetic-history.private.json" go test -json -count=1 -run='^TestPostgresR1[123]' ./internal/kernel > "$EVIDENCE/postgres-json.log"
go test -json -race -count=1 -run='^TestPostgresR1[123]' ./internal/kernel > "$EVIDENCE/postgres-race-json.log"
go test -count=1 -covermode=atomic -coverprofile="$EVIDENCE/coverage.out" ./...
go tool cover -func="$EVIDENCE/coverage.out" | tail -1
unset FINSERV_R11_TEST_DSN
# Denial canary proves the seccomp filter in the actual child process.
R13_REPLAY_FIXTURE_READ="$EVIDENCE/synthetic-history.private.json" python3 -B scripts/r13/offline_exec.py go test -json -count=1 -run='^TestR13OfflineReplayArtifact$' ./internal/kernel > "$EVIDENCE/offline-json.log" || mv "$EVIDENCE/offline-json.log" "$EVIDENCE/offline-hold.log"
python3 -B scripts/r13/security.py --repo "$PWD" --output "$EVIDENCE/security" || echo HOLD_LOCAL_SECURITY_SCAN
python3 -B scripts/r13/acceptance.py --repo "$PWD" --evidence "$EVIDENCE" --security "$EVIDENCE/security" --require-complete
# Even all 76 local/hosted assertions cannot waive independent provenance/review.
echo HOLD_RELEASE_REVIEW_AND_PROVENANCE_REQUIRED
exit 2
