#!/bin/bash
set -euo pipefail
set +x
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_REPOSITORY:-}" == piyushdaiya/finserv-agent-gateway ]] || exit 2
[[ "${R14_POSTGRES_IMAGE:-}" == postgres@sha256:1c59e2c3c818eaa0f0628f695b36e7c9e362d6b219b36a54a32df645cbd7e1af ]] || { echo HOLD_EXISTING_POSTGRES_PIN; exit 2; }
bash scripts/ci/bootstrap-source.sh
[[ -z "$(git status --porcelain)" ]]
TREE="$(git write-tree)"
echo "HOSTED_R2B2_TREE=$TREE"
ROOT="$(mktemp -d "${RUNNER_TEMP:?}/r2b2.XXXXXX")"
python3 -m venv "$ROOT/python"
source "$ROOT/python/bin/activate"
python -m pip install --disable-pip-version-check --no-deps 'PyYAML==6.0.3' 'jsonschema==4.26.0' 'attrs==26.2.0' 'jsonschema-specifications==2025.9.1' 'referencing==0.37.0' 'rpds-py==2026.12.2' 'typing_extensions==4.15.0'
python -m pip check
rand() { python -c 'import secrets;print(secrets.token_hex(32))'; }
R1PASS="$(rand)"; ADMINPASS="$(rand)"; MIGPASS="$(rand)"; RUNPASS="$(rand)"
for value in "$R1PASS" "$ADMINPASS" "$MIGPASS" "$RUNPASS"; do echo "::add-mask::$value"; done
unset value
R1C=""; R2C=""
cleanup() { if [[ -n "$R1C" ]]; then docker stop "$R1C" >/dev/null 2>&1 || true; fi; if [[ -n "$R2C" ]]; then docker stop "$R2C" >/dev/null 2>&1 || true; fi; }
trap cleanup EXIT
export POSTGRES_PASSWORD="$R1PASS"
R1C="$(docker run -d --rm --name "r2b2-r1-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}" -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_USER=finserv_r11 -e POSTGRES_DB=finserv_r1_test_hosted "$R14_POSTGRES_IMAGE")"
export POSTGRES_PASSWORD="$ADMINPASS"
R2C="$(docker run -d --rm --name "r2b2-r2-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}" -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_USER=postgres -e POSTGRES_DB=finserv_r2b_test_0000000000000002 "$R14_POSTGRES_IMAGE")"
unset POSTGRES_PASSWORD ADMINPASS
for c in "$R1C" "$R2C"; do
  for attempt in $(seq 1 45); do docker exec "$c" pg_isready -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 2; done
  docker exec "$c" pg_isready -h 127.0.0.1 >/dev/null
done
docker exec -i "$R2C" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d finserv_r2b_test_0000000000000002 > "$ROOT/db-provision.log" 2>&1 <<SQL
CREATE ROLE finserv_r2b_migrator LOGIN PASSWORD '$MIGPASS' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE finserv_r2b_runtime LOGIN PASSWORD '$RUNPASS' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
REVOKE ALL ON DATABASE finserv_r2b_test_0000000000000002 FROM PUBLIC;
GRANT CONNECT,CREATE ON DATABASE finserv_r2b_test_0000000000000002 TO finserv_r2b_migrator;
GRANT CONNECT ON DATABASE finserv_r2b_test_0000000000000002 TO finserv_r2b_runtime;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
p1="$(docker port "$R1C" 5432/tcp | awk -F: '$1=="127.0.0.1"{print $2}')"
p2="$(docker port "$R2C" 5432/tcp | awk -F: '$1=="127.0.0.1"{print $2}')"
[[ "$p1" =~ ^[0-9]+$ && "$p2" =~ ^[0-9]+$ && "$p1" != "$p2" ]]
export FINSERV_R11_TEST_DSN="postgresql://finserv_r11:${R1PASS}@127.0.0.1:${p1}/finserv_r1_test_hosted?sslmode=disable"
export FINSERV_R2B_MIGRATOR_DSN="postgresql://finserv_r2b_migrator:${MIGPASS}@127.0.0.1:${p2}/finserv_r2b_test_0000000000000002?sslmode=disable"
export FINSERV_R2B_RUNTIME_DSN="postgresql://finserv_r2b_runtime:${RUNPASS}@127.0.0.1:${p2}/finserv_r2b_test_0000000000000002?sslmode=disable"
unset R1PASS MIGPASS RUNPASS
export R2B_QUAL_KEY_FILE="$ROOT/key"
python -c 'import os,secrets; p=os.environ["R2B_QUAL_KEY_FILE"]; f=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.write(f,secrets.token_bytes(32)); os.close(f)'
rc=0
python -B scripts/r2b/qualify_r2b2.py --hosted --repo "$PWD" --tree "$TREE" --output "$ROOT/evidence" || rc=$?
unset FINSERV_R11_TEST_DSN FINSERV_R2B_MIGRATOR_DSN FINSERV_R2B_RUNTIME_DSN R2B_QUAL_KEY_FILE
# Never print private history, credentials, or scanner logs. Hash-bound summary only.
if [[ -f "$ROOT/evidence/summary.json" ]]; then
  python - "$ROOT/evidence/summary.json" <<'PY'
import json,sys,hashlib,pathlib
p=pathlib.Path(sys.argv[1]);d=json.loads(p.read_text())
print("HOSTED_R2B2_SUMMARY_SHA256="+hashlib.sha256(p.read_bytes()).hexdigest())
print("HOSTED_R2B2_COVERAGE="+json.dumps(d["coverage"],sort_keys=True))
PY
fi
security=0
python -B scripts/r14/security.py --repo "$PWD" --output "$ROOT/security" || security=$?
[[ "$rc" == 0 && "$security" == 0 ]] || { echo HOLD_HOSTED_R2B2; exit 2; }
echo PASS_HOSTED_R2B2_RESTRICTED_EVIDENCE_NOT_FULL_CONTROL_CLOSURE
