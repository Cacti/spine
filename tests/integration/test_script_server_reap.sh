#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Project contributor history: CONTRIBUTORS.md.
# Integration test for the PHP script-server reap fix in php_close().
#
# Bug: php_close() sent SIGTERM but never waitpid()'d the child, so each
# script-server shutdown left a <defunct> zombie.  Fix: reap with waitpid()
# and reset php_pid.  This test drives a real poll against a script-server
# data source (poller_item.action = POLLER_ACTION_PHP_SCRIPT_SERVER = 2) and
# asserts no zombie php child survives the run. With one script server, two
# more data sources answer out of step: one with a stray line after its value
# was read, one with two lines. Spine must restart the server each time, so
# neither extra line is read as the next data source's value.
#
# Requires docker compose. The checked-in fixture supplies PHP and the minimal
# script-server protocol needed to exercise the real Spine process lifecycle.
#
# Usage: ./tests/integration/test_script_server_reap.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export COMPOSE_PROJECT_NAME=${SPINE_TEST_PROJECT:-spine-script-server-reap-$$}
COMPOSE=(docker compose -f "$REPO_ROOT/tests/snmpv3/docker-compose.yml")
PASS=0
FAIL=0

pass() { echo "  PASS: $*"; PASS=$((PASS+1)); }
fail() { echo "  FAIL: $*"; FAIL=$((FAIL+1)); }

# ---------------------------------------------------------------------------
# Preconditions: docker, the compose fixture, and a PHP-capable spine image.
# ---------------------------------------------------------------------------
command -v docker >/dev/null 2>&1 || { echo "FAIL: docker not installed"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "FAIL: docker compose plugin not available"; exit 1; }

echo ""
echo "=== Setup: build spine image and probe for PHP ==="
"${COMPOSE[@]}" build spine >/dev/null 2>&1 \
	|| { echo "FAIL: spine image failed to build"; exit 1; }

# The script server execs PHP; without it the action=2 path cannot run.
if ! "${COMPOSE[@]}" run --rm --no-deps --entrypoint sh spine \
		-c 'command -v php >/dev/null 2>&1'; then
	echo "FAIL: spine runtime image has no PHP" >&2
	exit 1
fi

cleanup() {
	echo ""
	echo "=== Cleanup ==="
	"${COMPOSE[@]}" down -v --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

"${COMPOSE[@]}" up -d db snmpd >/dev/null 2>&1

# Wait for seed data.
elapsed=0
while [[ $elapsed -lt 120 ]]; do
	count=$("${COMPOSE[@]}" exec -T db mariadb --protocol=TCP -h127.0.0.1 -uspine -pspine cacti \
		-N -e "SELECT COUNT(*) FROM host;" 2>/dev/null || echo "0")
	if [[ "$count" -gt 0 ]] && "${COMPOSE[@]}" exec -T snmpd \
		snmpget -v3 -u testuser -l authPriv -a SHA-256 -A authpass1234 \
		-x AES -X privpass1234 localhost:1161 .1.3.6.1.2.1.1.3.0 >/dev/null 2>&1; then
		break
	fi
	sleep 3; elapsed=$((elapsed + 3))
done
[[ $elapsed -lt 120 ]] || { fail "database and SNMP agent did not become ready"; exit 1; }
pass "infrastructure ready"

"${COMPOSE[@]}" exec -T db mariadb --protocol=TCP -h127.0.0.1 -uspine -pspine cacti -e "
INSERT INTO settings (name, value) VALUES
  ('path_webroot', '/opt/cacti'),
  ('path_php_binary', '/usr/bin/php'),
  ('php_servers', '1')
ON DUPLICATE KEY UPDATE value = VALUES(value);
" 2>/dev/null
pass "PHP script-server settings seeded"

# ---------------------------------------------------------------------------
# Seed a script-server data source (action=2) for host 1.
# ---------------------------------------------------------------------------
echo ""
echo "=== Seed script-server poller_item (action=2) ==="
"${COMPOSE[@]}" exec -T db mariadb --protocol=TCP -h127.0.0.1 -uspine -pspine cacti -e "
INSERT IGNORE INTO poller_item (
  local_data_id, host_id, action, hostname,
  rrd_name, rrd_path, rrd_num, rrd_step, arg1, deleted, poller_id
) VALUES (
  897, 1, 2, 'localhost',
  'sslate', '/dev/null', 1, 300, 'ss_test.php ss_late 1', '', 1
), (
  898, 1, 1, 'localhost',
  'pause', '/dev/null', 1, 300, '/bin/sleep 1', '', 1
), (
  899, 1, 2, 'localhost',
  'ssmulti', '/dev/null', 1, 300, 'ss_test.php ss_multi 1', '', 1
), (
  900, 1, 2, 'localhost',
  'ss', '/dev/null', 1, 300, 'ss_test.php ss_value 1', '', 1
);" 2>/dev/null
pass "script-server poller_items seeded"

# ---------------------------------------------------------------------------
# Poll: spine starts the script server, then php_close() must reap it.
# Run inside one container so we can inspect its process table afterward.
# ---------------------------------------------------------------------------
echo ""
echo "=== Poll and check for zombie php children ==="

set +e
poll_out=$("${COMPOSE[@]}" run --rm -T --entrypoint sh spine -s 2>&1 <<'SPINE_TEST_POLL'
	/usr/local/bin/spine --conf=/etc/spine/spine.conf -f 1 -l 1 -S
	poller_status=$?
	echo "---PROCTABLE---"
	ps -eo pid,ppid,stat,comm 2>/dev/null || true
	exit "$poller_status"
SPINE_TEST_POLL
)
poll_status=$?
set -e
echo "$poll_out"

if [[ $poll_status -ne 0 ]]; then
	fail "spine exited with status $poll_status during script-server poll"
elif echo "$poll_out" | grep -qi "segfault\|SIGSEGV\|Aborted"; then
	fail "spine crashed during script-server poll"
else
	pass "spine completed script-server poll without crash"
fi

# A reaped child leaves no <defunct>/Z-state php entry.
proctable=$(echo "$poll_out" | sed -n '/---PROCTABLE---/,$p')
if echo "$proctable" | grep -Ei '<defunct>|[[:space:]]Z[[:space:]+]*[[:space:]]php'; then
	fail "zombie php child remained after poll (php_close reap regression)"
else
	pass "no zombie php child after poll"
fi

value=$("${COMPOSE[@]}" exec -T db mariadb --protocol=TCP -h127.0.0.1 -uspine -pspine cacti -N -B \
	-e "SELECT output FROM poller_output WHERE local_data_id = 900 LIMIT 1;" 2>/dev/null)
if [[ $value == 42 ]]; then
	pass "script-server command returned and stored 42"
else
	fail "script-server command did not store 42 (got '$value')"
fi

# Items are polled in local_data_id order on the one server. 897's stray line
# arrives during 898's pause and would be read as 899's answer, and 899's
# second line as 900's, if spine kept a server whose replies fell out of step.
stored_output() {
	"${COMPOSE[@]}" exec -T db mariadb --protocol=TCP -h127.0.0.1 -uspine -pspine cacti -N -B \
		-e "SELECT output FROM poller_output WHERE local_data_id = $1 LIMIT 1;" 2>/dev/null
}
late=$(stored_output 897)
multi=$(stored_output 899)
if [[ $late == 17 ]]; then
	pass "the answer read before a stray line was stored"
else
	fail "the answer read before a stray line was stored as '$late', expected 17"
fi
if [[ $multi == U ]]; then
	pass "a multi-line script-server answer was stored as U"
else
	fail "a multi-line script-server answer was stored as '$multi', expected U"
fi
if echo "$poll_out" | grep -q "sent output nobody asked for"; then
	pass "spine restarted the server that sent a stray line before the next request"
else
	fail "spine did not report the stray script-server line"
fi
if echo "$poll_out" | grep -q "sent more than one response line"; then
	pass "spine restarted the server that answered with more than one line"
else
	fail "spine did not report the multi-line script-server answer"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo "=== Results: ${PASS} passed, ${FAIL} failed ==="
[[ $FAIL -eq 0 ]]
