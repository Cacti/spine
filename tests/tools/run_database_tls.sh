#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Cacti Group
# SPDX-License-Identifier: LGPL-2.1-or-later
# Disposable certificates and databases; no production endpoints or credentials.
set -euo pipefail
tls_binary="${SPINE_TLS_TEST_BINARY:-./test_spine_regressions}"
tls_image="${SPINE_TLS_DATABASE_IMAGE:-mirror.gcr.io/library/mariadb:10.11}"
tls_evidence="${SPINE_TLS_EVIDENCE_DIR:-tls-evidence}"
mkdir -p "$tls_evidence"
tls_directory="$(mktemp -d "${TMPDIR:-/tmp}/spine-database-tls.XXXXXX")"
tls_names=("spine-tls-trusted-$$" "spine-tls-wrong-name-$$" "spine-tls-plaintext-$$")
cleanup_tls() {
    status=$?
    for name in "${tls_names[@]}"; do
        docker logs "$name" > "$tls_evidence/$name.log" 2>&1 || true
        docker rm -f "$name" >/dev/null 2>&1 || true
    done
    rm -rf -- "$tls_directory"
    exit "$status"
}
trap cleanup_tls EXIT
# These keys are generated solely for the isolated test, never checked in.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Spine-Test-CA \
    -keyout "$tls_directory/ca.key" -out "$tls_directory/ca.pem" > "$tls_evidence/certificates.log" 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Spine-Untrusted-CA \
    -keyout "$tls_directory/untrusted.key" -out "$tls_directory/untrusted.pem" >> "$tls_evidence/certificates.log" 2>&1
for identity in trusted wrong-name; do
    openssl req -new -newkey rsa:2048 -nodes -subj /CN=spine-test.invalid \
        -keyout "$tls_directory/$identity.key" -out "$tls_directory/$identity.csr" >> "$tls_evidence/certificates.log" 2>&1
    if [[ "$identity" == trusted ]]; then
        printf 'subjectAltName=IP:127.0.0.1\n' > "$tls_directory/extensions"
    else
        printf 'subjectAltName=DNS:wrong-name.invalid\n' > "$tls_directory/extensions"
    fi
    openssl x509 -req -days 1 -in "$tls_directory/$identity.csr" \
        -CA "$tls_directory/ca.pem" -CAkey "$tls_directory/ca.key" -CAcreateserial \
        -extfile "$tls_directory/extensions" -out "$tls_directory/$identity.pem" >> "$tls_evidence/certificates.log" 2>&1
done
# The database image drops privileges; expose only disposable server material.
chmod 755 "$tls_directory"
chmod 644 "$tls_directory/trusted.key" "$tls_directory/wrong-name.key"
ports=()
for index in 0 1 2; do
    options=(--skip-ssl)
    if [[ "$index" -lt 2 ]]; then
        identity=trusted
        [[ "$index" == 0 ]] || identity=wrong-name
        options=(--ssl-ca=/certs/ca.pem "--ssl-cert=/certs/$identity.pem"
            "--ssl-key=/certs/$identity.key" --tls-version=TLSv1.2
            --ssl-cipher=ECDHE-RSA-AES128-GCM-SHA256)
    fi
    docker run -d --name "${tls_names[index]}" -p 127.0.0.1::3306 \
        -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 -e MARIADB_DATABASE=spine_regressions \
        -v "$tls_directory:/certs:ro" "$tls_image" "${options[@]}" >/dev/null
done
for index in 0 1 2; do
    ready=0
    for attempt in {1..60}; do
        if docker exec "${tls_names[index]}" mariadb --protocol=TCP -h127.0.0.1 -uroot -e 'SELECT 1' >/dev/null 2>&1; then
            ready=1
            break
        fi
        if [[ "$attempt" == 60 ]]; then
            printf 'TLS fixture did not become ready: %s\n' "${tls_names[index]}" >&2
        fi
        sleep 1
    done
    [[ "$ready" == 1 ]]
    mapping="$(docker port "${tls_names[index]}" 3306/tcp)"
    ports+=("${mapping##*:}")
done
SPINE_TEST_TLS_CA="$tls_directory/ca.pem" \
SPINE_TEST_TLS_UNTRUSTED_CA="$tls_directory/untrusted.pem" \
SPINE_TEST_TLS_PORT="${ports[0]}" \
SPINE_TEST_TLS_WRONG_NAME_PORT="${ports[1]}" \
SPINE_TEST_TLS_PLAINTEXT_PORT="${ports[2]}" \
    "$tls_binary" --database-tls | tee "$tls_evidence/contracts.log"
grep -Fq 'production database TLS trust, identity, protocol, cipher and downgrade contracts passed' "$tls_evidence/contracts.log"
# The binary, configured as an operator would configure it: verify-full with
# the trusted CA connects and polls, while an untrusted CA, a certificate for
# another name and a plaintext server under a required mode all stop spine.
tls_spine="${SPINE_TLS_SPINE_BINARY:-./spine}"
# Every server gets the fixtures and the account, so a refused connection can
# only be the TLS policy at work.
for name in "${tls_names[@]}"; do
    for fixture in tests/fixtures/configuration.sql tests/fixtures/poller.sql; do
        docker exec -i "$name" mariadb -uroot spine_regressions < "$fixture"
    done
    # Public fixture credentials for this disposable server only.
    docker exec "$name" mariadb -uroot -e "REPLACE INTO spine_regressions.poller (id,threads) VALUES (1,1); \
        CREATE USER 'spine_tls'@'%' IDENTIFIED BY 'regression-only'; \
        GRANT SELECT, INSERT, UPDATE, DELETE ON spine_regressions.* TO 'spine_tls'@'%'"
done
run_tls_spine() {
    local name="$1" port="$2" mode="$3" ca="$4" expected="$5" status=0
    printf 'DB_Host 127.0.0.1\nDB_Database spine_regressions\nDB_User spine_tls\nDB_Pass regression-only\nDB_Port %s\nDB_SSL_Mode %s\n' \
        "$port" "$mode" > "$tls_directory/spine.conf"
    if [[ -n "$ca" ]]; then
        printf 'DB_SSL_CA %s\nDB_SSL_MinVersion TLSv1.2\n' "$ca" >> "$tls_directory/spine.conf"
    fi
    "$tls_spine" --conf "$tls_directory/spine.conf" -p 1 -t 1 --mode=online -O poller_interval:5 -S -V 1 \
        > "$tls_evidence/spine-$name.log" 2>&1 || status=$?
    if [[ "$expected" == pass && "$status" != 0 ]] || [[ "$expected" == fail && "$status" == 0 ]] ||
        { [[ -n "${6:-}" ]] && ! grep -Eq "$6" "$tls_evidence/spine-$name.log"; }; then
        printf 'spine %s: expected %s, exit status %s\n' "$name" "$expected" "$status" >&2
        cat "$tls_evidence/spine-$name.log" >&2
        return 1
    fi
}
run_tls_spine trusted "${ports[0]}" verify-full "$tls_directory/ca.pem" pass
# MariaDB Connector/C reports a refused handshake as "TLS/SSL error" and
# libmysqlclient as "SSL connection error"; either proves TLS refused it.
tls_refused='TLS/SSL error|SSL connection error'
run_tls_spine untrusted-ca "${ports[0]}" verify-full "$tls_directory/untrusted.pem" fail "$tls_refused"
run_tls_spine wrong-name "${ports[1]}" verify-full "$tls_directory/ca.pem" fail "$tls_refused"
# The plaintext server accepts the same account without a TLS policy, so
# only the required mode can refuse it.
run_tls_spine plaintext-allowed "${ports[2]}" legacy "" pass
run_tls_spine plaintext "${ports[2]}" required "$tls_directory/ca.pem" fail
echo 'spine binary database TLS trust, identity and downgrade checks passed'
