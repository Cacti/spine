/*
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * Project contributor history: CONTRIBUTORS.md.
 */

/* SNMPv3 session construction.
 *
 * The security-level predicates and the session they drive both need coverage:
 * the session also has to install the right
 * auth protocol and refuse a configuration it cannot honour. Those decisions
 * live in snmp_host_init(), and until now nothing exercised them.
 *
 * The shipped snmp.c is compiled into this test with snmp_sess_open()
 * intercepted. That captures the completed structure before any engine-ID
 * discovery or network I/O and keeps the assertions deterministic.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include <errno.h>
#include <string.h>
#include <stdlib.h>

#include "internal/common.h"
#include "app/spine.h"
#include "poller/poller.h"
#include <net-snmp/library/large_fd_set.h>

static int captured_security_level;
static size_t captured_auth_key_len;
static size_t captured_priv_key_len;
static size_t captured_auth_proto_len;
static size_t captured_priv_proto_len;
static unsigned char captured_auth_key[USM_AUTH_KU_LEN];
static unsigned char captured_priv_key[USM_PRIV_KU_LEN];
static oid captured_auth_proto[MAX_OID_LEN];
static oid captured_priv_proto[MAX_OID_LEN];
typedef enum {
	REPLY_NONE,
	REPLY_EMPTY,
	REPLY_SCALAR,
	REPLY_AGENT_ERROR,
	REPLY_NAMELESS,
	REPLY_NOSUCH_INSTANCE,
	REPLY_END_OF_MIB,
	REPLY_OVERSIZED
} test_reply_kind_t;

static int reply_status;
static test_reply_kind_t reply_kind;
static int request_calls;
static int request_command;

static int cleanup_cancellation_state;
static int capture_snmp_sess_close(void *session);
static void *capture_snmp_sess_open(struct snmp_session *session);
static int capture_synch_response(void *session, netsnmp_pdu *request, netsnmp_pdu **response);
static int capture_snmp_sess_synch_response(void *session, struct snmp_pdu *request,
	struct snmp_pdu **response);
static bool check_request_lock;
static bool expect_serialized_request;
static int captured_request_status;
static struct snmp_session captured_request_session;
static struct snmp_session *capture_snmp_sess_session(void *session);
static int capture_snmp_sess_send(void *session, struct snmp_pdu *request);
static int v3_send_calls;
static int v3_send_result;
static int v3_select_count;
static int v3_select_errno;

static int capture_select_info2_flags(void *sessp, int *numfds, netsnmp_large_fd_set *fdset,
	struct timeval *timeout, int *block, int flags) {
	(void) sessp;
	(void) fdset;
	(void) timeout;
	(void) flags;
	if (numfds != NULL) *numfds = 0;
	if (block != NULL) *block = 0;
	return 1;
}

static int capture_large_fd_select(int numfds, netsnmp_large_fd_set *readfds,
	netsnmp_large_fd_set *writefds, netsnmp_large_fd_set *exceptfds, struct timeval *timeout) {
	(void) numfds;
	(void) readfds;
	(void) writefds;
	(void) exceptfds;
	(void) timeout;
	/* The wait for a reply must not hold the lock other v3 sessions need. */
	assert_int_equal(thread_mutex_trylock(LOCK_SNMP), 0);
	thread_mutex_unlock(LOCK_SNMP);
	errno = v3_select_errno;
	return v3_select_count;
}

static int v3_read_calls;
static int v3_timeout_calls;

/* Delivers the reply or timeout a real session would report from inside
 * snmp_sess_read2() or snmp_sess_timeout(). */
static void deliver_v3_outcome(void *sessp, int operation) {
	struct snmp_session *session = capture_snmp_sess_session(sessp);
	struct snmp_pdu *response = NULL;

	assert_non_null(session->callback);
	if (operation == NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE) {
		response = snmp_pdu_create(SNMP_MSG_RESPONSE);
		assert_non_null(response);
		response->reqid = 46;
	}
	assert_int_equal(session->callback(operation, session, 46, response, session->callback_magic), 1);
	if (response != NULL) snmp_free_pdu(response);
}

/* Net-SNMP parses a v3 reply through USM, so the read holds LOCK_SNMP. */
static int capture_snmp_sess_read2(void *sessp, netsnmp_large_fd_set *fdset) {
	(void) fdset;
	v3_read_calls++;
	assert_int_equal(thread_mutex_trylock(LOCK_SNMP), EBUSY);
	deliver_v3_outcome(sessp, NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE);
	return 0;
}

/* A retransmission rebuilds the v3 message, so the timeout holds it too. */
static void capture_snmp_sess_timeout(void *sessp) {
	v3_timeout_calls++;
	assert_int_equal(thread_mutex_trylock(LOCK_SNMP), EBUSY);
	deliver_v3_outcome(sessp, NETSNMP_CALLBACK_OP_TIMED_OUT);
}

static void capture_fdset_init(netsnmp_large_fd_set *fdset, int size) {
	(void) fdset;
	(void) size;
}

static void capture_fdset_cleanup(netsnmp_large_fd_set *fdset) {
	(void) fdset;
}

#define snmp_sess_close capture_snmp_sess_close
#define snmp_sess_open capture_snmp_sess_open
#define snmp_sess_synch_response capture_snmp_sess_synch_response
#define snmp_sess_session capture_snmp_sess_session
#define snmp_sess_send capture_snmp_sess_send
#define snmp_sess_select_info2_flags capture_select_info2_flags
#define netsnmp_large_fd_set_select capture_large_fd_select
#define netsnmp_large_fd_set_init capture_fdset_init
#define netsnmp_large_fd_set_cleanup capture_fdset_cleanup
#define snmp_sess_read2 capture_snmp_sess_read2
#define snmp_sess_timeout capture_snmp_sess_timeout
#include "../../src/snmp/session.c"
#include "../../src/snmp/requests.c"
#include "../../src/snmp/response.c"
#undef snmp_sess_timeout
#undef snmp_sess_read2
#undef netsnmp_large_fd_set_cleanup
#undef netsnmp_large_fd_set_init
#undef netsnmp_large_fd_set_select
#undef snmp_sess_select_info2_flags
#undef snmp_sess_send
#undef snmp_sess_close
#undef snmp_sess_open
#undef snmp_sess_synch_response
#undef snmp_sess_session

/* Only v3 sessions enter USM, so only they may hold LOCK_SNMP. */
static void assert_snmp_lock_for_version(long version) {
	int lock_status = thread_mutex_trylock(LOCK_SNMP);
	int cancellation_state;

	if (lock_status == 0) thread_mutex_unlock(LOCK_SNMP);
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancellation_state);
	pthread_setcancelstate(cancellation_state, NULL);
	assert_int_equal(lock_status, version == SNMP_VERSION_3 ? EBUSY : 0);
	if (version == SNMP_VERSION_3) assert_int_equal(cancellation_state, PTHREAD_CANCEL_DISABLE);
}

/* A v3 send runs under LOCK_SNMP. Failing it ends the request before any
 * wait, which is all the lock contract needs; the wait itself is covered by
 * test_snmpv3_parallel_wait against real sessions. */
static int capture_snmp_sess_send(void *session, struct snmp_pdu *request) {
	(void) session;
	v3_send_calls++;
	assert_snmp_lock_for_version(SNMP_VERSION_3);
	assert_ptr_equal(captured_request_session.callback, snmp_wait_input);
	if (v3_send_result != 0 && request != NULL) request->reqid = 46;
	return v3_send_result;
}

static struct snmp_session *capture_snmp_sess_session(void *session) {
	return session == NULL ? NULL : &captured_request_session;
}

static int capture_synch_response(void *session, netsnmp_pdu *request, netsnmp_pdu **response) {
	static const oid walked[] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
	oid name[MAX_OID_LEN];
	size_t name_length = sizeof(walked) / sizeof(walked[0]);
	static u_char oversized[RESULTS_BUFFER + 512];
	long value = 42;

	assert_ptr_equal(session, (void *) (uintptr_t) 1);
	assert_non_null(request);
	assert_non_null(request->variables);
	request_command = request->command;
	request_calls++;
	/* A GET reply names the OID that was asked for; every GETNEXT here gets the
	 * same one, so a walk stops increasing. */
	memcpy(name, walked, sizeof(walked));
	if (request->command == SNMP_MSG_GET) {
		name_length = request->variables->name_length;
		memcpy(name, request->variables->name, name_length * sizeof(oid));
	}
	/* Match Net-SNMP ownership, including a failed/timeout send. */
	snmp_free_pdu(request);
	*response = NULL;
	if (reply_kind == REPLY_NONE) return reply_status;
	*response = snmp_pdu_create(SNMP_MSG_RESPONSE);
	assert_non_null(*response);
	(*response)->errstat = SNMP_ERR_NOERROR;
	(*response)->errindex = 0;
	if (reply_kind == REPLY_SCALAR || reply_kind == REPLY_NAMELESS || reply_kind == REPLY_NOSUCH_INSTANCE || reply_kind == REPLY_END_OF_MIB) {
		u_char type = reply_kind == REPLY_NOSUCH_INSTANCE ? SNMP_NOSUCHINSTANCE : reply_kind == REPLY_END_OF_MIB ? SNMP_ENDOFMIBVIEW
																												 : ASN_INTEGER;
		const u_char *contents = type == ASN_INTEGER ? (const u_char *) &value : NULL;
		size_t length = type == ASN_INTEGER ? sizeof(value) : 0;

		assert_non_null(snmp_pdu_add_variable(*response, name, name_length, type, contents, length));
		if (reply_kind == REPLY_NAMELESS) {
			/* Short OIDs use the varbind's inline name storage. */
			if ((*response)->variables->name != (*response)->variables->name_loc) {
				SNMP_FREE((*response)->variables->name);
			}
			(*response)->variables->name = NULL;
			(*response)->variables->name_length = 0;
		}
	}
	if (reply_kind == REPLY_OVERSIZED) {
		/* A string longer than RESULTS_BUFFER makes snprint_value() fail. */
		memset(oversized, 'a', sizeof(oversized));
		assert_non_null(snmp_pdu_add_variable(*response, name, name_length, ASN_OCTET_STR, oversized, sizeof(oversized)));
	}
	if (reply_kind == REPLY_AGENT_ERROR) (*response)->errstat = SNMP_ERR_GENERR;
	return reply_status;
}

static void *capture_snmp_sess_open(struct snmp_session *session) {
	assert_snmp_lock_for_version(session->version);
	captured_security_level = session->securityLevel;
	captured_auth_key_len = session->securityAuthKeyLen;
	captured_priv_key_len = session->securityPrivKeyLen;
	captured_auth_proto_len = session->securityAuthProtoLen;
	captured_priv_proto_len = session->securityPrivProtoLen;
	assert_true(captured_auth_key_len <= sizeof(captured_auth_key));
	assert_true(captured_priv_key_len <= sizeof(captured_priv_key));
	assert_true(captured_auth_proto_len <= MAX_OID_LEN);
	assert_true(captured_priv_proto_len <= MAX_OID_LEN);
	if (captured_auth_key_len > 0) {
		memcpy(captured_auth_key, session->securityAuthKey, captured_auth_key_len);
	}
	if (captured_priv_key_len > 0) {
		memcpy(captured_priv_key, session->securityPrivKey, captured_priv_key_len);
	}
	if (captured_auth_proto_len > 0) {
		assert_non_null(session->securityAuthProto);
		memcpy(captured_auth_proto, session->securityAuthProto,
			captured_auth_proto_len * sizeof(*captured_auth_proto));
	}
	if (captured_priv_proto_len > 0) {
		assert_non_null(session->securityPrivProto);
		memcpy(captured_priv_proto, session->securityPrivProto,
			captured_priv_proto_len * sizeof(*captured_priv_proto));
	}
	return (void *) (uintptr_t) 1;
}

static int capture_snmp_sess_synch_response(void *session, struct snmp_pdu *request,
	struct snmp_pdu **response) {
	int lock_status;
	int cancellation_state;

	if (!check_request_lock) {
		return capture_synch_response(session, request, response);
	}
	*response = NULL;
	lock_status = thread_mutex_trylock(LOCK_SNMP);
	if (lock_status == 0) {
		thread_mutex_unlock(LOCK_SNMP);
	}
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancellation_state);
	pthread_setcancelstate(cancellation_state, NULL);
	assert_int_equal(lock_status, expect_serialized_request ? EBUSY : 0);
	assert_int_equal(cancellation_state,
		expect_serialized_request ? PTHREAD_CANCEL_DISABLE : PTHREAD_CANCEL_ENABLE);
	return captured_request_status;
}

static int session_reset(void **state) {
	(void) state;
	check_request_lock = FALSE;
	memset(&captured_request_session, 0, sizeof(captured_request_session));
	v3_send_calls = 0;
	v3_send_result = 0;
	v3_select_count = 0;
	v3_select_errno = 0;
	config_defaults();
	init_mutexes();
	set.snmp.snmp_retries = 1;
	captured_security_level = -1;
	captured_auth_key_len = 0;
	captured_priv_key_len = 0;
	captured_auth_proto_len = 0;
	captured_priv_proto_len = 0;
	reply_status = STAT_SUCCESS;
	reply_kind = REPLY_NONE;
	request_calls = 0;
	request_command = 0;
	memset(captured_auth_key, 0, sizeof(captured_auth_key));
	memset(captured_priv_key, 0, sizeof(captured_priv_key));
	memset(captured_auth_proto, 0, sizeof(captured_auth_proto));
	memset(captured_priv_proto, 0, sizeof(captured_priv_proto));
	return 0;
}

static int capture_snmp_sess_close(void *session) {
	int cancellation_state;

	assert_non_null(session);
	assert_snmp_lock_for_version(captured_request_session.version);
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancellation_state);
	pthread_setcancelstate(cancellation_state, NULL);
	cleanup_cancellation_state = cancellation_state;
	return 1;
}

static void test_cleanup_restores_cancellation_and_unlocks(void **state) {
	const long versions[] = {SNMP_VERSION_3, SNMP_VERSION_2c, SNMP_VERSION_1};
	int original_state;
	int restored_state;
	int session = 0;

	(void) state;
	for (size_t index = 0; index < sizeof(versions) / sizeof(versions[0]); index++) {
		captured_request_session.version = versions[index];
		pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &original_state);
		snmp_host_cleanup(&session);
		pthread_setcancelstate(original_state, &restored_state);
		assert_int_equal(restored_state, PTHREAD_CANCEL_ENABLE);
		assert_int_equal(cleanup_cancellation_state,
			versions[index] == SNMP_VERSION_3 ? PTHREAD_CANCEL_DISABLE : PTHREAD_CANCEL_ENABLE);
		assert_int_equal(thread_mutex_trylock(LOCK_SNMP), 0);
		thread_mutex_unlock(LOCK_SNMP);
	}
}

static int contains_nonzero(const unsigned char *value, size_t length) {
	size_t i;

	for (i = 0; i < length; i++) {
		if (value[i] != 0) {
			return TRUE;
		}
	}

	return FALSE;
}

static char *available_auth_protocol(void) {
	static char sha[] = "SHA";
	static char md5[] = "MD5";

	if (usm_lookup_auth_type(sha) > 0) {
		return sha;
	}
	if (usm_lookup_auth_type(md5) > 0) {
		return md5;
	}

	return NULL;
}

static char *available_priv_protocol(void) {
	static char aes[] = "AES";
	static char des[] = "DES";

	if (usm_lookup_priv_type(aes) >= 0) {
		return aes;
	}
	if (usm_lookup_priv_type(des) >= 0) {
		return des;
	}

	return NULL;
}

/* Returns the securityLevel of the session spine builds, or -1 when it
   refuses to build one. */
static int level_for(char *auth_protocol, char *auth_password,
	char *priv_protocol, char *priv_passphrase) {
	char host[] = "127.0.0.1";
	char user[] = "snmpuser";
	char ctx[] = "";
	char eid[] = "";
	void *sessp;

	const snmp_connection_t options = {
		.host_id = 1, .hostname = host, .snmp_version = 3, .snmp_community = NULL, .snmp_username = user, .snmp_password = auth_password, .snmp_auth_protocol = auth_protocol, .snmp_priv_passphrase = priv_passphrase, .snmp_priv_protocol = priv_protocol, .snmp_context = ctx, .snmp_engine_id = eid, .snmp_port = 161, .snmp_timeout = 500};

	sessp = snmp_host_init(&options);

	if (sessp == NULL) {
		return -1;
	}

	return captured_security_level;
}

static void test_value_presence_contract(void **state) {
	(void) state;
	assert_false(spine_snmpv3_protocol_is_set(NULL));
	assert_false(spine_snmpv3_protocol_is_set(""));
	assert_false(spine_snmpv3_protocol_is_set("[None]"));
	assert_true(spine_snmpv3_protocol_is_set("SHA"));
	assert_false(spine_snmpv3_passphrase_is_set(NULL));
	assert_false(spine_snmpv3_passphrase_is_set(""));
	assert_true(spine_snmpv3_passphrase_is_set("[None]"));
}

static void test_security_level_contract(void **state) {
	(void) state;
	assert_int_equal(spine_snmpv3_security_level("[None]", "", "[None]", ""), SNMP_SEC_LEVEL_NOAUTH);
	assert_int_equal(spine_snmpv3_security_level("SHA", "authpass123", "[None]", ""), SNMP_SEC_LEVEL_AUTHNOPRIV);
	assert_int_equal(spine_snmpv3_security_level("SHA", "authpass123", "AES", "privpass123"), SNMP_SEC_LEVEL_AUTHPRIV);
	assert_int_equal(spine_snmpv3_security_level("SHA", "", "AES", "privpass123"), SNMP_SEC_LEVEL_NOAUTH);
}

/* Cacti writes "[None]" for an unselected protocol. A device with neither
   authentication nor privacy is noAuthNoPriv, not an error: this is the level
   that was unusable before #582. */
static void test_no_credentials_is_noauthnopriv(void **state) {
	char none[] = "[None]";
	char empty[] = "";

	(void) state;
	assert_int_equal(level_for(none, empty, none, empty), SNMP_SEC_LEVEL_NOAUTH);
}

/* Authentication without privacy is authNoPriv. This was also unusable before
   #582, because the key was only derived on the privacy path. */
static void test_auth_without_privacy_is_authnopriv(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char none[] = "[None]";
	char empty[] = "";
	const oid *expected_priv;
	size_t expected_priv_len;

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, none, empty), SNMP_SEC_LEVEL_AUTHNOPRIV);
	assert_true(captured_auth_key_len > 0);
	assert_true(contains_nonzero(captured_auth_key, captured_auth_key_len));
	expected_priv = usmNoPrivProtocol;
	expected_priv_len = OID_LENGTH(usmNoPrivProtocol);
	assert_int_equal(captured_priv_proto_len, expected_priv_len);
	assert_int_equal(snmp_oid_compare(captured_priv_proto, captured_priv_proto_len,
						 expected_priv, expected_priv_len),
		0);
}

static void test_auth_protocol_oids_match_the_selected_algorithms(void **state) {
	struct auth_case {
		char *name;
		const oid *expected;
		size_t expected_len;
	};
	const struct auth_case cases[] = {
#ifndef NETSNMP_DISABLE_MD5
		{"MD5", usmHMACMD5AuthProtocol, OID_LENGTH(usmHMACMD5AuthProtocol)},
#endif
		{"SHA", usmHMACSHA1AuthProtocol, OID_LENGTH(usmHMACSHA1AuthProtocol)},
#ifdef HAVE_EVP_SHA224
		{"SHA224", usmHMAC128SHA224AuthProtocol, OID_LENGTH(usmHMAC128SHA224AuthProtocol)},
		{"SHA256", usmHMAC192SHA256AuthProtocol, OID_LENGTH(usmHMAC192SHA256AuthProtocol)},
#endif
#ifdef HAVE_EVP_SHA384
		{"SHA384", usmHMAC256SHA384AuthProtocol, OID_LENGTH(usmHMAC256SHA384AuthProtocol)},
		{"SHA512", usmHMAC384SHA512AuthProtocol, OID_LENGTH(usmHMAC384SHA512AuthProtocol)},
#endif
	};
	char password[] = "authpass123";
	char none[] = "[None]";
	char empty[] = "";
	size_t i;
	int exercised = 0;

	(void) state;
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		if (usm_lookup_auth_type(cases[i].name) <= 0) continue;

		exercised++;
		assert_int_equal(level_for(cases[i].name, password, none, empty),
			SNMP_SEC_LEVEL_AUTHNOPRIV);
		assert_int_equal(captured_auth_proto_len, cases[i].expected_len);
		assert_int_equal(snmp_oid_compare(captured_auth_proto,
							 captured_auth_proto_len, cases[i].expected,
							 cases[i].expected_len),
			0);
	}

	assert_true(exercised > 0);
}

static void test_auth_with_privacy_is_authpriv(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char *priv = available_priv_protocol();
	char ppass[] = "privpass123";

	(void) state;
	if (auth == NULL || priv == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, priv, ppass), SNMP_SEC_LEVEL_AUTHPRIV);
	assert_true(captured_auth_key_len > 0);
	assert_true(contains_nonzero(captured_auth_key, captured_auth_key_len));
	assert_true(captured_priv_key_len > 0);
	assert_true(contains_nonzero(captured_priv_key, captured_priv_key_len));
}

/* USM has no privacy without authentication. Opening this as noAuthNoPriv
   would leave the operator believing the traffic is encrypted, so it is
   refused. The old code also refused, but by failing key derivation with a
   message about passphrase length that named neither cause nor remedy. */
static void test_privacy_without_auth_is_refused(void **state) {
	char *auth = available_auth_protocol();
	char empty[] = "";
	char *priv = available_priv_protocol();
	char ppass[] = "privpass123";

	(void) state;
	if (auth == NULL || priv == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, empty, priv, ppass), -1);
}

/* An unrecognised protocol is a configuration error at any level. Deciding the
   level first and validating only on the authenticated path let a typo through
   as noAuthNoPriv, because a device with no passphrase never reached the check. */
static void test_unknown_auth_protocol_is_refused_even_without_a_password(void **state) {
	char bogus[] = "MD6";
	char empty[] = "";
	char none[] = "[None]";

	(void) state;
	assert_int_equal(level_for(bogus, empty, none, empty), -1);
}

static void test_unknown_auth_protocol_is_refused_with_a_password(void **state) {
	char bogus[] = "MD6";
	char pw[] = "authpass123";
	char none[] = "[None]";
	char empty[] = "";

	(void) state;
	assert_int_equal(level_for(bogus, pw, none, empty), -1);
}

static void test_empty_auth_protocol_with_password_is_refused(void **state) {
	char empty[] = "";
	char pw[] = "authpass123";
	char none[] = "[None]";

	(void) state;
	assert_int_equal(level_for(empty, pw, none, empty), -1);
}

static void test_none_auth_protocol_with_password_uses_noauth(void **state) {
	char none[] = "[None]";
	char pw[] = "authpass123";
	char empty[] = "";

	(void) state;
	assert_int_equal(level_for(none, pw, none, empty), SNMP_SEC_LEVEL_NOAUTH);
}

static void test_auth_protocol_without_password_uses_noauth(void **state) {
	char *auth = available_auth_protocol();
	char empty[] = "";
	char none[] = "[None]";

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, empty, none, empty), SNMP_SEC_LEVEL_NOAUTH);
}

static void test_invalid_privacy_protocol_is_refused(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char bogus[] = "ROT13";
	char ppass[] = "privpass123";

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, bogus, ppass), -1);
}

static void test_unused_privacy_protocol_does_not_block_authnopriv(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char bogus[] = "ROT13";
	char empty[] = "";

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, bogus, empty), SNMP_SEC_LEVEL_AUTHNOPRIV);
}

static void test_auth_key_matches_with_and_without_privacy(void **state) {
	char *auth = available_auth_protocol();
	char *priv = available_priv_protocol();
	char pw[] = "authpass123";
	char none[] = "[None]";
	char empty[] = "";
	char ppass[] = "privpass123";
	unsigned char authnopriv_key[USM_AUTH_KU_LEN];
	size_t authnopriv_len;

	(void) state;
	if (auth == NULL || priv == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, none, empty), SNMP_SEC_LEVEL_AUTHNOPRIV);
	authnopriv_len = captured_auth_key_len;
	memcpy(authnopriv_key, captured_auth_key, authnopriv_len);
	assert_int_equal(level_for(auth, pw, priv, ppass), SNMP_SEC_LEVEL_AUTHPRIV);
	assert_int_equal(captured_auth_key_len, authnopriv_len);
	assert_memory_equal(captured_auth_key, authnopriv_key, authnopriv_len);
}

static void test_privacy_protocol_without_passphrase_uses_authnopriv(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char *priv = available_priv_protocol();
	char empty[] = "";

	(void) state;
	if (auth == NULL || priv == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, priv, empty), SNMP_SEC_LEVEL_AUTHNOPRIV);
}

static void test_privacy_passphrase_without_protocol_uses_authnopriv(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char none[] = "[None]";
	char ppass[] = "privpass123";

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, none, ppass), SNMP_SEC_LEVEL_AUTHNOPRIV);
}

static void test_privacy_passphrase_with_empty_protocol_is_refused(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char empty[] = "";
	char ppass[] = "privpass123";

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, empty, ppass), -1);
}

static void test_stale_privacy_passphrase_without_auth_uses_noauth(void **state) {
	char *auth = available_auth_protocol();
	char empty[] = "";
	char none[] = "[None]";
	char ppass[] = "privpass123";

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, empty, none, ppass), SNMP_SEC_LEVEL_NOAUTH);
}

static void test_session_construction_does_not_modify_caller_passphrases(void **state) {
	char *auth = available_auth_protocol();
	char *priv = available_priv_protocol();
	char pw[] = "authpass123";
	char ppass[] = "privpass123";

	(void) state;
	if (auth == NULL || priv == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, priv, ppass), SNMP_SEC_LEVEL_AUTHPRIV);
	assert_string_equal(pw, "authpass123");
	assert_string_equal(ppass, "privpass123");
}

static void test_authnopriv_does_not_modify_caller_password(void **state) {
	char *auth = available_auth_protocol();
	char pw[] = "authpass123";
	char none[] = "[None]";
	char empty[] = "";

	(void) state;
	if (auth == NULL) {
		skip();
	}
	assert_int_equal(level_for(auth, pw, none, empty), SNMP_SEC_LEVEL_AUTHNOPRIV);
	assert_string_equal(pw, "authpass123");
}

static void test_multi_get_refuses_a_missing_session(void **state) {
	host_t host;
	target_t item;
	snmp_oids_t request;

	(void) state;
	memset(&host, 0, sizeof(host));
	memset(&item, 0, sizeof(item));
	memset(&request, 0, sizeof(request));
	snprintf(request.result, sizeof(request.result), "pending");

	snmp_get_multi(&host, &item, &request, 1);

	assert_true(host.ignore_host);
	assert_true(IS_UNDEFINED(request.result));
}

static void test_single_request_transport_and_response_contracts(void **state) {
	typedef struct {
		int status;
		test_reply_kind_t kind;
		const char *get_value;
		const char *optional_value;
		const char *next_value;
		bool get_failed;
		bool next_failed;
		int get_status;
		int next_status;
	} response_case_t;
	static const response_case_t cases[] = {
		{STAT_SUCCESS, REPLY_NONE, "U", "U", "U", TRUE, TRUE, STAT_ERROR, STAT_ERROR},
		{STAT_TIMEOUT, REPLY_NONE, "U", "U", "U", TRUE, TRUE, STAT_TIMEOUT, STAT_TIMEOUT},
		{STAT_TIMEOUT, REPLY_SCALAR, "U", "U", "U", TRUE, TRUE, STAT_ERROR, STAT_TIMEOUT},
		/* A reachable agent that answers without a value reads as U, not "". */
		{STAT_SUCCESS, REPLY_EMPTY, "U", "U", "U", FALSE, TRUE, STAT_SUCCESS, STAT_ERROR},
		{STAT_SUCCESS, REPLY_AGENT_ERROR, "U", "U", "U", FALSE, FALSE, STAT_SUCCESS, STAT_SUCCESS},
		{STAT_SUCCESS, REPLY_SCALAR, "42", "42", "42", FALSE, FALSE, STAT_SUCCESS, STAT_SUCCESS},
		{STAT_SUCCESS, REPLY_NAMELESS, "U", "U", "U", FALSE, TRUE, STAT_SUCCESS, STAT_ERROR},
		/* A GETNEXT exception varbind is an answer from a reachable agent. */
		{STAT_SUCCESS, REPLY_NOSUCH_INSTANCE, "U", "U", "U", TRUE, FALSE, STAT_ERROR, STAT_SUCCESS},
		{STAT_SUCCESS, REPLY_END_OF_MIB, "U", "U", "U", TRUE, FALSE, STAT_ERROR, STAT_SUCCESS},
		/* An unprintable value is unknown data, not a transport failure. */
		{STAT_SUCCESS, REPLY_OVERSIZED, "U", "U", "U", FALSE, FALSE, STAT_SUCCESS, STAT_SUCCESS}};
	char text_oid[] = ".1.3.6.1.2.1.1.1.0";

	(void) state;
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
		for (int operation = 0; operation < 3; operation++) {
			host_t host = {0};
			char *result;
			const char *expected = operation == 0 ? cases[index].get_value : operation == 1 ? cases[index].optional_value
																							: cases[index].next_value;

			host.snmp.session = (void *) (uintptr_t) 1;
			reply_status = cases[index].status;
			reply_kind = cases[index].kind;
			request_calls = 0;
			print_message("transport status=%d response kind=%d operation=%d\n", reply_status, reply_kind, operation);
			result = operation == 2 ? snmp_getnext(&host, text_oid) : snmp_get_base(&host, text_oid, operation == 0);
			assert_non_null(result);
			assert_string_equal(result, expected);
			assert_int_equal(host.snmp.status, operation == 2 ? cases[index].next_status : cases[index].get_status);
			assert_int_equal(host.ignore_host, operation == 0 ? cases[index].get_failed : operation == 1 ? FALSE
																										 : cases[index].next_failed);
			assert_int_equal(request_calls, 1);
			assert_int_equal(request_command, operation == 2 ? SNMP_MSG_GETNEXT : SNMP_MSG_GET);
			free(result);
		}
	}
}

/* A timed-out system read must not overwrite the stored strings with "". */
static void test_failed_system_read_keeps_stored_values(void **state) {
	static const char *const stored[] = {"stored descr", "stored oid", "stored contact", "stored name", "stored location"};
	MYSQL mysql;
	host_t host = {0};

	(void) state;
	assert_non_null(mysql_init(&mysql));
	host.snmp.session = (void *) (uintptr_t) 1;
	snprintf(host.system.snmp_sysDescr, sizeof(host.system.snmp_sysDescr), "%s", stored[0]);
	snprintf(host.system.snmp_sysObjectID, sizeof(host.system.snmp_sysObjectID), "%s", stored[1]);
	snprintf(host.system.snmp_sysContact, sizeof(host.system.snmp_sysContact), "%s", stored[2]);
	snprintf(host.system.snmp_sysName, sizeof(host.system.snmp_sysName), "%s", stored[3]);
	snprintf(host.system.snmp_sysLocation, sizeof(host.system.snmp_sysLocation), "%s", stored[4]);
	host.system.snmp_sysUpTimeInstance = 4200;
	reply_status = STAT_TIMEOUT;
	reply_kind = REPLY_NONE;

	get_system_information(&host, &mysql, TRUE);

	assert_string_equal(host.system.snmp_sysDescr, stored[0]);
	assert_string_equal(host.system.snmp_sysObjectID, stored[1]);
	assert_string_equal(host.system.snmp_sysContact, stored[2]);
	assert_string_equal(host.system.snmp_sysName, stored[3]);
	assert_string_equal(host.system.snmp_sysLocation, stored[4]);
	assert_int_equal(host.system.snmp_sysUpTimeInstance, 4200);
	assert_false(host.ignore_host);

	/* A successful read still replaces the stored value. */
	reply_status = STAT_SUCCESS;
	reply_kind = REPLY_SCALAR;
	get_system_information(&host, &mysql, TRUE);
	assert_string_equal(host.system.snmp_sysDescr, "42");
	assert_string_equal(host.system.snmp_sysLocation, "42");
	mysql_close(&mysql);
}

/* Only a lost transport ignores the host. An agent that answers with an error
 * or a walk that stops increasing still yields U for the count. */
static void test_count_ignores_host_only_for_transport_failures(void **state) {
	typedef struct {
		int status;
		test_reply_kind_t kind;
		bool ignored;
		int snmp_status;
	} count_case_t;
	static const count_case_t cases[] = {
		{STAT_TIMEOUT, REPLY_NONE, TRUE, STAT_TIMEOUT},
		{STAT_ERROR, REPLY_NONE, TRUE, STAT_ERROR},
		{STAT_SUCCESS, REPLY_AGENT_ERROR, FALSE, STAT_SUCCESS},
		{STAT_SUCCESS, REPLY_SCALAR, FALSE, STAT_SUCCESS}};
	char text_oid[] = ".1.3.6.1.2.1.1";

	(void) state;
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
		host_t host = {0};

		host.snmp.session = (void *) (uintptr_t) 1;
		reply_status = cases[index].status;
		reply_kind = cases[index].kind;
		print_message("count status=%d response kind=%d\n", reply_status, reply_kind);
		/* REPLY_SCALAR repeats the same OID, so the second step does not increase. */
		assert_int_equal(snmp_count(&host, text_oid), -1);
		assert_int_equal(host.ignore_host, cases[index].ignored);
		assert_int_equal(host.snmp.status, cases[index].snmp_status);
	}
}

static void test_request_lock_and_cancellation_contract(void **state) {
	host_t host = {0};
	struct snmp_pdu *response = NULL;
	int cancellation_state;
	int version;
	size_t session_index;
	const int statuses[] = {STAT_SUCCESS, STAT_TIMEOUT, STAT_ERROR};
	const int session_versions[] = {SNMP_VERSION_1, SNMP_VERSION_2c, SNMP_VERSION_3};
	size_t index;

	(void) state;
	check_request_lock = TRUE;
	host.snmp.session = &captured_request_session;
	for (version = 1; version <= 3; version++) {
		host.snmp.profile.version = version;
		for (session_index = 0; session_index < sizeof(session_versions) / sizeof(session_versions[0]); session_index++) {
			captured_request_session.version = session_versions[session_index];
			expect_serialized_request = captured_request_session.version == SNMP_VERSION_3;
			for (index = 0; index < sizeof(statuses) / sizeof(statuses[0]); index++) {
				int sends = v3_send_calls;

				captured_request_status = statuses[index];
				/* v1/v2c use Net-SNMP's own synchronous call without the lock.
				 * v3 sends under the lock; a failed send is STAT_ERROR. */
				assert_int_equal(snmp_synchronized_response(&host, NULL, &response),
					expect_serialized_request ? STAT_ERROR : statuses[index]);
				assert_int_equal(v3_send_calls - sends, expect_serialized_request ? 1 : 0);
				assert_null(response);
				assert_null(captured_request_session.callback);
				assert_null(captured_request_session.callback_magic);
				assert_int_equal(thread_mutex_trylock(LOCK_SNMP), 0);
				thread_mutex_unlock(LOCK_SNMP);
				pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancellation_state);
				pthread_setcancelstate(cancellation_state, NULL);
				assert_int_equal(cancellation_state, PTHREAD_CANCEL_ENABLE);
			}
		}
	}
}

static void test_v3_wait_rejects_a_non_response_pdu(void **state) {
	snmp_wait_t wait = {1, STAT_SUCCESS, TRUE, NULL};
	struct snmp_session session = {0};
	struct snmp_pdu pdu = {0};

	(void) state;
	pdu.command = SNMP_MSG_GET;
	assert_int_equal(snmp_wait_input(NETSNMP_CALLBACK_OP_RECEIVED_MESSAGE, &session, 1, &pdu, &wait), 0);
	assert_int_equal(wait.status, STAT_ERROR);
	assert_int_equal(session.s_snmp_errno, SNMPERR_PROTOCOL);
	assert_false(wait.waiting);
}

static void test_v3_wait_records_a_disconnect(void **state) {
	snmp_wait_t wait = {1, STAT_SUCCESS, TRUE, NULL};
	struct snmp_session session = {0};

	(void) state;
	assert_int_equal(snmp_wait_input(NETSNMP_CALLBACK_OP_DISCONNECT, &session, 1, NULL, &wait), 1);
	assert_int_equal(wait.status, STAT_ERROR);
	assert_int_equal(session.s_snmp_errno, SNMPERR_ABORT);
	assert_null(wait.pdu);
	assert_false(wait.waiting);
}

static void test_v3_wait_gives_up_on_a_hard_select_error(void **state) {
	host_t host = {0};
	struct snmp_pdu *response = NULL;
	struct snmp_pdu *request = snmp_pdu_create(SNMP_MSG_GET);

	(void) state;
	assert_non_null(request);
	captured_request_session.version = SNMP_VERSION_3;
	host.snmp.session = &captured_request_session;
	v3_send_result = 1;
	v3_select_count = -1;
	v3_select_errno = EIO;
	assert_int_equal(snmp_synchronized_response(&host, request, &response), STAT_ERROR);
	assert_int_equal(captured_request_session.s_snmp_errno, SNMPERR_GENERR);
	assert_int_equal(captured_request_session.s_errno, EIO);
	assert_null(response);
	snmp_free_pdu(request);
}

/* A v3 request waits for its reply without LOCK_SNMP, so one slow device
 * cannot stall other v3 sessions, and holds it only for the read or the
 * timeout that enters USM. */
static void test_v3_wait_locks_only_usm_work(void **state) {
	host_t host = {0};
	struct snmp_pdu *response = NULL;
	int outcome;

	(void) state;
	captured_request_session.version = SNMP_VERSION_3;
	host.snmp.session = &captured_request_session;
	v3_send_result = 1;
	v3_select_errno = 0;
	for (outcome = 0; outcome < 2; outcome++) {
		struct snmp_pdu *request = snmp_pdu_create(SNMP_MSG_GET);
		int reads = v3_read_calls;
		int timeouts = v3_timeout_calls;

		assert_non_null(request);
		v3_select_count = outcome == 0 ? 1 : 0;
		assert_int_equal(snmp_synchronized_response(&host, request, &response), outcome == 0 ? STAT_SUCCESS : STAT_TIMEOUT);
		assert_int_equal(v3_read_calls - reads, outcome == 0 ? 1 : 0);
		assert_int_equal(v3_timeout_calls - timeouts, outcome == 0 ? 0 : 1);
		if (outcome == 0) {
			assert_non_null(response);
			assert_int_equal(response->command, SNMP_MSG_RESPONSE);
			snmp_free_pdu(response);
			response = NULL;
		} else {
			assert_null(response);
		}
		assert_int_equal(thread_mutex_trylock(LOCK_SNMP), 0);
		thread_mutex_unlock(LOCK_SNMP);
		/* the fake session never took ownership of the request */
		snmp_free_pdu(request);
	}
}

static void test_failed_session_restores_lock_and_cancellation(void **state) {
	const snmp_connection_t options = {.snmp_timeout = 0};
	int original_state;
	int restored_state;

	(void) state;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &original_state);
	assert_null(snmp_host_init(&options));
	pthread_setcancelstate(original_state, &restored_state);
	assert_int_equal(restored_state, PTHREAD_CANCEL_DISABLE);
	assert_int_equal(thread_mutex_trylock(LOCK_SNMP), 0);
	thread_mutex_unlock(LOCK_SNMP);
}

/* Value formatting depends on the Net-SNMP output defaults the daemon sets
 * once at startup; sessions no longer reapply them on every open. */
static int snmp_group_setup(void **state) {
	(void) state;
	snmp_spine_init();
	return 0;
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup(test_cleanup_restores_cancellation_and_unlocks, session_reset),
		cmocka_unit_test_setup(test_value_presence_contract, session_reset),
		cmocka_unit_test_setup(test_security_level_contract, session_reset),
		cmocka_unit_test_setup(test_no_credentials_is_noauthnopriv, session_reset),
		cmocka_unit_test_setup(test_auth_without_privacy_is_authnopriv, session_reset),
		cmocka_unit_test_setup(test_auth_protocol_oids_match_the_selected_algorithms, session_reset),
		cmocka_unit_test_setup(test_auth_with_privacy_is_authpriv, session_reset),
		cmocka_unit_test_setup(test_privacy_without_auth_is_refused, session_reset),
		cmocka_unit_test_setup(test_unknown_auth_protocol_is_refused_even_without_a_password, session_reset),
		cmocka_unit_test_setup(test_unknown_auth_protocol_is_refused_with_a_password, session_reset),
		cmocka_unit_test_setup(test_empty_auth_protocol_with_password_is_refused, session_reset),
		cmocka_unit_test_setup(test_none_auth_protocol_with_password_uses_noauth, session_reset),
		cmocka_unit_test_setup(test_auth_protocol_without_password_uses_noauth, session_reset),
		cmocka_unit_test_setup(test_invalid_privacy_protocol_is_refused, session_reset),
		cmocka_unit_test_setup(test_unused_privacy_protocol_does_not_block_authnopriv, session_reset),
		cmocka_unit_test_setup(test_auth_key_matches_with_and_without_privacy, session_reset),
		cmocka_unit_test_setup(test_privacy_protocol_without_passphrase_uses_authnopriv, session_reset),
		cmocka_unit_test_setup(test_privacy_passphrase_without_protocol_uses_authnopriv, session_reset),
		cmocka_unit_test_setup(test_privacy_passphrase_with_empty_protocol_is_refused, session_reset),
		cmocka_unit_test_setup(test_stale_privacy_passphrase_without_auth_uses_noauth, session_reset),
		cmocka_unit_test_setup(test_session_construction_does_not_modify_caller_passphrases, session_reset),
		cmocka_unit_test_setup(test_authnopriv_does_not_modify_caller_password, session_reset),
		cmocka_unit_test_setup(test_multi_get_refuses_a_missing_session, session_reset),
		cmocka_unit_test_setup(test_request_lock_and_cancellation_contract, session_reset),
		cmocka_unit_test_setup(test_v3_wait_rejects_a_non_response_pdu, session_reset),
		cmocka_unit_test_setup(test_v3_wait_records_a_disconnect, session_reset),
		cmocka_unit_test_setup(test_v3_wait_gives_up_on_a_hard_select_error, session_reset),
		cmocka_unit_test_setup(test_v3_wait_locks_only_usm_work, session_reset),
		cmocka_unit_test_setup(test_failed_session_restores_lock_and_cancellation, session_reset),
		cmocka_unit_test_setup(test_single_request_transport_and_response_contracts, session_reset),
		cmocka_unit_test_setup(test_count_ignores_host_only_for_transport_failures, session_reset),
		cmocka_unit_test_setup(test_failed_system_read_keeps_stored_values, session_reset),
	};

	return cmocka_run_group_tests(tests, snmp_group_setup, NULL);
}
