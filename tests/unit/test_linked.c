/*
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * Project contributor history: CONTRIBUTORS.md.
 */

/* Unit tests that exercise the shipped objects.
 *
 * The other test binaries in this directory inline the function under test, or
 * replicate its predicate, so they compile standalone.  That keeps them cheap
 * but means a fix can land in util.c while the test still passes against the
 * old copy.  This binary links the real translation units instead, with
 * tests/support/spine_runtime.c supplying the globals that spine.c would otherwise define,
 * so what runs here is what ships.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include "internal/common.h"
#include "app/spine.h"
#include "internal/util.h"
#include "ping/ping.h"
#include "poller/poller.h"

#include "process/nft_popen.h"
#include "process/process_internal.h"
#include "config/settings_internal.h"
#include "tests/support/child_run.h"
#include "app/signals.h"

#include <fcntl.h>

#if !defined(ICMP_DEST_UNREACH) && defined(ICMP_UNREACH)
#define ICMP_DEST_UNREACH ICMP_UNREACH
#endif

/* provided by tests/support/spine_runtime.c, as spine.c would */
extern int *debug_devices;

#ifdef SPINE_TEST_WRAP_WAITPID
/* Arms __wrap_waitpid() to fail every call for one pid; -1/unset disables it
 * so every other test in this binary keeps hitting the real waitpid(). */
static pid_t forced_waitpid_error_pid = -1;
static int   forced_waitpid_error_errno = 0;
/* When positive, only this many calls fail and later ones reach the real
 * waitpid(); zero or less keeps the every-call behaviour described above. */
static int forced_waitpid_error_count = 0;
static int forced_waitpid_error_calls = 0;

extern pid_t __real_waitpid(pid_t pid, int *status, int options);

pid_t __wrap_waitpid(pid_t pid, int *status, int options) {
	if (pid == forced_waitpid_error_pid &&
		(forced_waitpid_error_count <= 0 || forced_waitpid_error_calls < forced_waitpid_error_count)) {
		forced_waitpid_error_calls++;
		errno = forced_waitpid_error_errno;
		return -1;
	}
	return __real_waitpid(pid, status, options);
}
#endif

#ifdef SPINE_TEST_WRAP_WAIT_READABLE
/* Arms __wrap_spine_wait_readable() to fail with this errno; 0 keeps every
 * other test in this binary on the real spine_wait_readable(). A failing
 * select() has no reliable trigger on an open pipe. */
static int forced_wait_readable_errno = 0;

extern int __real_spine_wait_readable(int fd, double deadline);

int __wrap_spine_wait_readable(int fd, double deadline) {
	if (forced_wait_readable_errno != 0) {
		errno = forced_wait_readable_errno;
		return -1;
	}
	return __real_spine_wait_readable(fd, deadline);
}
#endif

/* --- strncopy(): issue#447, the off-by-one when src fills the destination -- */

static void test_strncopy_truncates_within_the_buffer(void **state) {
	struct { char dst[8]; unsigned char canary; } b;
	(void) state;

	memset(&b, 0xAA, sizeof b);
	strncopy(b.dst, "ABCDEFGHIJK", sizeof b.dst);

	assert_string_equal(b.dst, "ABCDEFG");
	assert_int_equal(strlen(b.dst), sizeof b.dst - 1);
	assert_int_equal(b.canary, 0xAA);
}

static void test_strncopy_copies_a_short_source_whole(void **state) {
	char dst[16];
	(void) state;

	memset(dst, 0xAA, sizeof dst);
	strncopy(dst, "abc", sizeof dst);
	assert_string_equal(dst, "abc");
}

static void test_strncopy_handles_a_zero_size(void **state) {
	char dst[4] = {'z', 'z', 'z', '\0'};
	(void) state;

	strncopy(dst, "abc", 0);
	assert_string_equal(dst, "zzz");
}

static void test_strncopy_terminates_an_exact_fit(void **state) {
	struct { char dst[4]; unsigned char canary; } b;
	(void) state;

	memset(&b, 0xAA, sizeof b);
	strncopy(b.dst, "abc", sizeof b.dst);

	assert_string_equal(b.dst, "abc");
	assert_int_equal(b.canary, 0xAA);
}

/* --- regex_replace(): returns the match, or the input when it cannot ------- */

static void test_regex_replace_returns_the_match(void **state) {
	(void) state;
	assert_string_equal(regex_replace("[0-9][0-9]*", "load 42 avg"), "42");
	assert_string_equal(regex_replace("\\([0-9][0-9]*\\)", "value 42"), "42");
}

static void test_regex_replace_passes_through_on_no_match(void **state) {
	(void) state;
	assert_string_equal(regex_replace("[0-9][0-9]*", "no digits"), "no digits");
}

static void test_regex_replace_passes_through_on_bad_pattern(void **state) {
	(void) state;
	assert_string_equal(regex_replace("[unclosed", "value"), "value");
	assert_string_equal(regex_replace("*", "value"), "value");
}

static void test_spine_appendf_reports_truncation_and_guards(void **state) {
	char buffer[8] = "";
	char success[8] = "";
	char *cursor = buffer;
	char *success_cursor = success;
	char *null_cursor = NULL;
	size_t remaining = sizeof(buffer);
	size_t success_remaining = sizeof(success);
	size_t zero = 0;
	(void) state;

	assert_true(spine_appendf(&success_cursor, &success_remaining, "%s", "abc"));
	assert_int_equal(success_cursor - success, 3);
	assert_int_equal(success_remaining, sizeof(success) - 3);
	assert_string_equal(success, "abc");
	assert_false(spine_appendf(&cursor, &remaining, "%s", "0123456789"));
	assert_int_equal(cursor - buffer, 7);
	assert_int_equal(remaining, 1);
	assert_int_equal(buffer[7], '\0');
	assert_false(spine_appendf(&cursor, &remaining, "%s", "x"));
	assert_string_equal(buffer, "0123456");
	assert_false(spine_appendf(NULL, &remaining, "%s", "x"));
	assert_false(spine_appendf(&null_cursor, &remaining, "%s", "x"));
	assert_false(spine_appendf(&cursor, NULL, "%s", "x"));
	assert_false(spine_appendf(&cursor, &zero, "%s", "x"));
}

/* A wide string that cannot be converted in the C locale is an encoding
 * error: vsnprintf fails, and the buffer must still be a valid empty string. */
static void test_spine_appendf_terminates_after_an_encoding_error(void **state) {
	char buffer[8] = "junk";
	char probe[8];
	char *cursor = buffer;
	size_t remaining = sizeof(buffer);
	(void) state;

	/* whether the C locale rejects this wide character is a libc property */
	if (snprintf(probe, sizeof(probe), "%ls", L"\x00e9") >= 0) skip();
	assert_false(spine_appendf(&cursor, &remaining, "%ls", L"\x00e9"));
	assert_int_equal(buffer[0], '\0');
	assert_ptr_equal(cursor, buffer);
	assert_int_equal(remaining, sizeof(buffer));
}

static void test_bounded_formatters(void **state) {
	char capabilities[BUFSIZE];
	char row[DBL_BUFSIZE + SMALL_BUFSIZE];
	char small[32];
	char long_value[DBL_BUFSIZE];
	const char *auth_start;
	const char *auth_end;
	const char *priv_start;
	const char *priv_end;
	(void) state;

	memset(long_value, '7', sizeof(long_value) - 1);
	long_value[sizeof(long_value) - 1] = '\0';

	assert_true(format_spine_capabilities(capabilities,
		sizeof(capabilities), long_value, long_value));
	assert_true(strlen(capabilities) < sizeof(capabilities));
	auth_start = strstr(capabilities, "authProtocols: \"");
	assert_non_null(auth_start);
	auth_start += strlen("authProtocols: \"");
	auth_end = strchr(auth_start, '"');
	assert_non_null(auth_end);
	priv_start = strstr(capabilities, "privProtocols: \"");
	assert_non_null(priv_start);
	priv_start += strlen("privProtocols: \"");
	priv_end = strchr(priv_start, '"');
	assert_non_null(priv_end);
	assert_int_equal(auth_end - auth_start, CAPABILITY_PROTOCOL_LIST_MAX);
	assert_int_equal(priv_end - priv_start, CAPABILITY_PROTOCOL_LIST_MAX);
	assert_string_equal(priv_end, "\" }");
	assert_false(format_spine_capabilities(small,
		sizeof(small), long_value, long_value));
	assert_false(format_spine_capabilities(NULL, 0, long_value, long_value));

	assert_true(format_poller_output_row(row, sizeof(row), 17,
		"traffic_in", "1700000000.25", long_value));
	assert_non_null(strstr(row,
		"(17, 'traffic_in', FROM_UNIXTIME(1700000000.25)"));
	assert_false(format_poller_output_row(small, sizeof(small), 17,
		"traffic_in", "1700000000.25", long_value));
	assert_false(format_poller_output_row(row, sizeof(row), 17,
		"traffic_in", "1700000000); DROP TABLE host", long_value));
	assert_false(format_poller_output_row(NULL, 0, 17,
		"traffic_in", "1700000000.25", long_value));
	/* a timestamp has one fractional part and at least one digit */
	assert_false(format_poller_output_row(row, sizeof(row), 17,
		"traffic_in", "1700000000.25.5", long_value));
	assert_false(format_poller_output_row(row, sizeof(row), 17,
		"traffic_in", ".", long_value));
}


/* A value the parser does not recognise falls back to the caller's default,
 * and a command-line override answers for the poller and global lookups too. */
static void test_settings_overrides_and_unrecognised_booleans(void **state) {
	MYSQL mysql;
	char *value;
	(void) state;

	memset(&mysql, 0, sizeof(mysql));
	set_option("spine_test_flag", "maybe");
	assert_true(getboolsetting(&mysql, LOCAL, "spine_test_flag", TRUE));
	assert_false(getboolsetting(&mysql, LOCAL, "spine_test_flag", FALSE));

	set_option("spine_test_poller_setting", "from-the-command-line");
	value = getpsetting(&mysql, LOCAL, "spine_test_poller_setting");
	assert_non_null(value);
	assert_string_equal(value, "from-the-command-line");
	free(value);

	set_option("spine_test_global", "overridden");
	value = getglobalvariable(&mysql, LOCAL, "spine_test_global");
	assert_non_null(value);
	assert_string_equal(value, "overridden");
	free(value);
}

static void test_ltrim_of_only_trim_characters_is_empty(void **state) {
	char text[] = " \"\t\n\r";
	(void) state;
	assert_string_equal(ltrim(text), "");
	assert_null(ltrim(NULL));
}

static int handled_signal;
static const char *handler_capture;

/* A fatal-signal handler ends by raising its signal again, which would take
 * the process down before its coverage counters are written. Blocking the
 * signal leaves the re-raise pending, so the handler returns and the process
 * exits normally. The handler is fetched after install, then called with the
 * termination coordinator stopped, which is the state it reports from. */
static void call_the_fatal_signal_handler(void) {
	static const int fatal[] = {SIGINT, SIGTERM, SIGSEGV, SIGBUS, SIGFPE, SIGQUIT, SIGSYS, SIGABRT};
	struct sigaction action;
	sigset_t blocked;
	void (*handler)(int);
	size_t index;

	for (index = 0; index < sizeof(fatal) / sizeof(fatal[0]); index++) signal(fatal[index], SIG_DFL);
	if (freopen(handler_capture, "w", stderr) == NULL) _exit(120);
	install_spine_signal_handler();
	if (sigaction(handled_signal, NULL, &action) != 0) _exit(121);
	handler = action.sa_handler;
	uninstall_spine_signal_handler();
	sigemptyset(&blocked);
	sigaddset(&blocked, handled_signal);
	if (pthread_sigmask(SIG_BLOCK, &blocked, NULL) != 0) _exit(122);
	handler(handled_signal);
	fflush(stderr);
	_exit(0);
}

static void test_fatal_signal_handler_reports_each_signal(void **state) {
	static const struct {
		int signal_number;
		const char *message;
		int status;
	} cases[] = {
		{SIGABRT, "FATAL: Spine Interrupted by Abort Signal", 0},
		{SIGINT, "FATAL: Spine Interrupted by Console Operator", 0},
		{SIGTERM, "FATAL: Spine Interrupted by Termination Signal", 0},
		{SIGBUS, "FATAL: Spine Encountered a Bus Error", 0},
		{SIGFPE, "FATAL: Spine Encountered a Floating Point Exception", 0},
		{SIGQUIT, "FATAL: Spine Encountered a Keyboard Quit Command", 0},
		{SIGSYS, "FATAL: Spine Encountered An Unhandled Exception Signal Number: ", 0},
		/* a segmentation fault exits at once instead of re-raising */
		{SIGSEGV, "FATAL: Spine Encountered a Segmentation Fault", 1},
	};
	char capture[] = "spine-signal-XXXXXX";
	char output[512];
	size_t index;
	ssize_t length;
	int fd = mkstemp(capture);

	(void) state;
	assert_true(fd >= 0);
	handler_capture = capture;
	for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
		handled_signal = cases[index].signal_number;
		print_message("signal %d\n", handled_signal);
		assert_int_equal(spine_test_run_child(call_the_fatal_signal_handler), cases[index].status);
		assert_true(lseek(fd, 0, SEEK_SET) == 0);
		length = read(fd, output, sizeof(output) - 1);
		assert_true(length > 0);
		output[length] = '\0';
		assert_non_null(strstr(output, cases[index].message));
		if (handled_signal == SIGSYS) {
			char number[16];

			snprintf(number, sizeof(number), "'%d'", SIGSYS);
			assert_non_null(strstr(output, number));
		}
	}
	close(fd);
	unlink(capture);
}

/* --- predicates ----------------------------------------------------------- */

static void test_statement_label_names_the_verb_and_table_only(void **state) {
	char label[SMALL_BUFSIZE];

	(void) state;
	db_statement_label("INSERT INTO poller_output (a) VALUES ('fixture_secret')", label, sizeof(label));
	assert_string_equal(label, "INSERT poller_output");
	db_statement_label("insert ignore into `host_errors`(x) values (1)", label, sizeof(label));
	assert_string_equal(label, "INSERT `host_errors`");
	db_statement_label("REPLACE INTO settings (name,value) VALUES ('password','fixture_secret')", label, sizeof(label));
	assert_string_equal(label, "REPLACE settings");
	db_statement_label("UPDATE host SET snmp_password='fixture_secret' WHERE id=1", label, sizeof(label));
	assert_string_equal(label, "UPDATE host");
	db_statement_label("UPDATE LOW_PRIORITY host SET snmp_password='fixture_secret'", label, sizeof(label));
	assert_string_equal(label, "UPDATE host");
	db_statement_label("UPDATE IGNORE `host` SET snmp_password='fixture_secret'", label, sizeof(label));
	assert_string_equal(label, "UPDATE `host`");
	db_statement_label("UPDATE LOW_PRIORITY IGNORE host SET snmp_password='fixture_secret'", label, sizeof(label));
	assert_string_equal(label, "UPDATE host");
	db_statement_label("SELECT value FROM settings WHERE name='from poller'", label, sizeof(label));
	assert_string_equal(label, "SELECT settings");
	db_statement_label("SELECT 'a from b'", label, sizeof(label));
	assert_string_equal(label, "SELECT");
	db_statement_label("DELETE FROM poller_output", label, sizeof(label));
	assert_string_equal(label, "DELETE poller_output");
	db_statement_label("SET SESSION sql_mode = ''", label, sizeof(label));
	assert_string_equal(label, "SET");
	db_statement_label("  nonsense fixture_secret", label, sizeof(label));
	assert_string_equal(label, "SQL");
	db_statement_label("INSERT INTO a_very_long_table_name_that_does_not_fit", label, 12);
	assert_string_equal(label, "INSERT a_ve");
	assert_null(strstr(label, "fixture_secret"));
}

static void test_all_digits(void **state) {
	(void) state;
	assert_int_equal(all_digits("12345"), TRUE);
	assert_int_equal(all_digits("0"), TRUE);
	assert_int_equal(all_digits(""), FALSE);          /* empty is not all digits */
	assert_int_equal(all_digits("12a45"), FALSE);
	assert_int_equal(all_digits("-12"), FALSE);       /* sign is not a digit */
	assert_int_equal(all_digits(" 12"), FALSE);
}

static void test_is_ipaddress(void **state) {
	(void) state;
	assert_int_equal(is_ipaddress("192.168.0.1"), TRUE);
	assert_int_equal(is_ipaddress("::1"), TRUE);
	assert_int_equal(is_ipaddress("2001:db8::1"), FALSE);  /* letters rejected */
	assert_int_equal(is_ipaddress("host.example"), FALSE);
	assert_int_equal(is_ipaddress(""), TRUE);              /* vacuously true */
}

/* --- string surgery ------------------------------------------------------- */

static void test_trim_family(void **state) {
	char a[32], b[32], c[32];
	(void) state;

	strcpy(a, "  padded  ");  assert_string_equal(trim(a), "padded");
	strcpy(b, "  left");      assert_string_equal(ltrim(b), "left");
	strcpy(c, "right  ");     assert_string_equal(rtrim(c), "right");
}

static void test_reverse(void **state) {
	char s[16], one[2], empty[1];
	(void) state;

	strcpy(s, "abcdef");  assert_string_equal(reverse(s), "fedcba");
	strcpy(one, "x");     assert_string_equal(reverse(one), "x");
	empty[0] = '\0';      assert_string_equal(reverse(empty), "");
}

static void test_strpos(void **state) {
	(void) state;
	assert_int_equal(strpos("hello world", "world"), 6);
	assert_int_equal(strpos("hello", "hello"), 0);
	assert_int_equal(strpos("hello", "zzz"), -1);
	assert_int_equal(strpos("hello", ""), 0);
}

static void test_char_count(void **state) {
	(void) state;
	assert_int_equal(char_count("a,b,c", ','), 2);
	assert_int_equal(char_count("none", ','), 0);
	assert_int_equal(char_count("", 'x'), 0);
	assert_int_equal(char_count("anything", '\0'), 1);   /* documented shortcut */
}

static void test_strip_alpha(void **state) {
	char a[32], b[32];
	(void) state;

	strcpy(a, "load42");    assert_string_equal(strip_alpha(a), "42");
	strcpy(b, "abc123def"); assert_string_equal(strip_alpha(b), "123");
}

static void test_add_slashes_doubles_a_backslash(void **state) {
	char in[32];
	char *out;
	(void) state;

	strcpy(in, "a\\b");
	out = add_slashes(in);

	assert_non_null(out);
	assert_string_equal(out, "a\\\\b");
	free(out);                       /* add_slashes() returns owned memory */
}

static void test_add_slashes_passes_plain_text_through(void **state) {
	char in[32];
	char *out;
	(void) state;

	strcpy(in, "plain");
	out = add_slashes(in);

	assert_non_null(out);
	assert_string_equal(out, "plain");
	free(out);
}

static void test_row_alias_upsert_version_gate(void **state) {
	(void) state;
	assert_false(db_row_alias_upsert_supported(NULL, 80020));
	assert_false(db_row_alias_upsert_supported("8.0.19", 80019));
	assert_true(db_row_alias_upsert_supported("8.0.20", 80020));
	assert_true(db_row_alias_upsert_supported("8.4.0", 80400));
	assert_true(db_row_alias_upsert_supported("9.1.0", 90100));
	assert_false(db_row_alias_upsert_supported("10.11.6-MariaDB", 101106));
	assert_false(db_row_alias_upsert_supported("5.5.5-10.11.6-MariaDB-log", 50505));
}

/* --- misc ----------------------------------------------------------------- */

static void test_file_exists(void **state) {
	(void) state;
	assert_int_equal(file_exists("/etc/hostname") || file_exists("/etc/passwd"), TRUE);
	assert_int_equal(file_exists("/no/such/path/at/all"), FALSE);
}

static void test_get_time_as_double_advances(void **state) {
	double t1, t2;
	(void) state;

	t1 = get_time_as_double();
	assert_true(t1 > 0.0);
	t2 = get_time_as_double();
	assert_true(t2 >= t1);
}

static void test_get_checksum_accepts_unaligned_bytes(void **state) {
	_Alignas(uint16_t) unsigned char bytes[34];
	_Alignas(uint16_t) unsigned char aligned[32];
	size_t offset;
	size_t length;
	size_t index;
	(void) state;

	for (index = 0; index < sizeof(bytes); index++) bytes[index] = (unsigned char) (index * 17);
	for (offset = 0; offset < _Alignof(uint16_t); offset++) {
		for (length = 0; length <= sizeof(aligned); length++) {
			memcpy(aligned, bytes + offset, length);
			assert_int_equal(get_checksum(bytes + offset, (int) length), get_checksum(aligned, (int) length));
		}
	}
}

static void test_local_and_remote_database_lease_adapters(void **state) {
	pool_t local[1] = {0};
	pool_t remote[1] = {0};
	pool_t *previous_local = db_pool_local;
	pool_t *previous_remote = db_pool_remote;
	int previous_exit = set.exit.exit_code;
	db_lease_t local_lease = {0};
	db_lease_t remote_lease = {0};
	db_lease_t stale;
	(void) state;
	assert_int_equal(db_pool_ownership_init(local, 1), 0);
	assert_int_equal(db_pool_ownership_init(remote, 1), 0);
	local[0].free = remote[0].free = TRUE;
	db_pool_local = local;
	db_pool_remote = remote;
	assert_false(db_acquire_lease(99, &local_lease));
	assert_false(db_acquire_lease(LOCAL, NULL));
	assert_false(db_release_lease(NULL));
	assert_true(db_acquire_lease(LOCAL, &local_lease));
	assert_true(db_acquire_lease(REMOTE, &remote_lease));
	assert_ptr_equal(local_lease.connection, &local[0]);
	assert_ptr_equal(remote_lease.connection, &remote[0]);
	assert_false(db_acquire_lease(LOCAL, &local_lease));
	stale = local_lease;
	stale.type = REMOTE;
	assert_false(db_release_lease(&stale));
	assert_false(local[0].free);
	assert_false(remote[0].free);
	assert_true(db_release_lease(&local_lease));
	stale = remote_lease;
	assert_true(db_release_lease(&remote_lease));
	assert_true(db_acquire_lease(REMOTE, &remote_lease));
	assert_false(db_release_lease(&stale));
	assert_false(remote[0].free);
	assert_true(db_release_lease(&remote_lease));
	assert_int_equal(db_pool_ownership_destroy(local), 0);
	assert_int_equal(db_pool_ownership_destroy(remote), 0);
	db_pool_local = previous_local;
	db_pool_remote = previous_remote;
	set.exit.exit_code = previous_exit;
}

#if HAVE_DECL_MYSQL_OPT_TLS_VERSION
static void assert_tls_version_readback(MYSQL *mysql, const char *expected) {
	const char *value = NULL;
#if defined(MARIADB_PACKAGE_VERSION_ID) && MARIADB_PACKAGE_VERSION_ID < 30300
	/* Connector/C 3.2 accepts TLS_VERSION in mysql_optionsv(), but its
  * mysql_get_optionv() has no corresponding case. Assert that documented
  * API boundary rather than assuming a setter implies a getter. The
  * TLS option-injection suite separately checks exact setter values. */
	(void) expected;
	assert_int_equal(mysql_get_option(mysql, MYSQL_OPT_TLS_VERSION, &value), 1);
	assert_null(value);
#else
	assert_int_equal(mysql_get_option(mysql, MYSQL_OPT_TLS_VERSION, &value), 0);
	assert_string_equal(value, expected);
#endif
}
#endif

static void test_database_tls_policy(void **state) {
	MYSQL mysql;
	spine_database_config_t configuration = {0};
	int mode;
	bool verify_full_supported = FALSE;
	const char *version = NULL;
	(void) state;

	assert_non_null(mysql_init(&mysql));
	assert_false(db_apply_tls_policy(NULL, &configuration));
	assert_false(db_apply_tls_policy(&mysql, NULL));
	assert_true(db_apply_tls_policy(&mysql, &configuration));
	configuration.tls_min_version = 12;
	assert_false(db_apply_tls_policy(&mysql, &configuration));
	configuration.tls_mode = SPINE_TLS_PREFERRED;
	assert_false(db_apply_tls_policy(&mysql, &configuration));
	configuration.tls_mode = SPINE_TLS_REQUIRED;
	configuration.tls_min_version = 11;
	assert_false(db_apply_tls_policy(&mysql, &configuration));
	configuration.tls_min_version = 0;
	configuration.tls_mode = (spine_tls_mode_t) 99;
	assert_false(db_apply_tls_policy(&mysql, &configuration));
	configuration.tls_mode = SPINE_TLS_VERIFY_FULL;
	assert_false(db_apply_tls_policy(&mysql, &configuration));
	STRNCOPY(configuration.ssl_ca, "/fixture/ca.pem");
	for (mode = SPINE_TLS_DISABLED; mode <= SPINE_TLS_VERIFY_FULL; mode++) {
		bool supported;
		configuration.tls_mode = (spine_tls_mode_t) mode;
#if HAVE_DECL_MYSQL_OPT_SSL_MODE
		supported = TRUE;
#elif HAVE_DECL_MYSQL_OPT_SSL_ENFORCE && HAVE_DECL_MYSQL_OPT_SSL_VERIFY_SERVER_CERT
#ifdef HAVE_MARIADB_TLS_VERIFICATION_CALLBACK
		supported = mode != SPINE_TLS_DISABLED;
#elif HAVE_DECL_MARIADB_OPT_TLS_VERIFICATION_CALLBACK
		supported = mode == SPINE_TLS_PREFERRED;
#else
		supported = mode == SPINE_TLS_PREFERRED || mode == SPINE_TLS_VERIFY_FULL;
#endif
#else
		supported = FALSE;
#endif
		assert_int_equal(db_apply_tls_policy(&mysql, &configuration), supported);
		if (mode == SPINE_TLS_VERIFY_FULL) verify_full_supported = supported;
	}
	configuration.tls_mode = SPINE_TLS_VERIFY_FULL;
	configuration.tls_min_version = 12;
#if HAVE_DECL_MYSQL_OPT_TLS_VERSION && (HAVE_DECL_MYSQL_OPT_SSL_MODE || HAVE_DECL_MYSQL_OPT_SSL_ENFORCE)
	assert_int_equal(db_apply_tls_policy(&mysql, &configuration), verify_full_supported);
	if (verify_full_supported) {
		assert_tls_version_readback(&mysql, "TLSv1.2,TLSv1.3");
	}
	configuration.tls_min_version = 13;
	assert_int_equal(db_apply_tls_policy(&mysql, &configuration), verify_full_supported);
	if (verify_full_supported) {
		assert_tls_version_readback(&mysql, "TLSv1.3");
	}
#else
	(void) version;
	assert_false(db_apply_tls_policy(&mysql, &configuration));
#endif
	configuration.tls_min_version = 0;
	STRNCOPY(configuration.tls_cipher, "ECDHE-RSA-AES128-GCM-SHA256");
#if HAVE_DECL_MYSQL_OPT_SSL_CIPHER && (HAVE_DECL_MYSQL_OPT_SSL_MODE || HAVE_DECL_MYSQL_OPT_SSL_ENFORCE)
	assert_int_equal(db_apply_tls_policy(&mysql, &configuration), verify_full_supported);
	if (verify_full_supported) {
		assert_int_equal(mysql_get_option(&mysql, MYSQL_OPT_SSL_CIPHER, &version), 0);
		assert_string_equal(version, configuration.tls_cipher);
	}
#else
	assert_false(db_apply_tls_policy(&mysql, &configuration));
#endif
	configuration.tls_cipher[0] = '\0';
	STRNCOPY(configuration.tls_ciphersuites, "TLS_AES_128_GCM_SHA256");
#if HAVE_DECL_MYSQL_OPT_TLS_CIPHERSUITES && (HAVE_DECL_MYSQL_OPT_SSL_MODE || HAVE_DECL_MYSQL_OPT_SSL_ENFORCE)
	assert_int_equal(db_apply_tls_policy(&mysql, &configuration), verify_full_supported);
#else
	assert_false(db_apply_tls_policy(&mysql, &configuration));
#endif
	mysql_close(&mysql);
}

static void test_rtrim_empty_and_fully_trimmed(void **state) {
	char empty[] = "";
	char trimmed[] = " \t\r\n\\\"'";
	char value[] = "42 \t\n";
	(void) state;

	assert_ptr_equal(rtrim(empty), empty);
	assert_string_equal(empty, "");
	assert_ptr_equal(rtrim(trimmed), trimmed);
	assert_string_equal(trimmed, "");
	assert_ptr_equal(rtrim(value), value);
	assert_string_equal(value, "42");
}

static void test_get_checksum_is_stable(void **state) {
	unsigned char buf[16];
	unsigned short a, b;
	(void) state;

	memset(buf, 0x5A, sizeof buf);
	a = get_checksum(buf, sizeof buf);
	b = get_checksum(buf, sizeof buf);
	assert_int_equal(a, b);

	buf[0] = 0x00;
	assert_int_not_equal(get_checksum(buf, sizeof buf), a);
}

/* --- spine_icmp_classify_reply(): the real classifier --------------------- */

#define ICMP_TEST_BUFSIZE 64

static void build_ip_icmp(unsigned char *buf, size_t len, uint16_t id, uint16_t seq, int type) {
	struct ip   *iph;
	struct icmp *pkt;

	memset(buf, 0, len);

	iph = (struct ip *) buf;
	iph->ip_hl = sizeof(struct ip) / 4;
	iph->ip_v  = 4;
	/* a raw ICMP socket only delivers ICMP datagrams; the classifier checks it */
	iph->ip_p  = IPPROTO_ICMP;

	pkt = (struct icmp *) (buf + sizeof(struct ip));
	pkt->icmp_type = type;
	pkt->icmp_id   = id;
	pkt->icmp_seq  = seq;
}

static void test_icmp_classify_accepts_our_reply(void **state) {
	unsigned char buf[ICMP_TEST_BUFSIZE];
	const struct icmp *out = NULL;
	(void) state;

	build_ip_icmp(buf, sizeof buf, 0x1234, 7, ICMP_ECHOREPLY);
	assert_int_equal(spine_icmp_classify_reply(buf, sizeof buf, 0x1234, 7, &out), SPINE_ICMP_REPLY_OK);
	assert_non_null(out);
}

static void test_icmp_classify_rejects_a_runt(void **state) {
	unsigned char buf[ICMP_TEST_BUFSIZE];
	const struct icmp *out = (const struct icmp *) 1;
	(void) state;

	build_ip_icmp(buf, sizeof buf, 1, 1, ICMP_ECHOREPLY);
	assert_int_equal(spine_icmp_classify_reply(buf, 4, 1, 1, &out), SPINE_ICMP_REPLY_TOO_SHORT);
	assert_null(out);
}

static void test_icmp_classify_rejects_a_bad_ihl(void **state) {
	unsigned char buf[ICMP_TEST_BUFSIZE];
	const struct icmp *out = NULL;
	(void) state;

	build_ip_icmp(buf, sizeof buf, 1, 1, ICMP_ECHOREPLY);
	((struct ip *) buf)->ip_hl = 2;      /* below sizeof(struct ip) */
	assert_int_equal(spine_icmp_classify_reply(buf, sizeof buf, 1, 1, &out), SPINE_ICMP_REPLY_BAD_HEADER);
}

static void test_icmp_classify_rejects_a_non_echo(void **state) {
	unsigned char buf[ICMP_TEST_BUFSIZE];
	const struct icmp *out = NULL;
	(void) state;

	/* Type 3 is Destination Unreachable in RFC 792.  BSD names the symbol
	 * ICMP_UNREACH while Linux names it ICMP_DEST_UNREACH, so keep the wire
	 * value explicit in this platform-independent parser test. */
	build_ip_icmp(buf, sizeof buf, 1, 1, 3);
	assert_int_equal(spine_icmp_classify_reply(buf, sizeof buf, 1, 1, &out), SPINE_ICMP_REPLY_NOT_ECHO);
	assert_null(out);
}

static void test_icmp_classify_rejects_another_hosts_reply(void **state) {
	unsigned char buf[ICMP_TEST_BUFSIZE];
	const struct icmp *out = NULL;
	(void) state;

	build_ip_icmp(buf, sizeof buf, 0xBEEF, 9, ICMP_ECHOREPLY);
	assert_int_equal(spine_icmp_classify_reply(buf, sizeof buf, 0x1234, 9, &out), SPINE_ICMP_REPLY_NOT_OURS);
	assert_null(out);
}

static void test_icmp_classify_rejects_a_null_buffer(void **state) {
	const struct icmp *out = NULL;
	(void) state;
	assert_int_equal(spine_icmp_classify_reply(NULL, ICMP_TEST_BUFSIZE, 1, 1, &out), SPINE_ICMP_REPLY_TOO_SHORT);
}

static void test_icmp_dgram_classify_accepts_our_reply(void **state) {
	unsigned char reply[ICMP_HDR_SIZE] = {ICMP_ECHOREPLY, 0, 0, 0, 0, 0, 0, 0};
	const struct icmp *out = NULL;
	uint16_t seq = 0x0107;
	(void) state;

	memcpy(reply + 6, &seq, sizeof(seq));
	assert_int_equal(spine_icmp_classify_dgram_reply(reply, sizeof reply, seq, &out), SPINE_ICMP_REPLY_OK);
	assert_ptr_equal(out, (const struct icmp *) reply);
}

static void test_icmp_dgram_classify_rejects_what_is_not_our_reply(void **state) {
	unsigned char reply[ICMP_HDR_SIZE] = {ICMP_ECHOREPLY, 0, 0, 0, 0, 0, 0, 0};
	const struct icmp *out = (const struct icmp *) 1;
	uint16_t seq = 0x0107;
	(void) state;

	memcpy(reply + 6, &seq, sizeof(seq));
	assert_int_equal(spine_icmp_classify_dgram_reply(NULL, sizeof reply, seq, &out), SPINE_ICMP_REPLY_TOO_SHORT);
	assert_null(out);
	assert_int_equal(spine_icmp_classify_dgram_reply(reply, sizeof reply - 1, seq, &out), SPINE_ICMP_REPLY_TOO_SHORT);

	/* a destination unreachable, and an echo reply with a nonzero code */
	reply[0] = 3;
	assert_int_equal(spine_icmp_classify_dgram_reply(reply, sizeof reply, seq, &out), SPINE_ICMP_REPLY_NOT_ECHO);
	reply[0] = ICMP_ECHOREPLY;
	reply[1] = 1;
	assert_int_equal(spine_icmp_classify_dgram_reply(reply, sizeof reply, seq, &out), SPINE_ICMP_REPLY_NOT_ECHO);
	reply[1] = 0;
	assert_int_equal(spine_icmp_classify_dgram_reply(reply, sizeof reply, (uint16_t) (seq + 1), &out), SPINE_ICMP_REPLY_NOT_OURS);
	assert_null(out);
}

/* --- get_namebyhost(): the real parser ------------------------------------ */

static void test_namebyhost_plain_hostname(void **state) {
	char host[64];
	name_t *n;
	(void) state;

	strcpy(host, "device.example.net");
	n = get_namebyhost(host, NULL);
	assert_non_null(n);
	assert_string_equal(n->hostname, "device.example.net");
	free(n);
}

static void test_namebyhost_is_reentrant_across_calls(void **state) {
	char a[64], b[64];
	name_t *na, *nb;
	(void) state;

	strcpy(a, "first.example.net");
	strcpy(b, "second.example.net");

	na = get_namebyhost(a, NULL);
	nb = get_namebyhost(b, NULL);

	assert_string_equal(na->hostname, "first.example.net");
	assert_string_equal(nb->hostname, "second.example.net");
	free(na);
	free(nb);
}

static void test_namebyhost_tcpv6_method_keeps_the_full_hostname(void **state) {
	char host[64];
	name_t *n;
	(void) state;

	strcpy(host, "[fe80::1]:161");
	n = get_namebyhost(host, NULL);
	assert_non_null(n);
	assert_string_equal(n->hostname, "[fe80::1]:161");
	free(n);
}


/* --- configuration: defaults, the file parser, and set_option() ----------- */

static void test_config_defaults_populates_the_set(void **state) {
	(void) state;

	memset(&set, 0, sizeof set);
	config_defaults();

	assert_int_equal(set.poller.threads, DEFAULT_THREADS);
	assert_int_equal(set.database.port, DEFAULT_DB_PORT);
	assert_string_equal(set.database.host, DEFAULT_DB_HOST);
	assert_string_equal(set.database.database,   DEFAULT_DB_DB);
}

static void test_read_spine_config_rejects_a_missing_file(void **state) {
	(void) state;
	assert_int_equal(read_spine_config("/no/such/spine.conf"), -1);
}

static void test_read_spine_config_reads_settings(void **state) {
	char path[] = "spine-linked-config-XXXXXX";
	int descriptor;
	int read_status;
	FILE *fp;
	(void) state;

	descriptor = mkstemp(path);
	assert_true(descriptor >= 0);
	fp = fdopen(descriptor, "wb");
	if (fp == NULL) {
		close(descriptor);
		unlink(path);
	}
	assert_non_null(fp);
	fputs("DB_Host           testhost\n", fp);
	fputs("DB_Database       testdb\n", fp);
	fputs("DB_User           testuser\n", fp);
	fputs("DB_Port           3399\n", fp);
	fputs("Poller_Threads    7\n", fp);
	fputs("# a comment line\n", fp);
	fputs("\n", fp);
	fclose(fp);

	config_defaults();
	read_status = read_spine_config(path);
	assert_int_equal(unlink(path), 0);
	assert_int_equal(read_status, 0);

	assert_string_equal(set.database.host, "testhost");
	assert_string_equal(set.database.database,   "testdb");
	assert_string_equal(set.database.user, "testuser");
	assert_int_equal(set.database.port, 3399);
}

/* --- get_date_format(): cached storage, rebuilt by set_date_format() ------ */

static void test_get_date_format_returns_cached_storage(void **state) {
	char *fmt;
	(void) state;

	config_defaults();
	set_date_format();
	fmt = get_date_format();

	assert_non_null(fmt);
	assert_true(strlen(fmt) > 0);

	/* the buffer belongs to util.c and is handed out, not owned by us */
	assert_ptr_equal(fmt, get_date_format());
}

static void test_set_date_format_clamps_an_out_of_range_format(void **state) {
	char *fmt;
	(void) state;

	config_defaults();
	set.logging.log_datetime_format    = GD_MAX + 10;
	set.logging.log_datetime_separator = GDC_MAX + 10;

	set_date_format();
	fmt = get_date_format();

	assert_non_null(fmt);
	assert_int_equal(set.logging.log_datetime_format, GD_DEFAULT);
	assert_int_equal(set.logging.log_datetime_separator, GDC_DEFAULT);
}

static void test_get_date_format_covers_each_supported_format(void **state) {
	int fmt_value;
	int sep_value;
	char *fmt;
	(void) state;

	config_defaults();

	for (fmt_value = GD_MIN; fmt_value <= GD_MAX; fmt_value++) {
		for (sep_value = GDC_MIN; sep_value <= GDC_MAX; sep_value++) {
			set.logging.log_datetime_format    = fmt_value;
			set.logging.log_datetime_separator = sep_value;

			set_date_format();
			fmt = get_date_format();
			assert_non_null(fmt);
			assert_true(strlen(fmt) > 0);
		}
	}
}

/* --- is_debug_device(): reads the global table stubs.c provides ----------- */

static void test_is_debug_device_matches_only_listed_ids(void **state) {
	int table[100];
	int *saved = debug_devices;
	(void) state;

	memset(table, 0, sizeof table);
	table[0] = 42;
	table[1] = 77;
	debug_devices = table;

	assert_int_equal(is_debug_device(42), TRUE);
	assert_int_equal(is_debug_device(77), TRUE);
	assert_int_equal(is_debug_device(1), FALSE);

	debug_devices = saved;
}

/* --- nft_popen(): registry entries have exactly one closing owner -------- */

struct close_result {
	int fd;
	int result;
	int error;
};

static void *close_from_thread(void *arg) {
	struct close_result *result = arg;

	result->result = nft_pclose(result->fd);
	result->error = errno;

	return NULL;
}

static void test_nft_pclose_has_one_owner_per_registry_entry(void **state) {
	static struct close_result results[2];
	pthread_t threads[2];
	int create_results[2] = {-1, -1};
	int fd;
	int successes = 0;
	int bad_fds = 0;
	int owner_result = -1;
	int join_results[2] = {-1, -1};
	int reap_error;
	int reap_result;
	pid_t child;
	siginfo_t child_info = {0};
	int wait_status;
	int i;
	(void) state;

	fd = nft_popen("exit 7", "r");
	assert_true(fd >= 0);
	child = nft_pchild(fd);
	assert_true(child > 0);

	/* Observe exit without reaping: this tests competing close ownership,
	 * not whether the runner schedules the child within the close budget. */
	do {
		wait_status = waitid(P_PID, (id_t) child, &child_info, WEXITED | WNOWAIT);
	} while (wait_status < 0 && errno == EINTR);
	if (wait_status < 0) {
		(void) nft_pclose(fd);
	}
	assert_int_equal(wait_status, 0);
	assert_int_equal(child_info.si_pid, child);
	assert_int_equal(child_info.si_code, CLD_EXITED);
	assert_int_equal(child_info.si_status, 7);

	for (i = 0; i < 2; i++) {
		results[i].fd = fd;
		results[i].result = -1;
		results[i].error = 0;
		create_results[i] = pthread_create(&threads[i], NULL, close_from_thread, &results[i]);
	}

	for (i = 0; i < 2; i++) {
		if (create_results[i] == 0) {
			join_results[i] = pthread_join(threads[i], NULL);
		}

		if (results[i].result >= 0) {
			successes++;
			owner_result = results[i].result;
		} else if (results[i].error == EBADF) {
			bad_fds++;
		}
	}

	/* Avoid leaking the child if thread creation failed before either closer ran. */
	if (successes == 0) {
		(void)nft_pclose(fd);
	}

	assert_int_equal(create_results[0], 0);
	assert_int_equal(create_results[1], 0);
	assert_int_equal(join_results[0], 0);
	assert_int_equal(join_results[1], 0);
	assert_int_equal(successes, 1);
	assert_int_equal(bad_fds, 1);
	assert_true(WIFEXITED(owner_result));
	assert_int_equal(WEXITSTATUS(owner_result), 7);

	errno = 0;
	reap_result = waitpid(child, NULL, WNOHANG);
	reap_error = errno;
	assert_int_equal(fcntl(fd, F_GETFD), -1);
	assert_int_equal(errno, EBADF);
	assert_int_equal(reap_result, -1);
	assert_int_equal(reap_error, ECHILD);
}

static void test_nft_pclose_cancellation_releases_registry_entry(void **state) {
	struct close_result result;
	pthread_t thread;
	void *thread_result = NULL;
	pid_t child;
	int cancel_result = -1;
	int create_result;
	int detached = 0;
	int fd;
	int i;
	int join_result = -1;
	int lookup_error;
	int lookup_result;
	char ready;
	int status;
	(void) state;

	fd = nft_popen("printf x; kill -STOP $$", "r");
	assert_true(fd >= 0);
	child = nft_pchild(fd);
	assert_true(child > 0);
	assert_int_equal(read(fd, &ready, 1), 1);
	assert_int_equal(ready, 'x');

	result.fd = fd;
	result.result = -1;
	result.error = 0;
	create_result = pthread_create(&thread, NULL, close_from_thread, &result);
	if (create_result == 0) {
		/* The registry transition, rather than elapsed time, proves the closer has
		 * taken exclusive ownership and reached waitpid().
		 */
		for (i = 0; i < 5000; i++) {
			errno = 0;
			if (nft_pchild(fd) == -1 && errno == EBADF) {
				detached = 1;
				break;
			}
			usleep(1000);
		}

		if (detached) {
			cancel_result = pthread_cancel(thread);
		} else {
			kill(child, SIGKILL);
		}
		join_result = pthread_join(thread, &thread_result);
	}

	errno = 0;
	lookup_result = nft_pchild(fd);
	lookup_error = errno;

	/* Cancellation stops nft_pclose() before it can reap.  Clean up the child
	 * before asserting because cmocka assertions longjmp.
	 */
	if (lookup_result > 0) {
		kill(lookup_result, SIGKILL);
		(void)nft_pclose(fd);
	} else if (detached) {
		kill(child, SIGKILL);
		do {
			status = waitpid(child, NULL, 0);
		} while (status < 0 && errno == EINTR);
	}

	assert_int_equal(create_result, 0);
	assert_true(detached);
	assert_int_equal(cancel_result, 0);
	assert_int_equal(join_result, 0);
	assert_ptr_equal(thread_result, PTHREAD_CANCELED);
	assert_int_equal(lookup_result, -1);
	assert_int_equal(lookup_error, EBADF);
}

static void test_nft_pclose_early_error_preserves_cancellation_mode(void **state) {
	int cancel_state_after;
	int cancel_state_before;
	(void) state;

	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state_before);
	pthread_setcancelstate(cancel_state_before, NULL);

	errno = 0;
	assert_int_equal(nft_pclose(-1), -1);
	assert_int_equal(errno, EBADF);
	errno = 0;
	assert_int_equal(nft_pchild(-1), -1);
	assert_int_equal(errno, EBADF);

	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state_after);
	pthread_setcancelstate(cancel_state_after, NULL);

	assert_int_equal(cancel_state_after, cancel_state_before);
}

/* ---------------------------------------------------------------------------
 * Child process hardening (nft_popen.c)
 *
 * PR #542 removed the close-on-exec and bounded-reap code PR #557 had just
 * added, and nothing failed, because the only guard was a shell script that
 * grepped the source and was deleted in the same commit. These exercise the
 * behaviour against the shipped object instead.
 * ------------------------------------------------------------------------- */

static void test_cloexec_is_set_on_both_pipe_ends(void **state) {
	int pdes[2];
	int i;

	(void) state;

	assert_true(spine_open_pipe_cloexec(pdes));

	for (i = 0; i < 2; i++) {
		int flags = fcntl(pdes[i], F_GETFD);

		assert_true(flags >= 0);
		assert_true((flags & FD_CLOEXEC) != 0);
	}

	close(pdes[0]);
	close(pdes[1]);
}

static void test_cloexec_pipe_is_a_working_pipe(void **state) {
	int pdes[2];
	char buf[8];

	(void) state;

	assert_true(spine_open_pipe_cloexec(pdes));
	assert_int_equal(write(pdes[1], "ok", 2), 2);
	assert_int_equal(read(pdes[0], buf, sizeof(buf)), 2);
	assert_memory_equal(buf, "ok", 2);

	close(pdes[0]);
	close(pdes[1]);
}

static void test_duplicated_descriptor_is_close_on_exec(void **state) {
	int original;
	int duplicate;
	int flags;

	(void) state;
	original = open("/dev/null", O_RDONLY);
	assert_true(original >= 0);
	duplicate = spine_dup_cloexec(original);
	assert_true(duplicate >= 0);
	flags = fcntl(duplicate, F_GETFD);
	assert_true(flags >= 0);
	assert_true((flags & FD_CLOEXEC) != 0);
	close(duplicate);
	close(original);
}

static void test_existing_pipe_on_stdout_does_not_close_a_new_child_redirect(void **state) {
	int saved_stdin;
	int saved_stdout;
	int writer;
	int reader;
	int writer_status;
	int wait_status = -1;
	pid_t writer_pid;
	siginfo_t writer_info = {0};
	int reader_status;
	ssize_t bytes;
	char output[32] = {0};

	(void) state;
	saved_stdin = dup(STDIN_FILENO);
	saved_stdout = dup(STDOUT_FILENO);
	assert_true(saved_stdin >= 0);
	assert_true(saved_stdout >= 0);
	close(STDIN_FILENO);
	close(STDOUT_FILENO);

	/* The write-mode parent retains fd 1 in PidList. The following read-mode
	 * child also redirects its new pipe onto fd 1. Its later PidList close walk
	 * must not close that newly installed stdout. */
	writer = nft_popen("exit 0", "w");
	writer_pid = writer >= 0 ? nft_pchild(writer) : -1;
	reader = nft_popen("printf second-child-visible", "r");
	bytes = reader >= 0 ? read(reader, output, sizeof(output) - 1) : -1;
	reader_status = reader >= 0 ? nft_pclose(reader) : -1;
	/* Keep the writer entry and fd 1 registered until after the reader has
	 * spawned. Observe its exit without reaping, so close tests ownership
	 * rather than the runner scheduling the child within the reap budget. */
	if (writer_pid > 0) {
		do {
			wait_status = waitid(P_PID, (id_t)writer_pid, &writer_info, WEXITED | WNOWAIT);
		} while (wait_status < 0 && errno == EINTR);
	}
	writer_status = writer >= 0 ? nft_pclose(writer) : -1;

	dup2(saved_stdin, STDIN_FILENO);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdin);
	close(saved_stdout);

	assert_true(writer >= 0);
	assert_true(reader >= 0);
	assert_true(bytes > 0);
	assert_string_equal(output, "second-child-visible");
	assert_true(WIFEXITED(reader_status));
	assert_int_equal(WEXITSTATUS(reader_status), 0);
	assert_int_equal(wait_status, 0);
	assert_int_equal(writer_info.si_pid, writer_pid);
	assert_int_equal(writer_info.si_code, CLD_EXITED);
	assert_int_equal(writer_info.si_status, 0);
	assert_true(WIFEXITED(writer_status));
	assert_int_equal(WEXITSTATUS(writer_status), 0);
}

static void test_abandoned_children_are_swept_and_capacity_is_bounded(void **state) {
	pid_t pids[NFT_ABANDONED_MAX + 1];
	int i;
	int created = 0;
	int status;
	int closing_fd;
	pid_t closing_pid;
	char ready;

	(void) state;
	closing_fd = nft_popen("printf x; exec sleep 300", "r");
	assert_true(closing_fd >= 0);
	closing_pid = nft_pchild(closing_fd);
	assert_int_equal(read(closing_fd, &ready, 1), 1);
	for (i = 0; i < NFT_ABANDONED_MAX + 1; i++) {
		pids[i] = fork();
		if (pids[i] < 0)
			break;
		if (pids[i] == 0) {
			pause();
			_exit(0);
		}
		created++;
		nft_abandon_child(pids[i], "unit test");
	}

	if (created != NFT_ABANDONED_MAX + 1) {
		(void) nft_pclose(closing_fd);
		(void) waitpid(closing_pid, &status, 0);
		for (i = 0; i < created; i++) {
			(void)kill(pids[i], SIGKILL);
			(void)waitpid(pids[i], &status, 0);
		}
		(void)nft_abandoned_pending();
		skip();
	}

	assert_int_equal(nft_abandoned_pending(), NFT_ABANDONED_MAX);
	assert_int_equal(nft_pclose(closing_fd), -1);
	assert_int_equal(waitpid(closing_pid, &status, 0), closing_pid);
	assert_true(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	for (i = 0; i < created; i++) {
		assert_int_equal(kill(pids[i], SIGKILL), 0);
		assert_int_equal(waitpid(pids[i], &status, 0), pids[i]);
	}
	assert_int_equal(nft_abandoned_pending(), 0);
}

#ifdef SPINE_TEST_WRAP_WAITPID
/* waitpid() failing with anything other than ECHILD/EINTR (never true for a
 * real call with WNOHANG) must still kill the child before parking it,
 * rather than leaving a still-running process outside the sweep's reach. */
static void test_nft_pclose_kills_child_when_waitpid_errors(void **state) {
	char ready;
	int fd;
	int status;
	pid_t child;
	pid_t reaped;
	int real_status;
	int attempts;

	(void) state;
	fd = nft_popen("printf x; while :; do sleep 1; done", "r");
	assert_true(fd >= 0);
	child = nft_pchild(fd);
	assert_true(child > 0);
	/* posix_spawn may return before the child applies its process-group
	 * attributes on BSD. Confirm the script is running before injecting the
	 * wait failure; this test checks that failure path, not spawn scheduling. */
	assert_int_equal(read(fd, &ready, 1), 1);
	assert_int_equal(ready, 'x');

	forced_waitpid_error_pid = child;
	forced_waitpid_error_errno = EINVAL;

	errno = 0;
	status = nft_pclose(fd);

	forced_waitpid_error_pid = -1;

	assert_int_equal(status, -1);
	assert_int_equal(errno, EINVAL);

	/* Reap for real (bypassing the wrap) to prove the child was killed
	 * rather than merely parked. */
	reaped = -1;
	for (attempts = 0; attempts < 100 && reaped != child; attempts++) {
		reaped = __real_waitpid(child, &real_status, WNOHANG);
		if (reaped == 0) {
			usleep(10000);
			reaped = -1;
		}
	}
	assert_int_equal(reaped, child);
	assert_true(WIFSIGNALED(real_status));
	assert_int_equal(WTERMSIG(real_status), SIGKILL);

	/* nft_abandon_child() still parked it; sweep it back out so it does not
	 * leak into a later test's nft_abandoned_pending() count. */
	assert_int_equal(nft_abandoned_pending(), 0);
}
#endif

/* The descriptor must not survive an exec. A child that inherits the write end
   keeps the pipe open, so the polling thread never sees EOF and blocks to
   script_timeout for a data source that already answered. */
static void test_pipe_is_not_inherited_across_exec(void **state) {
	int pdes[2];
	int status;
	pid_t pid;
	char fdarg[32];

	(void) state;

	assert_true(spine_open_pipe_cloexec(pdes));
	snprintf(fdarg, sizeof(fdarg), "/proc/self/fd/%d", pdes[1]);

	pid = fork();
	assert_true(pid >= 0);

	if (pid == 0) {
		/* exits 0 when the descriptor survived exec, 1 when it did not */
		execl("/bin/sh", "sh", "-c", "test -e \"$0\"", fdarg, (char *) NULL);
		_exit(127);
	}

	assert_int_equal(waitpid(pid, &status, 0), pid);
	assert_true(WIFEXITED(status));
	assert_int_equal(WEXITSTATUS(status), 1);

	close(pdes[0]);
	close(pdes[1]);
}

/* The reaper as nft_pclose() uses it, on a pid the test owns alone. */
static int reap_bounded(pid_t pid, int *pstat, int attempts) {
	static pthread_mutex_t owner = PTHREAD_MUTEX_INITIALIZER;
	pid_t owned = pid;

	return spine_reap_child_owned(&owned, pstat, attempts, &owner);
}

static void test_reap_returns_still_running_rather_than_blocking(void **state) {
	int pstat = 0;
	int status;
	pid_t pid;

	(void) state;

	pid = fork();
	assert_true(pid >= 0);

	if (pid == 0) {
		pause();
		_exit(0);
	}

	/* the shipped code blocked here forever; two attempts must come back */
	assert_int_equal(reap_bounded(pid, &pstat, 2), 1);

	assert_int_equal(kill(pid, SIGKILL), 0);
	assert_int_equal(waitpid(pid, &status, 0), pid);
}

static void test_reap_requires_a_status_buffer(void **state) {
	(void) state;
	assert_int_equal(reap_bounded(getpid(), NULL, 2), -1);
}

/* Past the spin attempts the wait settles into the long interval; the child
 * is still running when the attempts run out. The spare attempts keep the
 * elapsed-time bound from ending the wait while the spin phase is still
 * running on a host with coarse sleep granularity. */
static void test_reap_settles_into_the_long_interval_for_a_running_child(void **state) {
	int pstat = 0;
	int status;
	pid_t pid;

	(void) state;

	pid = fork();
	assert_true(pid >= 0);

	if (pid == 0) {
		pause();
		_exit(0);
	}

	assert_int_equal(reap_bounded(pid, &pstat, NFT_PCLOSE_SPIN_ATTEMPTS + 8), 1);

	assert_int_equal(kill(pid, SIGKILL), 0);
	assert_int_equal(waitpid(pid, &status, 0), pid);
}

static void test_reap_collects_an_exited_child(void **state) {
	int pstat = 0;
	pid_t pid;

	(void) state;

	pid = fork();
	assert_true(pid >= 0);

	if (pid == 0) {
		_exit(3);
	}

	/* an instrumented child writes its coverage counters before it exits, which
	 * can take longer than 20 short sleeps; the call returns once it is reaped */
	assert_int_equal(reap_bounded(pid, &pstat, NFT_PCLOSE_SPIN_ATTEMPTS + 20), 0);
	assert_true(WIFEXITED(pstat));
	assert_int_equal(WEXITSTATUS(pstat), 3);
}

#ifdef SPINE_TEST_WRAP_WAITPID
/* A signal can interrupt waitpid(). The reap retries within the same attempt
 * instead of spending an attempt, and still collects the child's status. */
static void test_reap_retries_an_interrupted_wait(void **state) {
	int pstat = 0;
	int result;
	pid_t pid;

	(void) state;

	pid = fork();
	assert_true(pid >= 0);

	if (pid == 0) {
		_exit(4);
	}

	forced_waitpid_error_pid = pid;
	forced_waitpid_error_errno = EINTR;
	forced_waitpid_error_count = 3;
	forced_waitpid_error_calls = 0;

	result = reap_bounded(pid, &pstat, NFT_PCLOSE_SPIN_ATTEMPTS + 20);

	forced_waitpid_error_pid = -1;
	forced_waitpid_error_count = 0;

	assert_int_equal(result, 0);
	assert_int_equal(forced_waitpid_error_calls, 3);
	assert_true(WIFEXITED(pstat));
	assert_int_equal(WEXITSTATUS(pstat), 4);
}
#endif

static void test_reap_reports_an_already_reaped_child(void **state) {
	int pstat = 99;
	int status;
	pid_t pid;

	(void) state;

	pid = fork();
	assert_true(pid >= 0);

	if (pid == 0) {
		_exit(0);
	}

	assert_int_equal(waitpid(pid, &status, 0), pid);

	/* ECHILD: someone else took the status, which is success with none */
	assert_int_equal(reap_bounded(pid, &pstat, 2), 0);
	assert_int_equal(pstat, 0);
}

static void test_nft_pclose_does_not_block_on_a_lingering_child(void **state) {
	char ready[6] = {0};
	int fd;
	double start;
	int attempts;

	(void) state;
	fd = nft_popen("printf ready; while :; do sleep 1; done", "r");
	assert_true(fd >= 0);
	assert_int_equal(read(fd, ready, 5), 5);
	assert_string_equal(ready, "ready");

	start = get_time_as_double();
	assert_int_equal(nft_pclose(fd), -1);

	/* The removed escalating spin/sleep/SIGTERM/SIGKILL sequence took up to
	 * ~5 seconds here. nft_pclose() must kill the child and hand it to the
	 * abandoned-pid sweep instead of blocking waiting for it to exit. */
	assert_true(get_time_as_double() - start < 0.5);

	for (attempts = 0; attempts < 50; attempts++) {
		if (nft_abandoned_pending() == 0) {
			break;
		}
		usleep(20000);
	}
	assert_int_equal(nft_abandoned_pending(), 0);
}

/* --- exec_poll(): a script is read until it closes its output ----------- */

/* A count script whose second line comes 0.2 s after the first and a value
 * written in two pieces are read whole. One read took only the first piece.
 * A NUL in a later piece is still U, and so is output still open when the
 * script times out, even after a first piece arrived. */
static void test_exec_poll_reads_until_the_script_closes_its_output(void **state) {
	char lines[] = "/bin/sh -c 'echo a; sleep 0.2; echo b'";
	char pieces[] = "/bin/sh -c 'printf 1; sleep 0.2; printf 2'";
	char late_nul[] = "/bin/sh -c 'printf 4; sleep 0.2; printf \"2\\000\"'";
	char left_open[] = "/bin/sh -c 'printf 1; sleep 3'";
	int previous_timeout = set.php.script_timeout;
	host_t host;
	char *result;

	(void) state;
	memset(&host, 0, sizeof(host));
	set.php.script_timeout = 5;
	assert_int_equal(spine_permits_init(&available_scripts, 1), 0);

	result = exec_poll(&host, lines, 1, "DQ");
	assert_string_equal(result, "a\nb\n");
	free(result);

	result = exec_poll(&host, pieces, 1, "DS");
	assert_string_equal(result, "12");
	free(result);

	result = exec_poll(&host, late_nul, 1, "DS");
	assert_string_equal(result, "U");
	free(result);

	set.php.script_timeout = 1;
	result = exec_poll(&host, left_open, 1, "DS");
	assert_string_equal(result, "U");
	free(result);

	assert_int_equal(spine_permits_available(&available_scripts), 1);
	assert_int_equal(spine_permits_destroy(&available_scripts), 0);
	set.php.script_timeout = previous_timeout;
}

#ifdef SPINE_TEST_WRAP_WAIT_READABLE
/* A failed wait for script output is U whichever errno the wait reports,
 * and the script's permit is still returned. */
static void test_exec_poll_reports_a_failed_wait_for_script_output(void **state) {
	static const int errors[] = {EBADF, EINVAL, EIO};
	int previous_timeout = set.php.script_timeout;
	host_t host;
	char command[64];
	char *result;
	size_t index;

	(void) state;
	memset(&host, 0, sizeof(host));
	set.php.script_timeout = 5;
	assert_int_equal(spine_permits_init(&available_scripts, 1), 0);

	for (index = 0; index < sizeof(errors) / sizeof(errors[0]); index++) {
		snprintf(command, sizeof(command), "%s", "/bin/sh -c 'printf 1'");
		forced_wait_readable_errno = errors[index];
		result = exec_poll(&host, command, 1, "DS");
		forced_wait_readable_errno = 0;
		assert_string_equal(result, "U");
		free(result);
	}

	assert_int_equal(spine_permits_available(&available_scripts), 1);
	assert_int_equal(spine_permits_destroy(&available_scripts), 0);
	set.php.script_timeout = previous_timeout;
}
#endif

int main(void) {

	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_strncopy_truncates_within_the_buffer),
		cmocka_unit_test(test_strncopy_copies_a_short_source_whole),
		cmocka_unit_test(test_strncopy_handles_a_zero_size),
		cmocka_unit_test(test_strncopy_terminates_an_exact_fit),
		cmocka_unit_test(test_regex_replace_returns_the_match),
		cmocka_unit_test(test_regex_replace_passes_through_on_no_match),
		cmocka_unit_test(test_regex_replace_passes_through_on_bad_pattern),
		cmocka_unit_test(test_spine_appendf_terminates_after_an_encoding_error),
		cmocka_unit_test(test_bounded_formatters),
		cmocka_unit_test(test_settings_overrides_and_unrecognised_booleans),
		cmocka_unit_test(test_ltrim_of_only_trim_characters_is_empty),
		cmocka_unit_test(test_fatal_signal_handler_reports_each_signal),
		cmocka_unit_test(test_spine_appendf_reports_truncation_and_guards),
		cmocka_unit_test(test_statement_label_names_the_verb_and_table_only),
		cmocka_unit_test(test_all_digits),
		cmocka_unit_test(test_is_ipaddress),
		cmocka_unit_test(test_trim_family),
		cmocka_unit_test(test_reverse),
		cmocka_unit_test(test_strpos),
		cmocka_unit_test(test_char_count),
		cmocka_unit_test(test_strip_alpha),
		cmocka_unit_test(test_add_slashes_doubles_a_backslash),
		cmocka_unit_test(test_add_slashes_passes_plain_text_through),
		cmocka_unit_test(test_row_alias_upsert_version_gate),
		cmocka_unit_test(test_database_tls_policy),
		cmocka_unit_test(test_local_and_remote_database_lease_adapters),
		cmocka_unit_test(test_file_exists),
		cmocka_unit_test(test_get_time_as_double_advances),
		cmocka_unit_test(test_get_checksum_is_stable),
		cmocka_unit_test(test_get_checksum_accepts_unaligned_bytes),
		cmocka_unit_test(test_rtrim_empty_and_fully_trimmed),
		cmocka_unit_test(test_icmp_classify_accepts_our_reply),
		cmocka_unit_test(test_icmp_classify_rejects_a_runt),
		cmocka_unit_test(test_icmp_classify_rejects_a_bad_ihl),
		cmocka_unit_test(test_icmp_classify_rejects_a_non_echo),
		cmocka_unit_test(test_icmp_classify_rejects_another_hosts_reply),
		cmocka_unit_test(test_icmp_classify_rejects_a_null_buffer),
		cmocka_unit_test(test_icmp_dgram_classify_accepts_our_reply),
		cmocka_unit_test(test_icmp_dgram_classify_rejects_what_is_not_our_reply),
		cmocka_unit_test(test_namebyhost_plain_hostname),
		cmocka_unit_test(test_namebyhost_is_reentrant_across_calls),
		cmocka_unit_test(test_namebyhost_tcpv6_method_keeps_the_full_hostname),
		cmocka_unit_test(test_config_defaults_populates_the_set),
		cmocka_unit_test(test_read_spine_config_rejects_a_missing_file),
		cmocka_unit_test(test_read_spine_config_reads_settings),
		cmocka_unit_test(test_get_date_format_returns_cached_storage),
		cmocka_unit_test(test_set_date_format_clamps_an_out_of_range_format),
		cmocka_unit_test(test_get_date_format_covers_each_supported_format),
		cmocka_unit_test(test_is_debug_device_matches_only_listed_ids),
		cmocka_unit_test(test_nft_pclose_has_one_owner_per_registry_entry),
		cmocka_unit_test(test_nft_pclose_cancellation_releases_registry_entry),
		cmocka_unit_test(test_nft_pclose_early_error_preserves_cancellation_mode),
		cmocka_unit_test(test_cloexec_is_set_on_both_pipe_ends),
		cmocka_unit_test(test_cloexec_pipe_is_a_working_pipe),
		cmocka_unit_test(test_duplicated_descriptor_is_close_on_exec),
		cmocka_unit_test(test_existing_pipe_on_stdout_does_not_close_a_new_child_redirect),
		cmocka_unit_test(test_pipe_is_not_inherited_across_exec),
		cmocka_unit_test(test_reap_returns_still_running_rather_than_blocking),
		cmocka_unit_test(test_reap_requires_a_status_buffer),
		cmocka_unit_test(test_reap_settles_into_the_long_interval_for_a_running_child),
		cmocka_unit_test(test_reap_collects_an_exited_child),
#ifdef SPINE_TEST_WRAP_WAITPID
		cmocka_unit_test(test_reap_retries_an_interrupted_wait),
#endif
		cmocka_unit_test(test_reap_reports_an_already_reaped_child),
		cmocka_unit_test(test_nft_pclose_does_not_block_on_a_lingering_child),
		cmocka_unit_test(test_abandoned_children_are_swept_and_capacity_is_bounded),
		cmocka_unit_test(test_exec_poll_reads_until_the_script_closes_its_output),
#ifdef SPINE_TEST_WRAP_WAIT_READABLE
		cmocka_unit_test(test_exec_poll_reports_a_failed_wait_for_script_output),
#endif
#ifdef SPINE_TEST_WRAP_WAITPID
		cmocka_unit_test(test_nft_pclose_kills_child_when_waitpid_errors),
#endif
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
