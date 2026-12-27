/*
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * Project contributor history: CONTRIBUTORS.md.
 */

/* Production-linked PHP Script Server runtime tests.
 *
 * These use a real child, real close-on-exec pipes and the shipped php.c.
 * They deliberately avoid a Cacti/PHP installation while covering the hot
 * init -> command -> response -> close lifecycle and deterministic failures.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <poll.h>

#include "internal/common.h"
#include "app/spine.h"
#include "script/server.h"
#include "tests/support/child_run.h"

static pthread_mutex_t spawn_barrier_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t spawn_barrier_cond = PTHREAD_COND_INITIALIZER;
static int block_shell_spawn;
static int block_php_spawn;
static int shell_spawn_reached;
static int release_shell_spawn;
static int fail_next_dup;
static int fail_duplicated_cloexec;
static int fail_next_cloexec;
static __thread int duplicated_fd = -1;
static int fail_next_setsigdefault;
static int track_spawnattr_destroy;
static int spawnattr_destroyed;
static int php_spawn_calls;
static int fail_php_spawn_call;
static int fail_next_sigmask;
static int track_write;
static int write_calls;
static struct rlimit saved_nofile;
static int restore_nofile;
static int pipe_calls;
static int fail_pipe_call;
static int spawn_before_cloexec;
static pid_t window_child;
static int stdout_pipe_call;
static int fail_file_actions_init;
static int fail_shell_spawn;
static int empty_script_response;
static int fail_spawnattr_init;
static int php_spawn_errors_left;
static int php_spawn_error;
static const char *fail_strdup_text;
static pid_t fail_waitpid_pid;
static pid_t fail_kill_pid;
#ifdef SPINE_PHP_TRYLOCK_WRAP
static int trylock_calls;
static int fail_trylock_call;
static int hook_trylock_call;
static void (*trylock_hook)(void);
#endif

static int duplicate_at_fdsetsize(int fd) {
	struct rlimit limit;
	struct rlimit raised;
	int duplicate;

	if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur <= FD_SETSIZE &&
	    limit.rlim_max > FD_SETSIZE) {
		raised = limit;
		raised.rlim_cur = FD_SETSIZE + 1;
		if (raised.rlim_cur > raised.rlim_max)
			raised.rlim_cur = raised.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &raised) == 0) {
			saved_nofile = limit;
			restore_nofile = TRUE;
		}
	}

	duplicate = fcntl(fd, F_DUPFD, FD_SETSIZE);
	if (duplicate < FD_SETSIZE)
		skip();

	return duplicate;
}

int spine_php_test_sigmask(int how, const sigset_t *set, sigset_t *oldset) {
	if (fail_next_sigmask && how == SIG_BLOCK) {
		fail_next_sigmask = FALSE;
		return EAGAIN;
	}
	return pthread_sigmask(how, set, oldset);
}

ssize_t __real_write(int fd, const void *buffer, size_t length);
ssize_t __wrap_write(int fd, const void *buffer, size_t length) {
	if (track_write) write_calls++;
	return __real_write(fd, buffer, length);
}

int __real_dup(int fd);
int __wrap_dup(int fd) {
	int result;
	if (fail_next_dup) {
		fail_next_dup = FALSE;
		errno = EMFILE;
		return -1;
	}
	result = __real_dup(fd);
	duplicated_fd = result;
	return result;
}

int __real_fcntl(int fd, int command, ...);
int __wrap_fcntl(int fd, int command, ...) {
	va_list args;
	int argument;

	if ((fail_next_cloexec || (fail_duplicated_cloexec && fd == duplicated_fd)) &&
	    command == F_SETFD) {
		fail_next_cloexec = FALSE;
		fail_duplicated_cloexec = FALSE;
		errno = EIO;
		return -1;
	}
	if (spawn_before_cloexec && command == F_SETFD) {
		spawn_before_cloexec = FALSE;
		window_child = fork();
		if (window_child == 0) {
			execl("/bin/sleep", "sleep", "5", NULL);
			_exit(127);
		}
	}
	if (command == F_GETFD) return __real_fcntl(fd, command);
	va_start(args, command);
	argument = va_arg(args, int);
	va_end(args);
	return __real_fcntl(fd, command, argument);
}

int __real_posix_spawn(pid_t *pid, const char *path,
	const posix_spawn_file_actions_t *actions,
	const posix_spawnattr_t *attributes,
	char *const argv[], char *const envp[]);

int __wrap_posix_spawn(pid_t *pid, const char *path,
	const posix_spawn_file_actions_t *actions,
	const posix_spawnattr_t *attributes,
	char *const argv[], char *const envp[]) {
	if (strcmp(path, PHP_TEST_SERVER_PATH) == 0) {
		php_spawn_calls++;
		if (php_spawn_calls == fail_php_spawn_call) return EIO;
		if (php_spawn_errors_left > 0) {
			php_spawn_errors_left--;
			return php_spawn_error;
		}
	}
	if (fail_shell_spawn && strcmp(path, "/bin/sh") == 0) return EIO;
	if ((block_shell_spawn && strcmp(path, "/bin/sh") == 0) ||
	    (block_php_spawn && strcmp(path, PHP_TEST_SERVER_PATH) == 0)) {
		pthread_mutex_lock(&spawn_barrier_mutex);
		shell_spawn_reached = TRUE;
		pthread_cond_broadcast(&spawn_barrier_cond);
		while (!release_shell_spawn) {
			pthread_cond_wait(&spawn_barrier_cond, &spawn_barrier_mutex);
		}
		pthread_mutex_unlock(&spawn_barrier_mutex);
	}

	return __real_posix_spawn(pid, path, actions, attributes, argv, envp);
}

int __real_posix_spawnattr_setsigdefault(posix_spawnattr_t *attr, const sigset_t *defaults);
int __wrap_posix_spawnattr_setsigdefault(posix_spawnattr_t *attr, const sigset_t *defaults) {
	if (fail_next_setsigdefault) {
		fail_next_setsigdefault = FALSE;
		return EIO;
	}
	return __real_posix_spawnattr_setsigdefault(attr, defaults);
}

int __real_posix_spawnattr_destroy(posix_spawnattr_t *attr);
int __wrap_posix_spawnattr_destroy(posix_spawnattr_t *attr) {
	if (track_spawnattr_destroy) spawnattr_destroyed = TRUE;
	return __real_posix_spawnattr_destroy(attr);
}

extern char *__real_php_readpipe(int php_process, const char *command);
char *__wrap_php_readpipe(int php_process, const char *command) {
	if (empty_script_response) {
		empty_script_response = FALSE;
		/* the reader's buffers are always RESULTS_BUFFER bytes, here holding "" */
		return calloc(RESULTS_BUFFER, 1);
	}
	return __real_php_readpipe(php_process, command);
}

int __real_pipe(int descriptors[2]);
#ifdef HAVE_PIPE2
int __real_pipe2(int descriptors[2], int flags);
#endif
static int open_test_pipe(int descriptors[2], int flags) {
	int result;

	pipe_calls++;
	if (pipe_calls == fail_pipe_call) {
		errno = EMFILE;
		return -1;
	}
#ifdef HAVE_PIPE2
	result = flags ? __real_pipe2(descriptors, flags) : __real_pipe(descriptors);
#else
	result = __real_pipe(descriptors);
#endif
	/* Put the write end where the script server's stdout normally sits, as
	 * happens when a daemon starts with descriptor 1 closed. */
	if (result == 0 && pipe_calls == stdout_pipe_call) {
		if (dup2(descriptors[1], STDOUT_FILENO) < 0) return -1;
		close(descriptors[1]);
		descriptors[1] = STDOUT_FILENO;
		if (flags && __real_fcntl(STDOUT_FILENO, F_SETFD, FD_CLOEXEC) < 0) return -1;
	}
	return result;
}

int __wrap_pipe(int descriptors[2]) {
	return open_test_pipe(descriptors, 0);
}

#ifdef HAVE_PIPE2
int __wrap_pipe2(int descriptors[2], int flags) {
	return open_test_pipe(descriptors, flags);
}
#endif

int __real_posix_spawn_file_actions_init(posix_spawn_file_actions_t *actions);
int __wrap_posix_spawn_file_actions_init(posix_spawn_file_actions_t *actions) {
	if (fail_file_actions_init) {
		fail_file_actions_init = FALSE;
		return ENOMEM;
	}
	return __real_posix_spawn_file_actions_init(actions);
}

int __real_posix_spawnattr_init(posix_spawnattr_t *attr);
int __wrap_posix_spawnattr_init(posix_spawnattr_t *attr) {
	if (fail_spawnattr_init) {
		fail_spawnattr_init = FALSE;
		return ENOMEM;
	}
	return __real_posix_spawnattr_init(attr);
}

char *__real_strdup(const char *text);
char *__wrap_strdup(const char *text) {
	if (fail_strdup_text != NULL && strcmp(text, fail_strdup_text) == 0) {
		fail_strdup_text = NULL;
		errno = ENOMEM;
		return NULL;
	}
	return __real_strdup(text);
}

pid_t __real_waitpid(pid_t pid, int *status, int options);
pid_t __wrap_waitpid(pid_t pid, int *status, int options) {
	if (pid > 1 && pid == fail_waitpid_pid) {
		fail_waitpid_pid = 0;
		errno = EINVAL;
		return -1;
	}
	return __real_waitpid(pid, status, options);
}

int __real_kill(pid_t pid, int signal_number);
int __wrap_kill(pid_t pid, int signal_number) {
	if (pid > 1 && pid == fail_kill_pid && signal_number == SIGKILL) {
		fail_kill_pid = 0;
		errno = EPERM;
		return -1;
	}
	return __real_kill(pid, signal_number);
}

#ifdef SPINE_PHP_TRYLOCK_WRAP
int __real_pthread_mutex_trylock(pthread_mutex_t *mutex);
int __wrap_pthread_mutex_trylock(pthread_mutex_t *mutex) {
	trylock_calls++;
	if (trylock_calls == fail_trylock_call) return EBUSY;
	if (trylock_calls == hook_trylock_call && trylock_hook != NULL) trylock_hook();
	return __real_pthread_mutex_trylock(mutex);
}
#endif

static int php_setup(void **state) {
	(void) state;
	memset(&set, 0, sizeof(set));
	init_mutexes();
	signal(SIGPIPE, SIG_IGN);

	php_processes = calloc(MAX_PHP_SERVERS, sizeof(*php_processes));
	assert_non_null(php_processes);
	php_processes_initialize(php_processes, MAX_PHP_SERVERS);

	set.php.php_servers = 2;
	set.php.script_timeout = 1;
	set.cacti_version = 1300;
	set.poller.poller_id = 1;
	set.logging.log_destination = LOGDEST_STDOUT;
	block_shell_spawn = FALSE;
	block_php_spawn = FALSE;
	shell_spawn_reached = FALSE;
	release_shell_spawn = FALSE;
	fail_next_dup = FALSE;
	fail_duplicated_cloexec = FALSE;
	fail_next_cloexec = FALSE;
	duplicated_fd = -1;
	fail_next_setsigdefault = FALSE;
	track_spawnattr_destroy = FALSE;
	spawnattr_destroyed = FALSE;
	php_spawn_calls = 0;
	fail_php_spawn_call = 0;
	fail_next_sigmask = FALSE;
	track_write = FALSE;
	write_calls = 0;
	restore_nofile = FALSE;
	pipe_calls = 0;
	fail_pipe_call = 0;
	stdout_pipe_call = 0;
	fail_file_actions_init = FALSE;
	fail_shell_spawn = FALSE;
	empty_script_response = FALSE;
	fail_spawnattr_init = FALSE;
	php_spawn_errors_left = 0;
	php_spawn_error = 0;
	fail_strdup_text = NULL;
	fail_waitpid_pid = 0;
	fail_kill_pid = 0;
#ifdef SPINE_PHP_TRYLOCK_WRAP
	trylock_calls = 0;
	fail_trylock_call = 0;
	hook_trylock_call = 0;
	trylock_hook = NULL;
#endif
	snprintf(set.php.path_php, sizeof(set.php.path_php), "%s", PHP_TEST_SERVER_PATH);
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "normal");
	return 0;
}

static int php_teardown(void **state) {
	int i;

	(void) state;
	if (php_processes != NULL) {
		for (i = 0; i < MAX_PHP_SERVERS; i++) {
			if (php_processes[i].php_pid > 1) {
				php_close(i);
			} else {
				if (php_processes[i].php_read_fd > STDERR_FILENO)
					close(php_processes[i].php_read_fd);
				if (php_processes[i].php_write_fd > STDERR_FILENO &&
				    php_processes[i].php_write_fd != php_processes[i].php_read_fd)
					close(php_processes[i].php_write_fd);
			}
		}
		free(php_processes);
		php_processes = NULL;
	}
	if (restore_nofile) {
		(void)setrlimit(RLIMIT_NOFILE, &saved_nofile);
		restore_nofile = FALSE;
	}
	return 0;
}

static void test_round_robin_wraps_at_server_count(void **state) {
	(void) state;
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_pid = 10;
	php_processes[0].php_read_fd = 10;
	php_processes[0].php_write_fd = 11;
	php_processes[1].php_state = PHP_READY;
	php_processes[1].php_pid = 12;
	php_processes[1].php_read_fd = 12;
	php_processes[1].php_write_fd = 13;
	set.php.php_current_server = set.php.php_servers;
	assert_int_equal(php_get_process(), 0);
	assert_int_equal(php_get_process(), 1);
	assert_int_equal(php_get_process(), 0);
	php_processes[0].php_pid = php_processes[0].php_read_fd = php_processes[0].php_write_fd = -1;
	php_processes[1].php_pid = php_processes[1].php_read_fd = php_processes[1].php_write_fd = -1;
}

static void test_process_slot_initialization_invalidates_zero_descriptors(void **state) {
	php_t slots[3] = {{0}};
	int i;

	(void) state;
	php_processes_initialize(slots, 3);
	for (i = 0; i < 3; i++) {
		assert_int_equal(slots[i].php_state, PHP_BUSY);
		assert_int_equal(slots[i].php_pid, -1);
		assert_int_equal(slots[i].php_read_fd, -1);
		assert_int_equal(slots[i].php_write_fd, -1);
	}
}

static void test_round_robin_rejects_failed_slots(void **state) {
	(void) state;
	snprintf(set.php.path_php, sizeof(set.php.path_php), "%s", "/does/not/exist/spine-php-test");
	assert_int_equal(php_get_process(), -1);
}

static void test_round_robin_returns_a_healthy_slot_when_all_are_contended(void **state) {
	int i;
	(void) state;

	for (i = 0; i < set.php.php_servers; i++) {
		php_processes[i].php_state = PHP_READY;
		php_processes[i].php_pid = 100 + i;
		php_processes[i].php_read_fd = 20 + (i * 2);
		php_processes[i].php_write_fd = 21 + (i * 2);
		thread_mutex_lock(LOCK_PHP_PROC_0 + i);
	}

	set.php.php_current_server = 0;
	assert_int_equal(php_get_process(), 0);

	for (i = 0; i < set.php.php_servers; i++) {
		thread_mutex_unlock(LOCK_PHP_PROC_0 + i);
		php_processes[i].php_pid = -1;
		php_processes[i].php_read_fd = -1;
		php_processes[i].php_write_fd = -1;
	}
}

static void *hold_php_slot(void *arg) {
	int slot = *(int *)arg;

	thread_mutex_lock(LOCK_PHP_PROC_0 + slot);
	pthread_mutex_lock(&spawn_barrier_mutex);
	shell_spawn_reached = TRUE;
	pthread_cond_broadcast(&spawn_barrier_cond);
	while (!release_shell_spawn) {
		pthread_cond_wait(&spawn_barrier_cond, &spawn_barrier_mutex);
	}
	pthread_mutex_unlock(&spawn_barrier_mutex);
	thread_mutex_unlock(LOCK_PHP_PROC_0 + slot);
	return NULL;
}

static void test_dead_slot_is_recovered_while_another_slot_is_contended(void **state) {
	pthread_t holder;
	int held_slot = 0;
	int selected;
	(void) state;

	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_pid = 100;
	php_processes[0].php_read_fd = 20;
	php_processes[0].php_write_fd = 21;
	set.php.php_current_server = 0;
	assert_int_equal(pthread_create(&holder, NULL, hold_php_slot, &held_slot), 0);
	pthread_mutex_lock(&spawn_barrier_mutex);
	while (!shell_spawn_reached) {
		pthread_cond_wait(&spawn_barrier_cond, &spawn_barrier_mutex);
	}
	pthread_mutex_unlock(&spawn_barrier_mutex);

	selected = php_get_process();
	assert_int_equal(selected, 1);
	assert_int_equal(php_processes[1].php_state, PHP_READY);

	pthread_mutex_lock(&spawn_barrier_mutex);
	release_shell_spawn = TRUE;
	pthread_cond_broadcast(&spawn_barrier_cond);
	pthread_mutex_unlock(&spawn_barrier_mutex);
	assert_int_equal(pthread_join(holder, NULL), 0);
	php_processes[0].php_pid = -1;
	php_processes[0].php_read_fd = -1;
	php_processes[0].php_write_fd = -1;
}

static void test_failed_recovery_falls_back_to_the_contended_slot(void **state) {
	pthread_t holder;
	int held_slot = 0;
	int selected;
	(void) state;

	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_pid = 100;
	php_processes[0].php_read_fd = 20;
	php_processes[0].php_write_fd = 21;
	set.php.php_current_server = 0;
	snprintf(set.php.path_php, sizeof(set.php.path_php), "%s", "/does/not/exist/spine-php-test");
	assert_int_equal(pthread_create(&holder, NULL, hold_php_slot, &held_slot), 0);
	pthread_mutex_lock(&spawn_barrier_mutex);
	while (!shell_spawn_reached) {
		pthread_cond_wait(&spawn_barrier_cond, &spawn_barrier_mutex);
	}
	pthread_mutex_unlock(&spawn_barrier_mutex);

	selected = php_get_process();
	assert_int_equal(selected, 0);

	pthread_mutex_lock(&spawn_barrier_mutex);
	release_shell_spawn = TRUE;
	pthread_cond_broadcast(&spawn_barrier_cond);
	pthread_mutex_unlock(&spawn_barrier_mutex);
	assert_int_equal(pthread_join(holder, NULL), 0);
	php_processes[0].php_pid = -1;
	php_processes[0].php_read_fd = -1;
	php_processes[0].php_write_fd = -1;
}

static void noop_sigpipe_handler(int signal_number) {
	(void) signal_number;
}

static void test_broken_pipe_with_runtime_sigpipe_handler_does_not_block(void **state) {
	struct sigaction action;
	int pdes[2];
	pid_t child;
	int status;
	int attempts;
	(void) state;

	assert_int_equal(pipe(pdes), 0);
	close(pdes[0]);
	child = fork();
	assert_true(child >= 0);
	if (child == 0) {
		memset(&action, 0, sizeof(action));
		action.sa_handler = noop_sigpipe_handler;
		sigemptyset(&action.sa_mask);
		if (sigaction(SIGPIPE, &action, NULL) != 0) _exit(2);
		errno = 0;
		if (php_write_no_sigpipe_for_test(pdes[1], "x", 1) != -1 || errno != EPIPE)
			_exit(3);
		_exit(0);
	}
	close(pdes[1]);
	for (attempts = 0; attempts < 100; attempts++) {
		pid_t waited = waitpid(child, &status, WNOHANG);
		if (waited == child) break;
		assert_true(waited == 0 || (waited < 0 && errno == EINTR));
		usleep(10000);
	}
	if (attempts == 100) {
		kill(child, SIGKILL);
		waitpid(child, &status, 0);
		fail_msg("SIGPIPE-protected write blocked for more than one second");
	}
	assert_true(WIFEXITED(status));
	assert_int_equal(WEXITSTATUS(status), 0);
}

static void test_sigmask_failure_prevents_the_pipe_write(void **state) {
	(void) state;

	fail_next_sigmask = TRUE;
	track_write = TRUE;
	errno = 0;
	assert_int_equal(php_write_no_sigpipe_for_test(-1, "x", 1), -1);
	assert_int_equal(errno, EAGAIN);
	assert_int_equal(write_calls, 0);
	track_write = FALSE;
}

static void test_preexisting_pending_sigpipe_is_preserved(void **state) {
	struct sigaction saved_action;
	struct sigaction default_action;
	sigset_t blocked;
	sigset_t old_mask;
	sigset_t pending;
	int pdes[2];
	int received_signal = 0;
	int result;
	int saved_errno;
	int pending_before;
	int pending_after;

	(void) state;
	assert_int_equal(sigaction(SIGPIPE, NULL, &saved_action), 0);
	sigemptyset(&blocked);
	sigaddset(&blocked, SIGPIPE);
	assert_int_equal(pthread_sigmask(SIG_BLOCK, &blocked, &old_mask), 0);
	memset(&default_action, 0, sizeof(default_action));
	default_action.sa_handler = SIG_DFL;
	sigemptyset(&default_action.sa_mask);
	assert_int_equal(sigaction(SIGPIPE, &default_action, NULL), 0);
	assert_int_equal(raise(SIGPIPE), 0);
	assert_int_equal(sigpending(&pending), 0);
	pending_before = sigismember(&pending, SIGPIPE);

	assert_int_equal(pipe(pdes), 0);
	close(pdes[0]);
	errno = 0;
	result = (int)php_write_no_sigpipe_for_test(pdes[1], "x", 1);
	saved_errno = errno;
	assert_int_equal(sigpending(&pending), 0);
	pending_after = sigismember(&pending, SIGPIPE);
	close(pdes[1]);
	assert_int_equal(sigwait(&blocked, &received_signal), 0);
	assert_int_equal(sigaction(SIGPIPE, &saved_action, NULL), 0);
	assert_int_equal(pthread_sigmask(SIG_SETMASK, &old_mask, NULL), 0);

	assert_true(pending_before);
	assert_int_equal(result, -1);
	assert_int_equal(saved_errno, EPIPE);
	assert_true(pending_after);
	assert_int_equal(received_signal, SIGPIPE);
}

static void test_spawnattr_sigpipe_failure_destroys_initialized_attr(void **state) {
	posix_spawnattr_t attr;
	(void) state;

	fail_next_setsigdefault = TRUE;
	track_spawnattr_destroy = TRUE;
	errno = 0;
	assert_int_equal(spine_spawnattr_sigpipe_default(&attr), -1);
	assert_int_equal(errno, EIO);
	assert_true(spawnattr_destroyed);
	track_spawnattr_destroy = FALSE;
}

static void test_full_script_server_lifecycle(void **state) {
	char *result;

	(void) state;
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	assert_true(php_processes[0].php_pid > 1);
	assert_true(php_processes[0].php_read_fd >= 0);
	assert_true(php_processes[0].php_write_fd >= 0);

	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);

	php_close(0);
	assert_int_equal(php_processes[0].php_pid, -1);
	assert_int_equal(php_processes[0].php_read_fd, -1);
	assert_int_equal(php_processes[0].php_write_fd, -1);
}

static void test_legacy_cacti_version_uses_positional_poller_id(void **state) {
	(void) state;
	set.cacti_version = 1222;
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	php_close(0);
}

static void test_remote_poller_id_uses_environ_argument(void **state) {
	(void) state;
	set.poller.poller_id = 2;
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	php_close(0);
}

static void test_php_child_restores_sigpipe_default(void **state) {
	(void) state;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "check-sigpipe");
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
}

static void test_script_server_lifecycle_with_stdio_closed(void **state) {
	int saved_stdin;
	int saved_stdout;
	int init_result;
	char *result = NULL;

	(void) state;
	saved_stdin = dup(STDIN_FILENO);
	saved_stdout = dup(STDOUT_FILENO);
	assert_true(saved_stdin >= 0);
	assert_true(saved_stdout >= 0);

	close(STDIN_FILENO);
	close(STDOUT_FILENO);
	init_result = php_init(0);
	if (init_result == TRUE) {
		result = php_cmd("poll 7", 0);
		php_close(0);
	}

	dup2(saved_stdin, STDIN_FILENO);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdin);
	close(saved_stdout);

	assert_int_equal(init_result, TRUE);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);
}

struct popen_thread_result {
	int fd;
};

static void *open_script_while_blocked(void *arg) {
	struct popen_thread_result *result = arg;
	result->fd = nft_popen("printf concurrent-visible", "r");
	return NULL;
}

static void test_php_spawn_does_not_inherit_an_nft_collision_descriptor(void **state) {
	struct popen_thread_result opened = { .fd = -1 };
	pthread_t thread;
	struct pollfd pfd;
	char output[128] = {0};
	ssize_t n;
	int total = 0;
	int reached_eof = FALSE;
	int saved_stdin;
	int saved_stdout;
	int init_result;

	(void) state;
	saved_stdin = dup(STDIN_FILENO);
	saved_stdout = dup(STDOUT_FILENO);
	assert_true(saved_stdin >= 0);
	assert_true(saved_stdout >= 0);
	close(STDIN_FILENO);
	close(STDOUT_FILENO);

	block_shell_spawn = TRUE;
	assert_int_equal(pthread_create(&thread, NULL, open_script_while_blocked, &opened), 0);
	pthread_mutex_lock(&spawn_barrier_mutex);
	while (!shell_spawn_reached) {
		pthread_cond_wait(&spawn_barrier_cond, &spawn_barrier_mutex);
	}
	pthread_mutex_unlock(&spawn_barrier_mutex);

	/* The nft_popen collision duplicate exists but has not spawned yet. A PHP
	 * child started in this window must not inherit that pipe write end. */
	init_result = php_init(0);

	pthread_mutex_lock(&spawn_barrier_mutex);
	release_shell_spawn = TRUE;
	pthread_cond_broadcast(&spawn_barrier_cond);
	pthread_mutex_unlock(&spawn_barrier_mutex);
	assert_int_equal(pthread_join(thread, NULL), 0);

	if (opened.fd >= 0) {
		pfd.fd = opened.fd;
		pfd.events = POLLIN;
		while (poll(&pfd, 1, 2000) > 0) {
			n = read(opened.fd, output + total, sizeof(output) - 1 - (size_t)total);
			if (n == 0) {
				reached_eof = TRUE;
				break;
			}
			if (n < 0) break;
			total += (int)n;
			if ((size_t)total >= sizeof(output) - 1) break;
		}
		output[total] = '\0';
	}

	if (init_result == TRUE) php_close(0);
	if (opened.fd >= 0) nft_pclose(opened.fd);
	dup2(saved_stdin, STDIN_FILENO);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdin);
	close(saved_stdout);

	assert_int_equal(init_result, TRUE);
	assert_true(opened.fd >= 0);
	assert_non_null(strstr(output, "concurrent-visible"));
	assert_true(reached_eof);
}

static void test_init_marks_an_unexpected_handshake_busy(void **state) {
	(void) state;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "bad-start");
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
}

static void test_busy_handshake_is_recovered_on_the_next_poll(void **state) {
	char *result;
	int process;
	pid_t failed_pid;

	(void) state;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "bad-start");
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
	failed_pid = php_processes[0].php_pid;
	assert_true(failed_pid > 1);
	assert_true(php_processes[0].php_read_fd >= 0);
	assert_true(php_processes[0].php_write_fd >= 0);

	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "normal");
	process = php_get_process();
	assert_int_equal(process, 0);
	assert_true(php_processes[0].php_pid > 1);
	assert_int_not_equal(php_processes[0].php_pid, failed_pid);
	errno = 0;
	assert_int_equal(waitpid(failed_pid, NULL, WNOHANG), -1);
	assert_int_equal(errno, ECHILD);
	result = php_cmd("poll 7", process);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);
}

struct php_thread_result {
	int process;
	char *command_result;
};

static int command_finished;

static void *get_php_process_thread(void *arg) {
	struct php_thread_result *result = arg;
	result->process = php_get_process();
	return NULL;
}

static void *run_php_command_thread(void *arg) {
	struct php_thread_result *result = arg;
	result->command_result = php_cmd("poll 7", 0);
	pthread_mutex_lock(&spawn_barrier_mutex);
	command_finished = TRUE;
	pthread_cond_broadcast(&spawn_barrier_cond);
	pthread_mutex_unlock(&spawn_barrier_mutex);
	return NULL;
}

static void test_recovery_and_command_share_the_slot_lock(void **state) {
	struct php_thread_result recovery = { .process = -1, .command_result = NULL };
	struct php_thread_result command = { .process = -1, .command_result = NULL };
	pthread_t recovery_thread;
	pthread_t command_thread;
	(void) state;

	set.php.php_servers = 1;
	block_php_spawn = TRUE;
	command_finished = FALSE;
	assert_int_equal(pthread_create(&recovery_thread, NULL, get_php_process_thread, &recovery), 0);

	pthread_mutex_lock(&spawn_barrier_mutex);
	while (!shell_spawn_reached) {
		pthread_cond_wait(&spawn_barrier_cond, &spawn_barrier_mutex);
	}
	pthread_mutex_unlock(&spawn_barrier_mutex);

	/* A blocked handshake must not retain the process-global round-robin lock. */
	assert_int_equal(thread_mutex_trylock(LOCK_PHP), 0);
	thread_mutex_unlock(LOCK_PHP);

	assert_int_equal(pthread_create(&command_thread, NULL, run_php_command_thread, &command), 0);
	usleep(20000);
	pthread_mutex_lock(&spawn_barrier_mutex);
	assert_false(command_finished);
	release_shell_spawn = TRUE;
	pthread_cond_broadcast(&spawn_barrier_cond);
	pthread_mutex_unlock(&spawn_barrier_mutex);

	assert_int_equal(pthread_join(recovery_thread, NULL), 0);
	assert_int_equal(pthread_join(command_thread, NULL), 0);
	assert_int_equal(recovery.process, 0);
	assert_non_null(command.command_result);
	assert_string_equal(command.command_result, "42\n");
	free(command.command_result);
}

static void test_recovery_attempts_only_one_failed_slot_per_call(void **state) {
	double started;
	double elapsed;
	(void) state;

	set.php.php_servers = 3;
	set.php.script_timeout = 1;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "silent");
	started = get_time_as_double();
	assert_int_equal(php_get_process(), -1);
	elapsed = get_time_as_double() - started;

	assert_true(elapsed < 2.5);
}

static void test_child_exit_during_startup_fails_closed_without_restart(void **state) {
	(void) state;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "exit-before-start");
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
}

static void test_php_init_later_failure_preserves_earlier_server(void **state) {
	pid_t first_pid;
	int first_read_fd;
	int first_write_fd;
	(void) state;

	set.php.php_servers = 2;
	fail_php_spawn_call = 2;
	assert_int_equal(php_init(PHP_INIT), FALSE);

	first_pid = php_processes[0].php_pid;
	first_read_fd = php_processes[0].php_read_fd;
	first_write_fd = php_processes[0].php_write_fd;
	assert_true(first_pid > 1);
	assert_true(first_read_fd >= 0);
	assert_true(first_write_fd >= 0);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	assert_int_equal(php_processes[0].php_pid, first_pid);
	assert_int_equal(php_processes[0].php_read_fd, first_read_fd);
	assert_int_equal(php_processes[0].php_write_fd, first_write_fd);
	assert_int_equal(php_processes[1].php_pid, -1);
	assert_int_equal(php_processes[1].php_read_fd, -1);
	assert_int_equal(php_processes[1].php_write_fd, -1);
	assert_int_equal(php_processes[1].php_state, PHP_BUSY);
}

static void assert_stdio_collision_failure_is_clean(int fail_dup, int fail_cloexec) {
	int saved_stdin = dup(STDIN_FILENO);
	int result;
	assert_true(saved_stdin >= 0);
	close(STDIN_FILENO);
	fail_next_dup = fail_dup;
	fail_duplicated_cloexec = fail_cloexec;
	result = php_init(0);
	dup2(saved_stdin, STDIN_FILENO);
	close(saved_stdin);
	assert_int_equal(result, FALSE);
	assert_int_equal(php_processes[0].php_pid, -1);
	assert_int_equal(php_processes[0].php_read_fd, -1);
	assert_int_equal(php_processes[0].php_write_fd, -1);
}

static void test_stdio_collision_dup_failure_is_clean(void **state) {
	(void) state;
	assert_stdio_collision_failure_is_clean(TRUE, FALSE);
}

static void test_stdio_collision_cloexec_failure_is_clean(void **state) {
	(void) state;
	assert_stdio_collision_failure_is_clean(FALSE, TRUE);
}

static void assert_nft_collision_failure_is_clean(const char *type, int fail_dup, int fail_cloexec) {
	int saved_stdin = dup(STDIN_FILENO);
	int saved_stdout = dup(STDOUT_FILENO);
	int result;

	assert_true(saved_stdin >= 0);
	assert_true(saved_stdout >= 0);
	close(STDIN_FILENO);
	close(STDOUT_FILENO);
	fail_next_dup = fail_dup;
	fail_duplicated_cloexec = fail_cloexec;
	result = nft_popen("exit 0", type);
	dup2(saved_stdin, STDIN_FILENO);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdin);
	close(saved_stdout);
	assert_int_equal(result, -1);
}

static void test_nft_read_collision_cloexec_failure_is_clean(void **state) {
	(void) state;
	assert_nft_collision_failure_is_clean("r", FALSE, TRUE);
}

static void test_nft_write_collision_cloexec_failure_is_clean(void **state) {
	(void) state;
	assert_nft_collision_failure_is_clean("w", FALSE, TRUE);
}

#ifdef HAVE_PIPE2
/* Another thread can start a script at any moment. The wrapped fcntl() starts
 * one where an unprotected pipe would be visible; that child must not keep the
 * write end open, or the reader waits for it. */
static void test_new_pipe_is_never_visible_to_another_child(void **state) {
	int pdes[2];
	int ready;
	int read_flags;
	int write_flags;
	struct pollfd reader = {0};

	(void) state;
	window_child = 0;
	spawn_before_cloexec = TRUE;
	ready = spine_open_pipe_cloexec(pdes);
	spawn_before_cloexec = FALSE;
	assert_true(ready);
	read_flags = fcntl(pdes[0], F_GETFD);
	write_flags = fcntl(pdes[1], F_GETFD);
	close(pdes[1]);
	reader.fd = pdes[0];
	reader.events = POLLIN;
	ready = poll(&reader, 1, 1000);
	close(pdes[0]);
	if (window_child > 0) {
		(void) kill(window_child, SIGKILL);
		(void) waitpid(window_child, NULL, 0);
	}
	assert_int_equal(ready, 1);
	assert_true(reader.revents & POLLHUP);
	assert_true(read_flags >= 0 && (read_flags & FD_CLOEXEC));
	assert_true(write_flags >= 0 && (write_flags & FD_CLOEXEC));
}
#else
static void test_cloexec_pipe_failure_releases_both_descriptors(void **state) {
	int pdes[2] = {-2, -2};
	int first_reused;
	int second_reused;

	(void) state;
	fail_next_cloexec = TRUE;
	assert_false(spine_open_pipe_cloexec(pdes));
	assert_int_equal(pdes[0], -1);
	assert_int_equal(pdes[1], -1);
	first_reused = open("/dev/null", O_RDONLY);
	second_reused = open("/dev/null", O_RDONLY);
	assert_true(first_reused >= 0);
	assert_true(second_reused >= 0);
	close(first_reused);
	close(second_reused);
}
#endif

static void test_init_timeout_does_not_recurse(void **state) {
	(void) state;
	set.php.script_timeout = 0;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "silent");
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
}

/* Startup is not under a slot lock, so a slow PHP start gets the full
 * script_timeout. Recovery holds the slot lock and keeps the short cap. */
static void test_startup_handshake_uses_script_timeout(void **state) {
	(void) state;
	set.php.php_servers = 1;
	set.php.script_timeout = 5;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "slow-start");
	assert_int_equal(php_init(PHP_INIT), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);

	php_close(0);
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
}

/* A PHP notice or warning from the includes can precede the banner. Startup
 * skips a bounded number of such lines, as 1.2.x does, and the server then
 * answers in step. More lines than that is a server that did not start. */
static void test_startup_skips_lines_before_the_banner(void **state) {
	char *result;

	(void) state;
	set.php.php_servers = 1;
	set.php.script_timeout = 2;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "notice-start");
	assert_int_equal(php_init(PHP_INIT), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);

	/* the restart handshake reads the same way */
	php_close(0);
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	php_close(0);

	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "notice-flood");
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
}

static void test_spawn_failure_releases_every_resource(void **state) {
	(void) state;
	/* calloc-like zeroes reproduce the process-wide initialization that used to
	 * let a failed slot masquerade as stdin. php_init() must replace them. */
	memset(&php_processes[0], 0, sizeof(php_processes[0]));
	/* POSIX allows exec errors to appear in the child. Inject an actual
	 * parent-side spawn failure so this exercises the cleanup on every OS. */
	fail_php_spawn_call = 1;
	assert_int_equal(php_init(0), FALSE);
	assert_int_equal(php_processes[0].php_pid, -1);
	assert_int_equal(php_processes[0].php_read_fd, -1);
	assert_int_equal(php_processes[0].php_write_fd, -1);
}

static void test_command_rejects_a_writable_poisoned_slot(void **state) {
	char *result;
	int fd;

	(void) state;
	fd = open("/dev/null", O_RDWR);
	assert_true(fd >= 0);
	memset(&php_processes[0], 0, sizeof(php_processes[0]));
	php_processes[0].php_write_fd = fd;

	result = php_cmd("poll 9", 0);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	close(fd);
	php_processes[0].php_read_fd = php_processes[0].php_write_fd = -1;
}

static void assert_invalid_reader_result(int slot) {
	char command[] = "test";
	char *result;

	result = php_readpipe(slot, command);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	result = php_read_result_for_test(slot, command, FALSE);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
}

static void test_readpipe_rejects_invalid_slots(void **state) {
	php_t *owned_processes = php_processes;
	int invalid_slots[] = {-1, 2, MAX_PHP_SERVERS, INT_MAX};
	size_t index;

	(void) state;
	track_write = TRUE;
	php_processes = NULL;
	assert_invalid_reader_result(0);
	php_processes = owned_processes;
	for (index = 0; index < sizeof(invalid_slots) / sizeof(invalid_slots[0]); index++) {
		assert_invalid_reader_result(invalid_slots[index]);
	}
	set.php.php_servers = 0;
	assert_invalid_reader_result(0);
	set.php.php_servers = -1;
	assert_invalid_reader_result(0);
	/* An invalid configured count cannot authorize an out-of-array slot. */
	set.php.php_servers = MAX_PHP_SERVERS + 1;
	assert_invalid_reader_result(MAX_PHP_SERVERS);
	assert_int_equal(php_spawn_calls, 0);
	assert_int_equal(write_calls, 0);
}

static void test_readpipe_rejects_fd_at_fd_setsize(void **state) {
	char command[] = "test";
	char *result;
	int oversized_fd;
	int pdes[2];

	(void) state;
	assert_int_equal(pipe(pdes), 0);
	oversized_fd = duplicate_at_fdsetsize(pdes[0]);
	close(pdes[0]);
	close(pdes[1]);
	snprintf(set.php.path_php, sizeof(set.php.path_php), "%s", "/does/not/exist/spine-php-test");
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_read_fd = oversized_fd;
	result = php_readpipe(0, command);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_int_not_equal(php_processes[0].php_state, PHP_READY);
	assert_int_equal(php_processes[0].php_read_fd, -1);
	assert_int_equal(php_get_process(), -1);
}

static void test_startup_read_rejects_fd_at_fd_setsize_without_restart(void **state) {
	char command[] = "INIT";
	char *result;
	int oversized_fd;
	int pdes[2];
	(void) state;

	assert_int_equal(pipe(pdes), 0);
	oversized_fd = duplicate_at_fdsetsize(pdes[0]);
	close(pdes[0]);
	close(pdes[1]);
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_read_fd = oversized_fd;
	php_processes[0].php_write_fd = -1;

	result = php_read_result_for_test(0, command, FALSE);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
	assert_int_equal(php_processes[0].php_read_fd, oversized_fd);
	assert_int_equal(php_spawn_calls, 0);
	close(oversized_fd);
	php_processes[0].php_read_fd = -1;
}

static void test_command_retires_fd_at_fd_setsize(void **state) {
	char *result;
	int oversized_fd;
	int pdes[2];

	(void) state;
	assert_int_equal(pipe(pdes), 0);
	oversized_fd = duplicate_at_fdsetsize(pdes[0]);
	close(pdes[0]);

	php_processes[0].php_pid = fork();
	assert_true(php_processes[0].php_pid >= 0);
	if (php_processes[0].php_pid == 0) {
		pause();
		_exit(0);
	}
	set.php.php_servers = 1;
	snprintf(set.php.path_php, sizeof(set.php.path_php), "%s", "/does/not/exist/spine-php-test");
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_read_fd = oversized_fd;
	php_processes[0].php_write_fd = pdes[1];

	result = php_cmd("poll 9", 0);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_int_not_equal(php_processes[0].php_state, PHP_READY);
	assert_int_equal(php_processes[0].php_pid, -1);
	assert_int_equal(php_processes[0].php_read_fd, -1);
	assert_int_equal(php_processes[0].php_write_fd, -1);
	assert_int_equal(php_get_process(), -1);
}

static void test_readpipe_rejects_an_oversized_response(void **state) {
	char payload[RESULTS_BUFFER];
	char command[] = "test";
	char *result;
	int pdes[2];

	(void) state;
	memset(payload, 'x', sizeof(payload));
	assert_int_equal(pipe(pdes), 0);
	assert_int_equal(write(pdes[1], payload, sizeof(payload)), (ssize_t)sizeof(payload));
	close(pdes[1]);
	php_processes[0].php_read_fd = pdes[0];

	result = php_readpipe(0, command);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	assert_true(php_processes[0].php_pid > 1);
	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);
}

static void prepare_broken_ready_slot(void) {
	int pdes[2];

	assert_int_equal(pipe(pdes), 0);
	close(pdes[0]);
	php_processes[0].php_pid = fork();
	assert_true(php_processes[0].php_pid >= 0);
	if (php_processes[0].php_pid == 0) {
		pause();
		_exit(0);
	}
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_read_fd = open("/dev/null", O_RDONLY);
	assert_true(php_processes[0].php_read_fd >= 0);
	php_processes[0].php_write_fd = pdes[1];
	track_write = TRUE;
}

static void test_failed_write_stops_when_restart_handshake_is_not_ready(void **state) {
	char *result;

	(void) state;
	prepare_broken_ready_slot();
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "bad-start");
	result = php_cmd("poll 9", 0);
	track_write = FALSE;
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_int_equal(php_spawn_calls, 1);
	assert_int_equal(write_calls, 2);
	assert_int_equal(php_processes[0].php_state, PHP_BUSY);
}

static void test_failed_write_stops_when_restart_spawn_fails(void **state) {
	char *result;

	(void) state;
	prepare_broken_ready_slot();
	fail_php_spawn_call = 1;
	result = php_cmd("poll 9", 0);
	track_write = FALSE;
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_int_equal(php_spawn_calls, 1);
	assert_int_equal(write_calls, 2);
	assert_int_equal(php_processes[0].php_pid, -1);
}

static void test_command_gives_up_after_three_failed_writes(void **state) {
	struct sigaction saved_sigpipe;
	struct sigaction default_sigpipe;
	char *result;
	int pdes[2];

	(void) state;
	assert_int_equal(pipe(pdes), 0);
	close(pdes[0]);
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_pid = fork();
	assert_true(php_processes[0].php_pid >= 0);
	if (php_processes[0].php_pid == 0) {
		pause();
		_exit(0);
	}
	php_processes[0].php_read_fd = pdes[0];
	php_processes[0].php_write_fd = pdes[1];
	snprintf(set.php.path_php, sizeof(set.php.path_php), "%s", "/does/not/exist/spine-php-test");
	assert_int_equal(sigaction(SIGPIPE, NULL, &saved_sigpipe), 0);
	memset(&default_sigpipe, 0, sizeof(default_sigpipe));
	default_sigpipe.sa_handler = SIG_DFL;
	assert_int_equal(sigaction(SIGPIPE, &default_sigpipe, NULL), 0);

	result = php_cmd("poll 9", 0);
	sigaction(SIGPIPE, &saved_sigpipe, NULL);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
}

static void assert_failed_start_is_clean(int slot) {
	assert_int_equal(php_processes[slot].php_pid, -1);
	assert_int_equal(php_processes[slot].php_read_fd, -1);
	assert_int_equal(php_processes[slot].php_write_fd, -1);
	assert_int_equal(php_processes[slot].php_state, PHP_BUSY);
}

/* A failed pipe must not leak the descriptors already opened: the next open()
 * has to land on the same number it would have before the attempt. */
static void assert_pipe_failure_leaks_nothing(int failing_call) {
	int before = open("/dev/null", O_RDONLY);
	int after;

	assert_true(before >= 0);
	close(before);
	fail_pipe_call = failing_call;
	assert_int_equal(php_init(0), FALSE);
	assert_failed_start_is_clean(0);
	assert_int_equal(php_spawn_calls, 0);
	after = open("/dev/null", O_RDONLY);
	assert_int_equal(after, before);
	close(after);
}

static void test_request_pipe_failure_is_clean(void **state) {
	(void) state;
	assert_pipe_failure_leaks_nothing(1);
}

static void test_response_pipe_failure_is_clean(void **state) {
	(void) state;
	assert_pipe_failure_leaks_nothing(2);
}

static void test_file_actions_failure_is_clean(void **state) {
	(void) state;
	fail_file_actions_init = TRUE;
	assert_int_equal(php_init(0), FALSE);
	assert_failed_start_is_clean(0);
	assert_int_equal(php_spawn_calls, 0);
}

static void test_spawn_attribute_failure_during_start_is_clean(void **state) {
	(void) state;
	fail_next_setsigdefault = TRUE;
	assert_int_equal(php_init(0), FALSE);
	assert_failed_start_is_clean(0);
	assert_int_equal(php_spawn_calls, 0);
}

static void test_sigpipe_attribute_helper_reports_its_failures(void **state) {
	posix_spawnattr_t attr;

	(void) state;
	errno = 0;
	assert_int_equal(spine_spawnattr_sigpipe_default(NULL), -1);
	assert_int_equal(errno, EINVAL);

	fail_spawnattr_init = TRUE;
	errno = 0;
	assert_int_equal(spine_spawnattr_sigpipe_default(&attr), -1);
	assert_int_equal(errno, ENOMEM);
}

/* With descriptor 1 closed the response pipe's write end can land on stdout.
 * The server must still get a working stdout, not a closed one. */
static void test_response_pipe_on_stdout_still_reaches_the_server(void **state) {
	int saved_stdout = dup(STDOUT_FILENO);
	char *result;
	int started;

	(void) state;
	assert_true(saved_stdout >= 0);
	stdout_pipe_call = 2;
	started = php_init(0);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdout);

	assert_int_equal(started, TRUE);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);
}

/* Each early failure of a script launch must leave no descriptor behind: the
 * next open() has to land on the number it would have before the attempt. */
static void assert_script_launch_failure_leaks_nothing(const char *type, int stdin_closed) {
	int saved_stdin = -1;
	int before;
	int after;
	int result;

	if (stdin_closed) {
		saved_stdin = dup(STDIN_FILENO);
		assert_true(saved_stdin >= 0);
		close(STDIN_FILENO);
	}
	before = open("/dev/null", O_RDONLY);
	assert_true(before >= 0);
	close(before);

	result = nft_popen("exit 0", type);

	after = open("/dev/null", O_RDONLY);
	close(after);
	if (stdin_closed) {
		dup2(saved_stdin, STDIN_FILENO);
		close(saved_stdin);
	}
	assert_int_equal(result, -1);
	assert_int_equal(after, before);
}

/* With stdin and stdout both closed the duplex socket pair lands on
 * descriptors 0 and 1; the child must still get working ends. */
static void test_duplex_script_runs_with_closed_stdio(void **state) {
	int saved_stdin = dup(STDIN_FILENO);
	int saved_stdout = dup(STDOUT_FILENO);
	char answer[4] = "";
	ssize_t length = -1;
	int descriptor;

	(void) state;
	assert_true(saved_stdin >= 0);
	assert_true(saved_stdout >= 0);
	close(STDIN_FILENO);
	close(STDOUT_FILENO);
	descriptor = nft_popen("printf ok", "r+");
	if (descriptor >= 0) {
		length = read(descriptor, answer, 2);
		(void) nft_pclose(descriptor);
	}
	dup2(saved_stdin, STDIN_FILENO);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdin);
	close(saved_stdout);

	assert_true(descriptor >= 0);
	assert_int_equal(length, 2);
	assert_string_equal(answer, "ok");
}

static void test_duplex_script_cloexec_failure_is_clean(void **state) {
	(void) state;
	fail_next_cloexec = TRUE;
	assert_script_launch_failure_leaks_nothing("r+", FALSE);
}

static void test_script_file_actions_failure_is_clean(void **state) {
	(void) state;
	fail_file_actions_init = TRUE;
	assert_script_launch_failure_leaks_nothing("r", FALSE);
}

static void test_script_spawn_failure_releases_the_stdin_duplicate(void **state) {
	(void) state;
	fail_shell_spawn = TRUE;
	assert_script_launch_failure_leaks_nothing("w", TRUE);
}

static void test_stdout_collision_cloexec_failure_is_clean(void **state) {
	int saved_stdout = dup(STDOUT_FILENO);
	int started;

	(void) state;
	assert_true(saved_stdout >= 0);
	stdout_pipe_call = 2;
	fail_duplicated_cloexec = TRUE;
	started = php_init(0);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdout);

	assert_int_equal(started, FALSE);
	assert_failed_start_is_clean(0);
	assert_int_equal(php_spawn_calls, 0);
}

static void test_transient_spawn_errors_are_retried(void **state) {
	(void) state;
	php_spawn_error = EAGAIN;
	php_spawn_errors_left = 2;
	assert_int_equal(php_init(0), TRUE);
	assert_int_equal(php_spawn_calls, 3);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
}

static void test_persistent_spawn_errors_stop_after_the_retry_budget(void **state) {
	(void) state;
	php_spawn_error = EAGAIN;
	php_spawn_errors_left = 100;
	assert_int_equal(php_init(0), FALSE);
	assert_int_equal(php_spawn_calls, 4);
	assert_failed_start_is_clean(0);

	php_spawn_calls = 0;
	php_spawn_error = ENOMEM;
	php_spawn_errors_left = 100;
	assert_int_equal(php_init(0), FALSE);
	assert_int_equal(php_spawn_calls, 4);
	assert_failed_start_is_clean(0);
}

static void test_close_ignores_slots_outside_the_configured_range(void **state) {
	(void) state;
	php_processes[0].php_pid = 4242;
	php_close(set.php.php_servers);
	php_close(-2);
	assert_int_equal(php_processes[0].php_pid, 4242);
	php_processes[0].php_pid = -1;
}

static pid_t start_idle_child(void) {
	pid_t child = fork();

	assert_true(child >= 0);
	if (child == 0) {
		pause();
		_exit(0);
	}
	return child;
}

static void finish_idle_child(pid_t child) {
	int attempts;

	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	for (attempts = 0; attempts < 100 && nft_abandoned_pending() != 0; attempts++) usleep(20000);
}

static void test_close_parks_a_child_it_cannot_reap(void **state) {
	pid_t child = start_idle_child();

	(void) state;
	php_processes[0].php_pid = child;
	fail_waitpid_pid = child;
	php_close(0);
	assert_int_equal(fail_waitpid_pid, 0);
	assert_int_equal(php_processes[0].php_pid, -1);
	assert_int_equal(nft_abandoned_pending(), 1);
	finish_idle_child(child);
	assert_int_equal(nft_abandoned_pending(), 0);
}

static void test_close_parks_a_child_it_cannot_kill(void **state) {
	pid_t child = start_idle_child();

	(void) state;
	php_processes[0].php_pid = child;
	fail_kill_pid = child;
	php_close(0);
	assert_int_equal(fail_kill_pid, 0);
	assert_int_equal(php_processes[0].php_pid, -1);
	assert_int_equal(nft_abandoned_pending(), 1);
	finish_idle_child(child);
	assert_int_equal(nft_abandoned_pending(), 0);
}

static void test_slot_initialization_ignores_empty_requests(void **state) {
	php_t slots[2];

	(void) state;
	memset(slots, 0x5a, sizeof(slots));
	php_processes_initialize(NULL, 2);
	php_processes_initialize(slots, 0);
	php_processes_initialize(slots, -1);
	assert_int_equal(slots[0].php_pid, 0x5a5a5a5a);
	assert_int_equal(slots[1].php_read_fd, 0x5a5a5a5a);
}

static void unavailable_slot_with_no_undefined_copy(void) {
	fail_strdup_text = "U";
	free(php_cmd("poll 7", MAX_PHP_SERVERS));
}

static void test_undefined_result_allocation_failure_is_fatal(void **state) {
	(void) state;
	assert_int_equal(spine_test_run_child(unavailable_slot_with_no_undefined_copy), EXIT_FAILURE);
}

/* A server that died between commands is restarted and the command is sent
 * again to the replacement. */
static void test_command_is_resent_after_a_successful_restart(void **state) {
	char *result;

	(void) state;
	prepare_broken_ready_slot();
	result = php_cmd("poll 7", 0);
	track_write = FALSE;
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);
	assert_int_equal(php_spawn_calls, 1);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
}

/* A reader that hands back nothing at all still yields the unknown marker. */
static void test_empty_script_server_response_is_unknown(void **state) {
	char *result;

	(void) state;
	assert_int_equal(php_init(0), TRUE);
	empty_script_response = TRUE;

	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_false(empty_script_response);
}

/* Unsolicited bytes before a request restart the server. If that restart
 * cannot spawn, the command stops with U instead of reading the leftover. */
static void test_pending_output_stops_when_restart_spawn_fails(void **state) {
	char *result;
	int pdes[2];

	(void) state;
	assert_int_equal(pipe(pdes), 0);
	assert_int_equal(write(pdes[1], "leftover\n", 9), 9);
	php_processes[0].php_pid = fork();
	assert_true(php_processes[0].php_pid >= 0);
	if (php_processes[0].php_pid == 0) {
		pause();
		_exit(0);
	}
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_read_fd = pdes[0];
	php_processes[0].php_write_fd = pdes[1];
	fail_php_spawn_call = 1;

	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);
	assert_int_equal(php_spawn_calls, 1);
	assert_int_equal(php_processes[0].php_pid, -1);
}

/* A function that prints a line before its value leaves that value in the
 * pipe. It must not be read as the next request's answer. */
static void test_late_extra_line_does_not_shift_the_next_answer(void **state) {
	char *result;

	(void) state;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "echo-first");
	assert_int_equal(php_init(0), TRUE);

	result = php_cmd("poll 8", 0);
	assert_non_null(result);
	free(result);
	/* Let the stray "8" arrive before the next request is written. */
	usleep(300000);

	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);
	assert_int_equal(php_processes[0].php_state, PHP_READY);
}

/* Two lines in one answer are a desynchronized server, not a value. */
static void test_extra_line_in_the_same_answer_is_unknown(void **state) {
	char *result;

	(void) state;
	snprintf(set.php.path_php_server, sizeof(set.php.path_php_server), "%s", "echo-first");
	assert_int_equal(php_init(0), TRUE);

	result = php_cmd("poll 9", 0);
	assert_non_null(result);
	assert_string_equal(result, "U");
	free(result);

	result = php_cmd("poll 7", 0);
	assert_non_null(result);
	assert_string_equal(result, "42\n");
	free(result);
}

#ifdef SPINE_PHP_TRYLOCK_WRAP
static void test_recovery_scan_yields_when_the_failed_slot_is_taken(void **state) {
	(void) state;
	set.php.php_servers = 1;
	fail_trylock_call = 2;
	assert_int_equal(php_get_process(), -1);
	assert_int_equal(trylock_calls, 2);
	assert_int_equal(php_spawn_calls, 0);
}

static void revive_slot_zero(void) {
	php_processes[0].php_state = PHP_READY;
	php_processes[0].php_pid = 100;
	php_processes[0].php_read_fd = 20;
	php_processes[0].php_write_fd = 21;
}

static void test_recovery_scan_uses_a_slot_repaired_by_another_thread(void **state) {
	(void) state;
	set.php.php_servers = 1;
	hook_trylock_call = 2;
	trylock_hook = revive_slot_zero;
	assert_int_equal(php_get_process(), 0);
	assert_int_equal(php_spawn_calls, 0);
	php_processes[0].php_pid = php_processes[0].php_read_fd = php_processes[0].php_write_fd = -1;
}
#endif

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_round_robin_wraps_at_server_count, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_process_slot_initialization_invalidates_zero_descriptors, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_round_robin_rejects_failed_slots, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_round_robin_returns_a_healthy_slot_when_all_are_contended, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_dead_slot_is_recovered_while_another_slot_is_contended, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_failed_recovery_falls_back_to_the_contended_slot, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_broken_pipe_with_runtime_sigpipe_handler_does_not_block, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_sigmask_failure_prevents_the_pipe_write, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_preexisting_pending_sigpipe_is_preserved, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_spawnattr_sigpipe_failure_destroys_initialized_attr, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_full_script_server_lifecycle, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_legacy_cacti_version_uses_positional_poller_id, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_remote_poller_id_uses_environ_argument, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_php_child_restores_sigpipe_default, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_script_server_lifecycle_with_stdio_closed, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_php_spawn_does_not_inherit_an_nft_collision_descriptor, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_init_marks_an_unexpected_handshake_busy, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_busy_handshake_is_recovered_on_the_next_poll, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_recovery_and_command_share_the_slot_lock, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_recovery_attempts_only_one_failed_slot_per_call, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_child_exit_during_startup_fails_closed_without_restart, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_php_init_later_failure_preserves_earlier_server, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_stdio_collision_dup_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_stdio_collision_cloexec_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_nft_read_collision_cloexec_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_nft_write_collision_cloexec_failure_is_clean, php_setup, php_teardown),
#ifdef HAVE_PIPE2
		cmocka_unit_test_setup_teardown(test_new_pipe_is_never_visible_to_another_child, php_setup, php_teardown),
#else
		cmocka_unit_test_setup_teardown(test_cloexec_pipe_failure_releases_both_descriptors, php_setup, php_teardown),
#endif
		cmocka_unit_test_setup_teardown(test_init_timeout_does_not_recurse, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_startup_handshake_uses_script_timeout, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_startup_skips_lines_before_the_banner, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_spawn_failure_releases_every_resource, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_command_rejects_a_writable_poisoned_slot, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_readpipe_rejects_invalid_slots, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_readpipe_rejects_fd_at_fd_setsize, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_startup_read_rejects_fd_at_fd_setsize_without_restart, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_command_retires_fd_at_fd_setsize, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_readpipe_rejects_an_oversized_response, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_failed_write_stops_when_restart_handshake_is_not_ready, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_failed_write_stops_when_restart_spawn_fails, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_command_gives_up_after_three_failed_writes, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_request_pipe_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_response_pipe_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_file_actions_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_spawn_attribute_failure_during_start_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_sigpipe_attribute_helper_reports_its_failures, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_response_pipe_on_stdout_still_reaches_the_server, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_duplex_script_runs_with_closed_stdio, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_duplex_script_cloexec_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_script_file_actions_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_script_spawn_failure_releases_the_stdin_duplicate, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_stdout_collision_cloexec_failure_is_clean, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_transient_spawn_errors_are_retried, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_persistent_spawn_errors_stop_after_the_retry_budget, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_close_ignores_slots_outside_the_configured_range, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_close_parks_a_child_it_cannot_reap, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_close_parks_a_child_it_cannot_kill, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_slot_initialization_ignores_empty_requests, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_undefined_result_allocation_failure_is_fatal, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_command_is_resent_after_a_successful_restart, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_empty_script_server_response_is_unknown, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_pending_output_stops_when_restart_spawn_fails, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_late_extra_line_does_not_shift_the_next_answer, php_setup, php_teardown),
		cmocka_unit_test_setup_teardown(test_extra_line_in_the_same_answer_is_unknown, php_setup, php_teardown),
#ifdef SPINE_PHP_TRYLOCK_WRAP
		cmocka_unit_test_setup_teardown(test_recovery_scan_yields_when_the_failed_slot_is_taken, php_setup, php_teardown),
#endif
#ifdef SPINE_PHP_TRYLOCK_WRAP
		cmocka_unit_test_setup_teardown(test_recovery_scan_uses_a_slot_repaired_by_another_thread, php_setup, php_teardown),
#endif
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
