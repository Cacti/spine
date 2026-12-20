/*
 * SPDX-FileCopyrightText: 2004-2026 The Cacti Group
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * Project contributor history: CONTRIBUTORS.md.
 *
 * Original credits:
 * - Larry Adams (current development and enhancements)
 * - Rivo Nurges (rrd support, mysql poller cache, misc functions)
 * - RTG (core poller code, pthreads, snmp, autoconf examples)
 * - Brady Alleman/Doug Warner (threading ideas, implementation details)
 * - Cacti - http://www.cacti.net/
 */

/* These functions handle simple signal handling functions for Spine.  It was
   written to handle specifically issues with the Solaris threading model in
   version 2.8.
*/

#include "internal/common.h"
#include "app/spine.h"

static int termination_pipe[2] = {-1, -1};
static volatile sig_atomic_t termination_write_fd = -1;
static pthread_t termination_thread;
static int termination_started;
static void signal_write(const char *text);

/* Termination signals hand off to ordinary thread context. Returning from the
 * handler lets an interrupted spawn/close release its registry mutex; taking
 * that mutex from the handler itself could deadlock the process permanently.
 * Hardware-fault signals retain their async-safe emergency exit behavior. */
static void *termination_coordinator(void *unused) {
	unsigned char request;
	ssize_t count;
	struct sigaction action = {0};
	sigset_t unblocked;
	(void) unused;

	do {
		count = read(termination_pipe[0], &request, sizeof(request));
	} while (count < 0 && errno == EINTR);
	if (count < 0) {
		nft_abort_children();
		_exit(EXIT_FAILURE);
	}
	if (count != sizeof(request) || request == 0) return NULL;
	if (request == SIGINT) signal_write("FATAL: Spine Interrupted by Console Operator\n");
	else if (request == SIGQUIT) signal_write("FATAL: Spine Encountered a Keyboard Quit Command\n");
	else signal_write("FATAL: Spine Interrupted by Termination Signal\n");
	nft_abort_children();
	action.sa_handler = SIG_DFL;
	sigemptyset(&action.sa_mask);
	(void) sigaction(request, &action, NULL);
	sigemptyset(&unblocked);
	sigaddset(&unblocked, request);
	(void) pthread_sigmask(SIG_UNBLOCK, &unblocked, NULL);
	(void) pthread_kill(pthread_self(), request);
	_exit(128 + request);
}

static void start_termination_coordinator(void) {
	int flags;
	int error;

	if (termination_started) return;
	if (!spine_open_pipe_cloexec(termination_pipe)) die("ERROR: Unable to create termination pipe");
	flags = fcntl(termination_pipe[1], F_GETFL);
	if (flags < 0 || fcntl(termination_pipe[1], F_SETFL, flags | O_NONBLOCK) < 0) {
		die("ERROR: Unable to make termination notification nonblocking");
	}
	/* Set before the thread starts, so a handler that runs on it sees the value. */
	termination_write_fd = termination_pipe[1];
	error = pthread_create(&termination_thread, NULL, termination_coordinator, NULL);
	if (error != 0) {
		termination_write_fd = -1;
		errno = error;
		die("ERROR: Unable to start termination coordinator");
	}
	termination_started = TRUE;
}

static void stop_termination_coordinator(void) {
	if (!termination_started) return;
	termination_write_fd = -1;
	(void) close(termination_pipe[1]);
	(void) pthread_join(termination_thread, NULL);
	(void) close(termination_pipe[0]);
	termination_pipe[0] = termination_pipe[1] = -1;
	termination_started = FALSE;
}

/*! \fn static void signal_write(const char *text)
 *  \brief writes a NUL terminated message to stderr from a signal handler
 *
 */
static void signal_write(const char *text) {
	size_t length = 0;

	while (text[length] != '\0') {
		length++;
	}

	while (length > 0) {
		ssize_t written = write(STDERR_FILENO, text, length);

		if (written <= 0) {
			if (written < 0 && errno == EINTR) {
				continue;
			}

			return;
		}

		text += written;
		length -= (size_t) written;
	}
}

/*! \fn static void signal_write_number(long long value)
 *  \brief writes a number to stderr from a signal handler
 *
 */
static void signal_write_number(long long value) {
	char digits[24];
	size_t index = sizeof(digits) - 1;
	unsigned long long magnitude = (unsigned long long) value;

	digits[index] = '\0';

	do {
		digits[--index] = (char) ('0' + (magnitude % 10));
		magnitude /= 10;
	} while (magnitude > 0 && index > 0);

	signal_write(digits + index);
}

/*! \fn static void spine_signal_handler(int spine_signal)
 *  \brief interrupts the os default signal handler as appropriate.
 *
 *  Only async-signal-safe calls belong here.  A SIGSEGV usually follows heap
 *  corruption, so formatting a log timestamp with strftime would take the
 *  malloc arena lock from the fault handler and hang the poller instead of
 *  killing it.  time() is on the POSIX async-signal-safe list, so the stamp is
 *  written as epoch seconds and the reader converts it.
 */
static void spine_signal_handler(int spine_signal) {
	const char *message = NULL;
	int saved_errno = errno;
	unsigned char request;
	ssize_t notified;

	if ((spine_signal == SIGINT || spine_signal == SIGQUIT || spine_signal == SIGTERM) &&
		termination_write_fd >= 0) {
		request = (unsigned char) spine_signal;
		do {
			notified = write(termination_write_fd, &request, sizeof(request));
		} while (notified < 0 && errno == EINTR);
		/* A full pipe already contains a termination request. Other failures
		 * must not silently turn a fatal signal into continued polling. */
		if (notified == sizeof(request) || (notified < 0 && errno == EAGAIN)) {
			errno = saved_errno;
			return;
		}
	}

	/* Every signal handled here except SIGSEGV, which exits with status 1
	 * below, resets to SIG_DFL and is raised again before returning, so the
	 * process ends with that signal's default action and core. Returning alone only ended real faults, which re-execute; after
	 * SIGINT, SIGQUIT or a sent SIGBUS the poller logged FATAL and kept going.
	 * SIGPIPE is a routine, recurring condition instead, and signal
	 * dispositions are process-wide: dropping it to SIG_DFL here, even
	 * briefly, would let a broken-pipe write on any other thread terminate
	 * the process during that window. Leave this handler permanently
	 * installed for SIGPIPE. */
	if (spine_signal != SIGPIPE) {
		signal(spine_signal, SIG_DFL);
	}

	set.exit.exit_code = spine_signal;

	switch (spine_signal) {
		case SIGABRT:
			message = "FATAL: Spine Interrupted by Abort Signal\n";
			break;
		case SIGINT:
			message = "FATAL: Spine Interrupted by Console Operator\n";
			break;
		case SIGTERM:
			message = "FATAL: Spine Interrupted by Termination Signal\n";
			break;
		case SIGSEGV:
			message = "FATAL: Spine Encountered a Segmentation Fault\n";
			break;
		case SIGBUS:
			message = "FATAL: Spine Encountered a Bus Error\n";
			break;
		case SIGFPE:
			message = "FATAL: Spine Encountered a Floating Point Exception\n";
			break;
		case SIGQUIT:
			message = "FATAL: Spine Encountered a Keyboard Quit Command\n";
			break;
		default:
			break;
	}

	signal_write("[");
	signal_write_number((long long) time(NULL));
	signal_write("] ");

	if (message != NULL) {
		signal_write(message);
	} else {
		signal_write("FATAL: Spine Encountered An Unhandled Exception Signal Number: '");
		signal_write_number(spine_signal);
		signal_write("'\n");
	}

	if (spine_signal == SIGSEGV) {
		_exit(1);
	}

	/* The signal stays blocked until this handler returns, then the default
	 * action ends the process. raise() is async-signal-safe. */
	if (spine_signal != SIGPIPE) {
		(void) raise(spine_signal);
	}

	errno = saved_errno;
}

static int spine_fatal_signals[] = {
	SIGINT,
	SIGTERM,
	SIGSEGV,
	SIGBUS,
	SIGFPE,
	SIGQUIT,
	SIGSYS,
	SIGABRT,
	0};

/* A caught disposition is reset to SIG_DFL by exec(), unlike SIG_IGN. Keep
 * broken pipes non-fatal in Spine while preserving normal SIGPIPE semantics
 * for operator scripts launched through either posix_spawn() or libc popen(). */
static void spine_sigpipe_handler(int spine_signal) {
	(void) spine_signal;
}

/*! \fn void install_spine_signal_handler(void)
 *  \brief installs the spine signal handler to stop certain calls from
 *         abending Spine.
 *
 */
void install_spine_signal_handler(void) {
	/* Set a handler for any fatal signal not already handled */
	int i;
	struct sigaction sa;
	void (*ohandler)(int);

	start_termination_coordinator();

	/* Broken pipes are ordinary runtime failures for database sockets, script
	 * pipes and redirected logs. A caught handler makes write() return EPIPE,
	 * and exec'd children automatically regain SIG_DFL. */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = spine_sigpipe_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_RESTART;
	if (sigaction(SIGPIPE, &sa, NULL) != 0) {
		SPINE_LOG(("ERROR: Unable to install SIGPIPE handler: %s", strerror(errno)));
	}

	for (i = 0; spine_fatal_signals[i]; ++i) {
		sigaction(spine_fatal_signals[i], NULL, &sa);
		if (sa.sa_handler == SIG_DFL) {
			sa.sa_handler = spine_signal_handler;
			sigemptyset(&sa.sa_mask);
			sa.sa_flags = SA_RESTART;
			sigaction(spine_fatal_signals[i], &sa, NULL);
		}
	}

	for (i = 0; spine_fatal_signals[i]; ++i) {
		ohandler = signal(spine_fatal_signals[i], spine_signal_handler);
		if (ohandler != SIG_DFL) {
			signal(spine_fatal_signals[i], ohandler);
		}
	}

	return;
}

/*! \fn void uninstall_spine_signal_handler(void)
 *  \brief uninstalls the spine signal handler.
 *
 */
void uninstall_spine_signal_handler(void) {
	/* Remove a handler for any fatal signal handled */
	int i;
	struct sigaction sa;
	void (*ohandler)(int);

	if (sigaction(SIGPIPE, NULL, &sa) != 0) {
		SPINE_LOG(("WARNING: Unable to inspect SIGPIPE handler during shutdown: %s", strerror(errno)));
	} else if (sa.sa_handler == spine_sigpipe_handler) {
		sa.sa_handler = SIG_DFL;
		sigemptyset(&sa.sa_mask);
		sa.sa_flags = 0;
		if (sigaction(SIGPIPE, &sa, NULL) != 0) {
			SPINE_LOG(("WARNING: Unable to restore the default SIGPIPE handler: %s", strerror(errno)));
		}
	}

	for (i = 0; spine_fatal_signals[i]; ++i) {
		sigaction(spine_fatal_signals[i], NULL, &sa);
		if (sa.sa_handler == spine_signal_handler) {
			sa.sa_handler = SIG_DFL;
			sigaction(spine_fatal_signals[i], &sa, NULL);
		}
	}

	for (i = 0; spine_fatal_signals[i]; ++i) {
		ohandler = signal(spine_fatal_signals[i], SIG_DFL);
		if (ohandler != spine_signal_handler) {
			signal(spine_fatal_signals[i], ohandler);
		}
	}
	stop_termination_coordinator();
}
