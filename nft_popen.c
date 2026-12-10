/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2024 The Cacti Group                                 |
 |                                                                         |
 | This program is free software; you can redistribute it and/or           |
 | modify it under the terms of the GNU General Public License             |
 | as published by the Free Software Foundation; either version 2          |
 | of the License, or (at your option) any later version.                  |
 |                                                                         |
 | This program is distributed in the hope that it will be useful,         |
 | but WITHOUT ANY WARRANTY; without even the implied warranty of          |
 | MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the           |
 | GNU General Public License for more details.                            |
 +-------------------------------------------------------------------------+
 | Cacti: The Complete RRDtool-based Graphing Solution                     |
 +-------------------------------------------------------------------------+
 | This code is designed, written, and maintained by the Cacti Group. See  |
 | about.php and/or the AUTHORS file for specific developer information.   |
 +-------------------------------------------------------------------------+
 | http://www.cacti.net/                                                   |
 +-------------------------------------------------------------------------+
*/

/*******************************************************************************
 ex: set tabstop=4 shiftwidth=4 autoindent:
 * (C) Xenadyne Inc. 2002.	All Rights Reserved
 *
 * Permission to use, copy, modify and distribute this software for
 * any purpose and without fee is hereby granted, provided that the
 * above copyright notice appears in all copies. Also note the
 * University of California copyright below.
 *
 * XENADYNE INC DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE,
 * INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS.
 * IN NO EVENT SHALL XENADYNE BE LIABLE FOR ANY SPECIAL, INDIRECT OR
 * CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM THE
 * LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
 * NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * File: nft_popen.c
 *
 * Description: A thread-safe replacement for popen()/pclose().
 *
 * This is a thread-safe variant of popen that does unbuffered IO, to
 * avoid running afoul of Solaris's inability to fdopen when fd > 255.
 *
 *******************************************************************************
 */

/*
 * Copyright (c) 1988, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software written by Ken Arnold and
 * published in UNIX Review, Vol. 6, No. 8.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 * 4. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#define _GNU_SOURCE
#include "common.h"
#include "spine.h"
#include <fcntl.h>

static int nft_pipe_cloexec(int pipe_fds[2]) {
	#ifdef HAVE_PIPE2
	return pipe2(pipe_fds, O_CLOEXEC);
	#else
	int flags;

	thread_mutex_lock(LOCK_FORK);
	if (pipe(pipe_fds) < 0) {
		thread_mutex_unlock(LOCK_FORK);
		return -1;
	}
	flags = fcntl(pipe_fds[0], F_GETFD);
	if (flags < 0 || fcntl(pipe_fds[0], F_SETFD, flags | FD_CLOEXEC) < 0) {
		goto failure;
	}
	flags = fcntl(pipe_fds[1], F_GETFD);
	if (flags < 0 || fcntl(pipe_fds[1], F_SETFD, flags | FD_CLOEXEC) < 0) {
		goto failure;
	}
	thread_mutex_unlock(LOCK_FORK);
	return 0;

	failure:
	flags = errno;
	close(pipe_fds[0]);
	close(pipe_fds[1]);
	thread_mutex_unlock(LOCK_FORK);
	errno = flags;
	return -1;
	#endif
}

/* An instance of this struct is created for each popen() fd. */
static struct pid
{
    struct pid *next;
    int		fd;
    pid_t	pid;
    double deadline;
    int killed;
} * PidList;

/* Serialize access to PidList. */
static pthread_mutex_t ListMutex = PTHREAD_MUTEX_INITIALIZER;

/* Closed pipes retain ownership of their exact child PID until reaped. The
 * active and pending lists share a bound, reserved before fork, so saturation
 * can reject a new command but can never drop an existing child. */
#define NFT_CHILD_MAX (MAX_SIMULTANEOUS_SCRIPTS + 256)
#define NFT_EXIT_GRACE 0.020
static struct pid *PendingPids;
static int ActiveCount;
static int PendingCount;
static struct {
	pthread_t thread;
	pthread_cond_t wake;
	int running;
	int stop;
} Reaper = {.wake = PTHREAD_COND_INITIALIZER};

static void close_cleanup(void *);

static double nft_now(void) {
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
	return now.tv_sec + now.tv_nsec / 1000000000.0;
}

/* Each child leads its own process group (see nft_popen()), so a kill also
 * reaches the processes a script started.  Fall back to the child alone if
 * it never became a group leader. */
void nft_kill_group(pid_t pid) {
	if (pid <= 0) return;

	if (kill(-pid, SIGKILL) < 0) {
		(void)kill(pid, SIGKILL);
	}
}

/* ListMutex is held. Polling threads only make nonblocking reap attempts;
 * expired children are signalled without waiting for the signal to take effect. */
static void nft_sweep_pending(int force) {
	struct pid **link = &PendingPids;
	struct pid *cur;
	int status;
	pid_t waited;
	double now = nft_now();

	while ((cur = *link) != NULL) {
		waited = waitpid(cur->pid, &status, WNOHANG);
		if (waited == cur->pid || (waited < 0 && errno == ECHILD)) {
			*link = cur->next;
			PendingCount--;
			free(cur);
		} else {
			if (!cur->killed && (force || now == 0 || cur->deadline == 0 || now >= cur->deadline)) {
				nft_kill_group(cur->pid);
				cur->killed = TRUE;
			}
			link = &cur->next;
		}
	}
}

/* A deadline must progress even when no more scripts are launched. Use a
 * relative sleep while children are pending so wall-clock changes cannot
 * postpone a monotonic exit deadline on platforms without monotonic condvars. */
static void *nft_reap_children(void *unused) {
	(void)unused;
	pthread_mutex_lock(&ListMutex);
	while (!Reaper.stop) {
		if (PendingCount == 0) {
			pthread_cond_wait(&Reaper.wake, &ListMutex);
		} else {
			nft_sweep_pending(FALSE);
			pthread_mutex_unlock(&ListMutex);
			usleep(10000);
			pthread_mutex_lock(&ListMutex);
		}
	}
	pthread_mutex_unlock(&ListMutex);
	return NULL;
}

/* Called only after polling workers finish. The last command also gets a
 * sweep, and shutdown has a bounded drain even if a child cannot be reaped. */
int nft_popen_cleanup(void) {
	int attempt;
	int remaining;
	for (attempt = 0; attempt < 100; attempt++) {
		pthread_mutex_lock(&ListMutex);
		nft_sweep_pending(attempt >= 20);
		remaining = ActiveCount + PendingCount;
		if (remaining == 0 && Reaper.running) {
			Reaper.stop = TRUE;
			pthread_cond_signal(&Reaper.wake);
			pthread_mutex_unlock(&ListMutex);
			pthread_join(Reaper.thread, NULL);
			pthread_mutex_lock(&ListMutex);
			Reaper.running = FALSE;
		}
		pthread_mutex_unlock(&ListMutex);
		if (remaining == 0) return 0;
		usleep(1000);
	}
	SPINE_LOG(("ERROR: SCRIPT: %i children remain after bounded shutdown cleanup", remaining));
	return -1;
}

/*! ------------------------------------------------------------------------------
 *
 *  nft_popen
 *
 *  The nft_popen() function forks a command in a child process, and returns
 *  a pipe that is connected to the child's standard input and output. It is
 *  like the standard popen() call, except that it does not dfopen() the pipe
 *  file descriptor in order to return a stdio FILE *. This is useful if you
 *  wish to use select()- or poll()-driven IO.
 *
 *  The mode argument is defined as in standard popen().
 *
 *  On success, returns a file descriptor, or -1 on error.
 *  On failure, returns -1, with errno set to one of:
 *	EINVAL  The mode argument is incorrect.
 *	EMFILE	pipe() failed.
 *	ENFILE  pipe() failed.
 *	ENOMEM  malloc() failed.
 *	EAGAIN  fork() failed.
 *
 *------------------------------------------------------------------------------
 */
int nft_popen(const char * command, const char * type) {
	struct pid *cur;
	struct pid *p;
	int    pdes[2];
	int    fd, pid, twoway;
	char   *argv[4];
	int    cancel_state;
	extern char **environ;
	int    retry_count = 0;
	int    reaper_error = 0;

	/* On platforms where pipe() is bidirectional,
	 * "r+" gives two-way communication.
	 */
	if (strchr(type, '+')) {
		twoway = 1;
		type = "r+";
	}else {
		twoway = 0;
		if ((*type != 'r' && *type != 'w') || type[1]) {
			errno = EINVAL;
			return -1;
		}
	}

	if (nft_pipe_cloexec(pdes) < 0)
		return -1;

	/* Disable thread cancellation from this point forward. */
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);

	if ((cur = malloc(sizeof(struct pid))) == NULL) {
		(void)close(pdes[0]);
		(void)close(pdes[1]);
		pthread_setcancelstate(cancel_state, NULL);
		return -1;
	}

	argv[0] = "sh";
	argv[1] = "-c";
	argv[2] = (char *)command;
	argv[3] = NULL;

	/* Lock the list mutex prior to forking, to ensure that
	 * the child process sees PidList in a consistent list state.
	 */
	pthread_mutex_lock(&ListMutex);

	nft_sweep_pending(FALSE);
	/* Start before fork: refusing a command is preferable to owning a child
	 * whose exit deadline cannot be serviced. ListMutex serializes startup. */
	if (!Reaper.running) {
		Reaper.stop = FALSE;
		reaper_error = pthread_create(&Reaper.thread, NULL, nft_reap_children, NULL);
		if (reaper_error == 0) Reaper.running = TRUE;
	}
	if (reaper_error != 0 || ActiveCount + PendingCount >= NFT_CHILD_MAX) {
		pthread_mutex_unlock(&ListMutex);
		close(pdes[0]);
		close(pdes[1]);
		free(cur);
		pthread_setcancelstate(cancel_state, NULL);
		SPINE_LOG(("ERROR: SCRIPT: Child cleanup unavailable; refusing another command"));
		errno = reaper_error != 0 ? reaper_error : EAGAIN;
		return -1;
	}

	/* Fork. */
	retry:
	thread_mutex_lock(LOCK_FORK);
	pid = vfork();
	if (pid != 0) {
		thread_mutex_unlock(LOCK_FORK);
	}
	switch (pid) {
	case -1:		/* Error. */
		switch (errno) {
		case EAGAIN:
			if (retry_count < 3) {
				retry_count++;
				#ifndef SOLAR_THREAD
				/* take a moment */
				usleep(50000);
				#endif
				goto retry;
			}else{
				SPINE_LOG(("ERROR: SCRIPT: Cound not fork. Out of Resources nft_popen.c"));
			}
			break;
		case ENOMEM:
			if (retry_count < 3) {
				retry_count++;
				#ifndef SOLAR_THREAD
				/* take a moment */
				usleep(50000);
				#endif
				goto retry;
			}else{
				SPINE_LOG(("ERROR: SCRIPT Cound not fork. Out of Memory nft_popen.c"));
			}
			break;
		default:
			SPINE_LOG(("ERROR: SCRIPT Cound not fork. Unknown Reason nft_popen.c"));
		}

		(void)close(pdes[0]);
		(void)close(pdes[1]);
		free(cur);
		pthread_mutex_unlock(&ListMutex);
		pthread_setcancelstate(cancel_state, NULL);

		return -1;
		/* NOTREACHED */
	case 0:			/* Child. */
		if (*type == 'r') {
			/* The dup2() to STDIN_FILENO is repeated to avoid
			 * writing to pdes[1], which might corrupt the
			 * parent's copy.  This isn't good enough in
			 * general, since the _exit() is no return, so
			 * the compiler is free to corrupt all the local
			 * variables.
			 */
			(void)close(pdes[0]);
			if (pdes[1] != STDOUT_FILENO) {
				(void)dup2(pdes[1], STDOUT_FILENO);
				(void)close(pdes[1]);
				if (twoway)
					(void)dup2(STDOUT_FILENO, STDIN_FILENO);
			}else if (twoway && (pdes[1] != STDIN_FILENO))
				(void)dup2(pdes[1], STDIN_FILENO);
		}else {
			if (pdes[0] != STDIN_FILENO) {
				(void)dup2(pdes[0], STDIN_FILENO);
				(void)close(pdes[0]);
			}
			(void)close(pdes[1]);
		}

		/* Close all the other pipes in the child process.
		 * Posix.2 requires this, tho I don't know why.
		 */
		for (p = PidList; p; p = p->next)
			(void)close(p->fd);
		(void)fcntl(STDIN_FILENO, F_SETFD, 0);
		(void)fcntl(STDOUT_FILENO, F_SETFD, 0);

		/* Lead a new process group so a timeout kill reaches grandchildren. */
		(void)setpgid(0, 0);

		/* Execute the command. */
		#if defined(__CYGWIN__)
		if (set.cygwinshloc == 0) {
			execve("sh.exe", argv, environ);
		}else{
			execve("/bin/sh", argv, environ);
		}
		#else
		execve("/bin/sh", argv, environ);
		#endif
		_exit(127);
		/* NOTREACHED */
	}

	/* Parent. */
	if (*type == 'r') {
		fd = pdes[0];
		(void)close(pdes[1]);
	}else {
		fd = pdes[1];
		(void)close(pdes[0]);
	}

	/* Link into list of file descriptors. */
	cur->fd   = fd;
	cur->pid  = pid;
	cur->next = PidList;
	PidList   = cur;
	ActiveCount++;

	/* Unlock the mutex, and restore caller's cancellation state. The list
	 * owns cur from here, so no cleanup handler is needed. */
	pthread_mutex_unlock(&ListMutex);
	pthread_setcancelstate(cancel_state, NULL);

	return fd;
}

/*! ------------------------------------------------------------------------------
 *
 *  nft_pchild
 *
 *  Get the pid of the child process for an fd created by ntf_popen().
 *
 *  On success, the pid of the child process is returned.
 *  On failure, nft_pchild() returns -1, with errno set to:
 *
 *    EBADF	The fd is not an active nft_popen() file descriptor.
 *
 *------------------------------------------------------------------------------
 */
int nft_pchild(int fd) {
	struct pid *cur;
	pid_t	pid = 0;

	/* Find the appropriate file descriptor. */
	pthread_mutex_lock(&ListMutex);
	for (cur = PidList; cur; cur = cur->next)
		if (cur->fd == fd) {
			pid = cur->pid;
			break;
	}

	pthread_mutex_unlock(&ListMutex);

	if (cur == NULL) {
		errno = EBADF;
		return -1;
	}

	return pid;
}

/*! ------------------------------------------------------------------------------
 *
 *  nft_pclose
 *
 *  Close the pipe and attempt one non-blocking waitpid(). Retain a child
 *  that cannot immediately be reaped for a later sweep, with an exit grace.
 *
 *  Return an immediately available exit status, or zero for deferred cleanup.
 *  Zero therefore does not distinguish a clean exit from a running child.
 *  On failure, nft_pclose() returns -1, with errno set to:
 *
 *    EBADF	The fd is not an active popen() file descriptor.
 *
 *  This call is not a cancellation point: cancellation is disabled for its
 *  whole body, so the pipe and the child are never left without an owner.
 *
 *------------------------------------------------------------------------------
 */
int
nft_pclose(int fd)
{
	struct pid *cur;
	int pstat = 0;
	int cancel_state;
	pid_t waited;

	/* Restore cancellation only after the pipe and PID have another owner. */
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
	pthread_mutex_lock(&ListMutex);
	for (cur = PidList; cur; cur = cur->next)
		if (cur->fd == fd) break;
	/* Clear and close the descriptor under the lock that found the entry.
	 * Other threads read p->fd under ListMutex, and once the number is
	 * closed another nft_popen() can reuse it, so this entry must no
	 * longer match it. close() takes no other lock, so the lock order
	 * of ListMutex before LOCK_FORK is unchanged. */
	if (cur != NULL) {
		cur->fd = -1;
		(void)close(fd);
	}
	pthread_mutex_unlock(&ListMutex);
	if (cur == NULL) {
		pthread_setcancelstate(cancel_state, NULL);
		errno = EBADF;
		return -1;
	}

	waited = waitpid(cur->pid, &pstat, WNOHANG);
	if (waited == cur->pid || (waited < 0 && errno == ECHILD)) {
		cur->pid = 0;
	} else {
		/* EINTR and other uncertain outcomes retain the PID for the sweep. */
		pstat = 0;
	}
	close_cleanup(cur);
	pthread_setcancelstate(cancel_state, NULL);
	return pstat;
}

/*! ------------------------------------------------------------------------------
  * close_cleanup	- close the pipe and transfer or release child ownership.
  *------------------------------------------------------------------------------
 */
static void
close_cleanup(void * arg)
{
	struct pid * cur = arg;
	struct pid * prev;

	/* Close the pipe fd if necessary. */
	if (cur->fd >= 0) {
		(void)close(cur->fd);
	}

	/* Remove the entry from the linked list. */
	pthread_mutex_lock(&ListMutex);

	if (PidList == cur) {
		PidList =  cur->next;
	}else{
		for (prev = PidList; prev; prev = prev->next)
		if (prev->next == cur) {
			prev->next =  cur->next;
			break;
		}

		assert(prev != NULL);	/* Search should not fail */
	}

	ActiveCount--;
	if (cur->pid > 0) {
		cur->deadline = nft_now();
		if (cur->deadline != 0) cur->deadline += NFT_EXIT_GRACE;
		cur->killed = FALSE;
		cur->next = PendingPids;
		PendingPids = cur;
		PendingCount++;
		pthread_cond_signal(&Reaper.wake);
	} else {
		free(cur);
	}
	pthread_mutex_unlock(&ListMutex);
}
