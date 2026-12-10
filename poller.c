/*
 ex: set tabstop=4 shiftwidth=4 autoindent:
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2024 The Cacti Group                                 |
 |                                                                         |
 | This program is free software; you can redistribute it and/or           |
 | modify it under the terms of the GNU Lesser General Public              |
 | License as published by the Free Software Foundation; either            |
 | version 2.1 of the License, or (at your option) any later version.      |
 |                                                                         |
 | This program is distributed in the hope that it will be useful,         |
 | but WITHOUT ANY WARRANTY; without even the implied warranty of          |
 | MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the           |
 | GNU Lesser General Public License for more details.                     |
 |                                                                         |
 | You should have received a copy of the GNU Lesser General Public        |
 | License along with this library; if not, write to the Free Software     |
 | Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA           |
 | 02110-1301, USA                                                         |
 |                                                                         |
 +-------------------------------------------------------------------------+
 | spine: a backend data gatherer for cacti                                |
 +-------------------------------------------------------------------------+
 | This poller would not have been possible without:                       |
 |   - Larry Adams (current development and enhancements)                  |
 |   - Rivo Nurges (rrd support, mysql poller cache, misc functions)       |
 |   - RTG (core poller code, pthreads, snmp, autoconf examples)           |
 |   - Brady Alleman/Doug Warner (threading ideas, implimentation details) |
 +-------------------------------------------------------------------------+
 | - Cacti - http://www.cacti.net/                                         |
 +-------------------------------------------------------------------------+
*/

#include "common.h"
#include "spine.h"
#include <limits.h>

extern poller_thread_t **details;
extern double start_time;

/* Uptime is a whole nonnegative counter, not a floating point result. */
static bool parse_uptime(const char *text, unsigned long long *ticks) {
	unsigned long long value = 0;
	unsigned int digit;

	if (text == NULL || ticks == NULL) return FALSE;
	while (isspace((unsigned char)*text)) text++;
	if (*text < '0' || *text > '9') return FALSE;
	while (*text >= '0' && *text <= '9') {
		digit = (unsigned int)(*text++ - '0');
		if (value > (ULLONG_MAX - digit) / 10) return FALSE;
		value = value * 10 + digit;
	}
	while (isspace((unsigned char)*text)) text++;
	if (*text != '\0') return FALSE;
	*ticks = value;
	return TRUE;
}


/* Without the engine time OID, sysUpTime is 32 bit TimeTicks that wrap
 * after about 497 days.  A decrease from within two polling intervals of
 * 2^32 to no more than the rest of that span is the wrap, not a restart. */
static bool uptime_wrapped(unsigned long long previous, unsigned long long current, int poller_interval) {
	const unsigned long long wrap = 4294967296ULL;
	unsigned long long span = 2ULL * (unsigned long long) (poller_interval > 0 ? poller_interval : 300) * 100;

	if (previous >= wrap || current >= previous) return FALSE;

	return wrap - previous + current <= span;
}

/* The first partition of a device checks its availability and reindex
 * assertions; the others wait for that verdict instead of repeating every
 * check, so that a device with N partitions is probed once and all of its
 * partitions agree on whether it is up.  The wait ends with the polling
 * interval, after which the partition is treated as down. */
static void publish_device_verdict(int device_counter, int ignore_host, int spike_kill) {
	thread_mutex_lock(LOCK_THDET);
	details[device_counter]->ignore_host   = ignore_host;
	details[device_counter]->spike_kill    = spike_kill;
	details[device_counter]->verdict_ready = TRUE;
	pthread_cond_broadcast(get_cond(LOCK_THDET));
	thread_mutex_unlock(LOCK_THDET);
}

static bool wait_device_verdict(int device_counter, int *ignore_host, int *spike_kill) {
	double deadline = start_time + set.poller_interval;
	struct timespec until;
	int cancel_state;
	bool ready;

	until.tv_sec  = (time_t) deadline;
	until.tv_nsec = (long) ((deadline - (double) until.tv_sec) * 1000000000.0);
	if (until.tv_nsec < 0) until.tv_nsec = 0;
	if (until.tv_nsec > 999999999L) until.tv_nsec = 999999999L;

	/* a cancelled wait would return holding the lock */
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
	thread_mutex_lock(LOCK_THDET);
	while (!details[device_counter]->verdict_ready) {
		if (pthread_cond_timedwait(get_cond(LOCK_THDET), get_lock(LOCK_THDET), &until) == ETIMEDOUT) break;
	}
	ready = details[device_counter]->verdict_ready;
	*ignore_host = ready ? details[device_counter]->ignore_host : TRUE;
	*spike_kill  = ready ? details[device_counter]->spike_kill : FALSE;
	thread_mutex_unlock(LOCK_THDET);
	pthread_setcancelstate(cancel_state, NULL);

	return ready;
}

/* The normalized form can be longer than the input ("FF" becomes "255"), so
 * the copy back is bounded by the caller's buffer, not the input length. */
static void normalize_poll_result(char *text, size_t capacity) {
	classified_result_t normalized;
	/* Normalization changes stored values ("12 abc" becomes 12, "FF" becomes
	 * 255), so a 1.2.x point release keeps the 1.2.31 values unless the
	 * operator opts in. */
	if (text == NULL || !set.strict_mode) return;
	classify_result(text, &normalized);
	strncopy(text, normalized.text, capacity);
}
/* Script arguments may contain credentials. Log the executable token only. */
static const char *script_log_name(const char *command, char *buffer, size_t capacity) {
	size_t length = strcspn(command, " \t\r\n");
	if (length >= capacity) length = capacity - 1;
	memcpy(buffer, command, length);
	buffer[length] = '\0';
	return buffer;
}

/* After an agent restart, store U in place of a counter that would graph as
 * a spike.  Multipart output is kept. */
static void spike_kill_result(char *result, int spike_kill) {
	if (spike_kill && !IS_UNDEFINED(result) && !strstr(result, ":")) {
		SET_UNDEFINED(result);
	}
}

typedef struct {
	snmp_oids_t *oids;
	int state[100];
	int count;
	int next;
	/* set once the agent drops a multi-OID request */
	int disabled;
} reindex_batch_t;

static char *poll_reindex_assert(host_t *host, MYSQL_RES *result, int position, char *oid_text, reindex_batch_t *batch) {
	int limit = host->max_oids < 100 ? host->max_oids : 100;
	MYSQL_ROW row;
	char *value;

	while (batch->next < batch->count && batch->oids[batch->next].array_position < position) {
		batch->next++;
	}

	/* Fetch only the next contiguous batch when its first row is needed.
	 * Consuming a transport failure then suppresses all later requests, and
	 * scratch storage stays bounded even for large reindex tables.  After an
	 * agent drops a multi-OID request, the remaining rows use single gets,
	 * so such an agent costs at most one timeout more than before. */
	if (batch->next == batch->count && !host->ignore_host && !batch->disabled && limit > 1) {
		if (batch->oids == NULL) batch->oids = calloc((size_t) limit, sizeof(*batch->oids));
		batch->next = batch->count = 0;
		if (batch->oids != NULL) {
			mysql_data_seek(result, position);
			while (batch->count < limit) {
				row = mysql_fetch_row(result);
				if (row == NULL || row[1] == NULL || atoi(row[1]) != POLLER_ACTION_SNMP || row[4] == NULL ||
					strstr(row[4], ".1.3.6.1.2.1.1.3.0") || strstr(row[4], ".1.3.6.1.6.3.10.2.1.3.0")) break;
				snprintf(batch->oids[batch->count].oid, sizeof(batch->oids[batch->count].oid), "%s", row[4]);
				batch->oids[batch->count].array_position = position + batch->count;
				batch->count++;
			}
			/* The caller has already fetched the current row. */
			mysql_data_seek(result, position + 1);
			if (batch->count > 1) {
				batch->disabled = snmp_get_assert_values(host, batch->oids, batch->state, batch->count);
			} else {
				batch->count = 0;
			}
		}
	}

	if (batch->next < batch->count && batch->oids[batch->next].array_position == position &&
		batch->state[batch->next] != SNMP_ASSERT_PENDING && !host->ignore_host) {
		value = malloc(RESULTS_BUFFER);
		if (value == NULL) die("ERROR: Fatal malloc error: poller.c reindex result");
		snprintf(value, RESULTS_BUFFER, "%s", batch->oids[batch->next].result);
		if (batch->state[batch->next] == SNMP_ASSERT_FAILED) host->ignore_host = TRUE;
		return value;
	}

	return snmp_get_assert(host, oid_text);
}

/* Append at a tracked length: strncat() rescanned the whole statement, up
 * to MAX_MYSQL_BUF_SIZE, for every row.  Callers flush before a row could
 * overflow, so the bound only guards against a broken caller. */
static size_t query_append(char *query, size_t capacity, size_t used, const char *text, size_t length) {
	if (used >= capacity || length >= capacity - used) {
		return used;
	}

	memcpy(query + used, text, length);
	query[used + length] = '\0';

	return used + length;
}

/*! \fn int format_poller_output_row(MYSQL *mysql, char *output, size_t output_size, int local_data_id, const char *rrd_name, const char *host_time, const char *result)
 *  \brief format one poller_output VALUES row with escaped string values
 *  \param mysql the connection whose character set governs escaping
 *  \param output the buffer to receive the row
 *  \param output_size the size of output
 *  \param local_data_id the data source id
 *  \param rrd_name the data source name, at most sizeof(target_t.rrd_name) - 1 bytes
 *  \param host_time the poll timestamp generated by spine
 *  \param result the poll result, at most RESULTS_BUFFER - 1 bytes
 *
 *  \return TRUE when the complete row fits in output, FALSE otherwise
 *
 */
int format_poller_output_row(MYSQL *mysql, char *output, size_t output_size, int local_data_id, const char *rrd_name, const char *host_time, const char *result) {
	char escaped_rrd_name[sizeof(((target_t *) 0)->rrd_name) * 2 + 1];
	char escaped_result[RESULTS_BUFFER * 2 + 1];
	int  written;

	db_escape(mysql, escaped_rrd_name, sizeof(escaped_rrd_name), rrd_name);
	db_escape(mysql, escaped_result, sizeof(escaped_result), result);

	written = snprintf(output, output_size, " (%i, '%s', FROM_UNIXTIME(%s), '%s')",
		local_data_id,
		escaped_rrd_name,
		host_time,
		escaped_result);

	return written >= 0 && (size_t) written < output_size;
}

void child_cleanup(void *arg) {
	poller_thread_t poller_details = *(poller_thread_t*) arg;

	SPINE_LOG_DEVDBG(("DEBUG: Device[%i] HT[%i] The Device Thread has cleaned up.", poller_details.host_id, poller_details.host_thread));

	/* Retain only the first partition as the shared device completion record. */
	if (arg != details[poller_details.device_counter]) SPINE_FREE(arg);
	child_cleanup_thread(NULL);
}

void child_cleanup_thread(void *arg) {
	sem_post(&available_threads);

	/* wake the main thread waiting in spine.c for the workers to finish;
	 * posting before taking the lock means a waiter that rechecks the
	 * semaphore under the lock cannot miss this permit */
	thread_mutex_lock(LOCK_THDET);
	pthread_cond_broadcast(get_cond(LOCK_THDET));
	thread_mutex_unlock(LOCK_THDET);

	int a_threads_value;
	sem_getvalue(&available_threads, &a_threads_value);

	SPINE_LOG_DEVDBG(("DEBUG: Available Threads is %i (%i outstanding)", a_threads_value, set.threads - a_threads_value));
}

void child_cleanup_script(void *arg) {
	sem_post(&available_scripts);

	int a_scripts_value;
	sem_getvalue(&available_scripts, &a_scripts_value);

	SPINE_LOG_DEVDBG(("DEBUG: Available Scripts is %i (%i outstanding)", a_scripts_value, MAX_SIMULTANEOUS_SCRIPTS - a_scripts_value));
}

/*! \fn void *child(void *arg)
 *  \brief function is called via the fork command and initiates a poll of a host
 *  \param arg a pointer to an integer point to the host_id to be polled
 *
 *	This function will call the primary Spine polling function to poll a host
 *  and then reduce the number of active threads by one so that the next host
 *  can be polled.
 *
 */
void *child(void *arg) {
	pthread_cleanup_push(child_cleanup, arg);

	int device_counter;
	int host_id;
	int host_thread;
	int host_data_ids;
	int host_errors;
	double host_time_double;
	char host_time[SMALL_BUFSIZE];

	host_errors = 0;

	poller_thread_t poller_details = *(poller_thread_t*) arg;

	device_counter   = poller_details.device_counter;
	host_id          = poller_details.host_id;
	host_thread      = poller_details.host_thread;
	host_data_ids    = poller_details.host_data_ids;
	host_time_double = poller_details.host_time_double;

	snprintf(host_time, SMALL_BUFSIZE, "%s", poller_details.host_time);

	/* Allows main thread to proceed with creation of other threads */
	sem_post(poller_details.thread_init_sem);

	if (is_debug_device(host_id)) {
		SPINE_LOG(("DEBUG: Device[%i] HT[%i] In Poller, About to Start Polling", host_id, host_thread));
	} else {
		SPINE_LOG_DEBUG(("DEBUG: Device[%i] HT[%i] In Poller, About to Start Polling", host_id, host_thread));
	}

	poll_host(device_counter, host_id, host_thread, host_data_ids, host_time, &host_errors, host_time_double);

	pthread_cleanup_pop(1);

	/* end the thread */
	pthread_exit(0);

	exit(0);
}

/*! \fn void poll_host(int device_counter, int host_id, int host_thread, int host_data_ids, char *host_time, int *host_errors, double host_time_double)
 *  \brief core Spine function that polls a host
 *  \param host_id integer value for the host_id from the hosts table in Cacti
 *
 *	This function is core to Spine.  It will take a host_id and then poll it.
 *
 *  Prior to the poll, the system will ping the host to verifiy that it is up.
 *  In addition, the system will check to see if any reindexing of data query's
 *  is required.
 *
 *  If reindexing is required, the Cacti poller.php function will spawn that
 *  reindexing process.
 *
 *  In the case of hosts that require reindexing because of a sysUptime
 *  rollback, Spine will store an unknown (NaN) value for all objects to prevent
 *  spikes in the graphs.
 *
 *  With regard to snmp calls, if the host has multiple snmp agents running
 *  Spine will re-initialize the snmp session and poll under those new ports
 *  as the host poller_items table dictates.
 *
 */
void poll_host(int device_counter, int host_id, int host_thread, int host_data_ids, char *host_time, int *host_errors, double host_time_double) {
	char query1[BUFSIZE];
	char query2[BIG_BUFSIZE];
	char *query3 = NULL;
	char query4[BUFSIZE];
	char query5[BUFSIZE];
	char query6[BUFSIZE];
	char query8[BUFSIZE];
	char query9[BUFSIZE];
	char query10[BUFSIZE];
	char query11[BUFSIZE];
	char *query12 = NULL;
	char posuffix[BUFSIZE];

	int query8_len   = 0;
	int query11_len  = 0;
	int posuffix_len = 0;

	char sysUptime[BUFSIZE];
	int  uptime_use_engine_oid = FALSE; /* pins uptime-goes-backward checks to the seconds granularity engine OID once found */
	/* holds a row with both string values escaped, each up to twice its size */
	char result_string[RESULTS_BUFFER * 2 + DBL_BUFSIZE + SMALL_BUFSIZE];
	int  result_length;
	char temp_result[RESULTS_BUFFER];
	char script[SMALL_BUFSIZE];
	int  errors = 0;
	bool output_failed = FALSE;
	bool poll_failed = FALSE;
	bool queue_succeeded = TRUE;
	bool last_partition;
	bool failed;
	int  *buf_errors;
	int  *buf_size;
	char *error_string;

	int    num_rows;
	int    assert_fail = FALSE;
	int    assert_read = FALSE;
	int    reindex_err = FALSE;
	int    spike_kill = FALSE;
	int    rows_processed = 0;
	int    i = 0;
	int    j = 0;
	int    k = 0;
	int    num_oids = 0;
	int    snmp_poller_items = 0;
	size_t out_buffer;
	size_t boost_buffer = 0;
	int    php_process;

	char *poll_result = NULL;
	char *command_result = NULL;
	char update_sql[BIG_BUFSIZE];
	char temp_poll_result[BUFSIZE];
	char temp_arg1[BUFSIZE];
	char limits[SMALL_BUFSIZE];

	int  last_snmp_version = 0;
	int  last_snmp_port    = 0;
	int  last_snmp_timeout = 0;
	char last_snmp_hostname[sizeof(((target_t *)0)->hostname)];
	char last_snmp_community[sizeof(((target_t *)0)->snmp_community)];
	char last_snmp_username[50];
	char last_snmp_password[50];
	char last_snmp_auth_protocol[7];
	char last_snmp_priv_passphrase[200];
	char last_snmp_priv_protocol[8];
	char last_snmp_context[65];
	char last_snmp_engine_id[30];
	double poll_time = get_time_as_double();
	double thread_start = 0;
	double thread_end = 0;

	/* reindex shortcuts to speed polling */
	int previous_assert_failure = FALSE;
	int last_data_query_id      = 0;
	int perform_assert          = TRUE;
	int new_buffer              = TRUE;
	int ignore_sysinfo          = TRUE;
	int buf_length              = 0;

	/* uptime values */
	unsigned long long previous_uptime = 0;
	unsigned long long curr_uptime     = 0;

	reindex_batch_t assert_batch = {0};
	int reindex_row = 0;

	extern poller_thread_t** details;

	pool_t *local_cnn = NULL;
	pool_t *remote_cnn = NULL;

	reindex_t   *reindex = NULL;
	host_t      *host = NULL;
	ping_t      *ping = NULL;
	name_t      *name = NULL;
	target_t    *poller_items = NULL;
	snmp_oids_t *snmp_oids = NULL;

	error_string = malloc(DBL_BUFSIZE);
	buf_size     = malloc(sizeof(int));
	buf_errors   = malloc(sizeof(int));
	if (error_string == NULL || buf_size == NULL || buf_errors == NULL) {
		die("ERROR: Unable to allocate poll error buffers");
	}

	*buf_size     = 0;
	*buf_errors   = 0;

	MYSQL    *mysql;
	MYSQL    *mysqlr = NULL;
	MYSQL    *mysqlt;
	MYSQL_RES *result;
	MYSQL_ROW row;

	//db_connect(LOCAL, mysql);
	local_cnn = db_get_connection(LOCAL);
	if (local_cnn == NULL) die("ERROR: Unable to obtain local connection");
	mysql = &local_cnn->mysql;

	if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
		remote_cnn = db_get_connection(REMOTE);
		if (remote_cnn == NULL) die("ERROR: Unable to obtain remote connection");
		mysqlr = &remote_cnn->mysql;
	}

	/* allocate host and ping structures with appropriate values */
	if (!(host = (host_t *) malloc(sizeof(host_t)))) {
		die("ERROR: Fatal malloc error: poller.c host struct!");
	}

	/* set zeros */
	memset(host, 0, sizeof(host_t));

	if (!(ping = (ping_t *) malloc(sizeof(ping_t)))) {
		die("ERROR: Fatal malloc error: poller.c ping struct!");
	}

	/* set zeros */
	memset(ping, 0, sizeof(ping_t));

	if (!(reindex = (reindex_t *) malloc(sizeof(reindex_t)))) {
		die("ERROR: Fatal malloc error: poller.c reindex poll!");
	}
	memset(reindex, 0, sizeof(reindex_t));

	/* determine the SQL limits using the poller instructions */
	if (host_data_ids > 0) {
		snprintf(limits, SMALL_BUFSIZE, "LIMIT %i, %i", host_data_ids * (host_thread - 1), host_data_ids);
	} else {
		limits[0] = '\0';
	}

	/* single polling interval query for items */
	if (set.poller_id == 0) {
		if (set.total_snmp_ports == 1) {
			snprintf(query1, BUFSIZE,
				"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
					"snmp_version, snmp_username, snmp_password, "
					"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
					"rrd_num, snmp_port, snmp_timeout, "
					"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
				" FROM poller_item"
				" WHERE host_id = %i"
				" AND deleted = '' ORDER BY local_data_id, rrd_name %s", host_id, limits);
		} else {
			snprintf(query1, BUFSIZE,
				"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
					"snmp_version, snmp_username, snmp_password, "
					"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
					"rrd_num, snmp_port, snmp_timeout, "
					"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
				" FROM poller_item"
				" WHERE host_id = %i"
				" AND deleted = ''"
				" ORDER BY snmp_port, local_data_id, rrd_name %s", host_id, limits);
		}

		/* host structure for uptime checks */
		snprintf(query2, BIG_BUFSIZE,
			"SELECT SQL_NO_CACHE id, hostname, snmp_community, snmp_version, "
				"snmp_username, snmp_password, snmp_auth_protocol, "
				"snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id, snmp_port, snmp_timeout, max_oids, "
				"availability_method, ping_method, ping_port, ping_timeout, ping_retries, "
				"status, status_event_count, UNIX_TIMESTAMP(status_fail_date), "
				"UNIX_TIMESTAMP(status_rec_date), status_last_error, "
				"min_time, max_time, cur_time, avg_time, "
				"total_polls, failed_polls, availability, snmp_sysUpTimeInstance, snmp_sysDescr, snmp_sysObjectID, "
                "snmp_sysContact, snmp_sysName, snmp_sysLocation%s"
			" FROM host"
			" WHERE id = %i"
			" AND deleted = ''", set.has_stream_availability ? ", stream_availability, stream_state, stream_state_time" : "", host_id);

		/* data query structure for reindex detection */
		snprintf(query4, BUFSIZE,
			"SELECT SQL_NO_CACHE data_query_id, action, op, assert_value, arg1"
				" FROM poller_reindex"
				" WHERE host_id = %i", host_id);

		/* multiple polling interval query for items */
		if (set.active_profiles != 1) {
			if (set.total_snmp_ports == 1) {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" AND rrd_next_step <= 0"
					" ORDER BY local_data_id, rrd_name %s", host_id, limits);
			} else {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" AND rrd_next_step <= 0"
					" ORDER BY snmp_port, local_data_id, rrd_name %s", host_id, limits);
			}
		} else {
			if (set.total_snmp_ports == 1) {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" ORDER BY local_data_id, rrd_name %s", host_id, limits);
			} else {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" ORDER BY snmp_port, local_data_id, rrd_name %s", host_id, limits);
			}
		}

		/* query to setup the next polling interval in cacti; an item polled
		 * every interval already holds 0, so it is not rewritten */
		snprintf(query6, BUFSIZE,
			"UPDATE poller_item"
			" SET rrd_next_step = IF(rrd_step = %i, 0, IF(rrd_next_step - %i < 0, rrd_step - %i, rrd_next_step - %i))"
			" WHERE host_id = %i"
			" AND (rrd_step <> %i OR rrd_next_step <> 0)", set.poller_interval, set.poller_interval, set.poller_interval, set.poller_interval, host_id, set.poller_interval);

		/* query to add output records to the poller output table */
		snprintf(query8, BUFSIZE,
			"INSERT INTO poller_output"
			" (local_data_id, rrd_name, time, output) VALUES");

		/* number of agent's count for single polling interval */
		snprintf(query9, BUFSIZE,
			"SELECT SQL_NO_CACHE snmp_port, count(snmp_port)"
			" FROM poller_item"
			" WHERE host_id = %i"
			" GROUP BY snmp_port %s", host_id, limits);

		/* number of agent's count for multiple polling intervals */
		if (set.active_profiles != 1) {
			snprintf(query10, BUFSIZE,
				"SELECT SQL_NO_CACHE snmp_port, count(snmp_port)"
				" FROM poller_item"
				" WHERE host_id = %i"
				" AND rrd_next_step <= 0"
				" GROUP BY snmp_port %s", host_id, limits);
		} else {
			snprintf(query10, BUFSIZE,
				"SELECT SQL_NO_CACHE snmp_port, count(snmp_port)"
				" FROM poller_item"
				" WHERE host_id = %i"
				" GROUP BY snmp_port %s", host_id, limits);
		}
	} else {
		if (set.total_snmp_ports == 1) {
			snprintf(query1, BUFSIZE,
				"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
					"snmp_version, snmp_username, snmp_password, "
					"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
					"rrd_num, snmp_port, snmp_timeout, "
					"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
				" FROM poller_item"
				" WHERE host_id = %i"
				" AND poller_id=%i ORDER BY local_data_id, rrd_name %s", host_id, set.poller_id, limits);
		} else {
			snprintf(query1, BUFSIZE,
				"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
					"snmp_version, snmp_username, snmp_password, "
					"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
					"rrd_num, snmp_port, snmp_timeout, "
					"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
				" FROM poller_item"
				" WHERE host_id = %i"
				" AND poller_id=%i"
				" ORDER BY snmp_port, local_data_id, rrd_name %s", host_id, set.poller_id, limits);
		}

		/* host structure for uptime checks */
		snprintf(query2, BIG_BUFSIZE,
			"SELECT SQL_NO_CACHE id, hostname, snmp_community, snmp_version, "
				"snmp_username, snmp_password, snmp_auth_protocol, "
				"snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id, snmp_port, snmp_timeout, max_oids, "
				"availability_method, ping_method, ping_port, ping_timeout, ping_retries, "
				"status, status_event_count, UNIX_TIMESTAMP(status_fail_date), "
				"UNIX_TIMESTAMP(status_rec_date), status_last_error, "
				"min_time, max_time, cur_time, avg_time, "
				"total_polls, failed_polls, availability, snmp_sysUpTimeInstance, snmp_sysDescr, snmp_sysObjectID, "
				"snmp_sysContact, snmp_sysName, snmp_sysLocation%s"
			" FROM host"
			" WHERE id = %i"
			" AND deleted = ''", set.has_stream_availability ? ", stream_availability, stream_state, stream_state_time" : "", host_id);

		/* data query structure for reindex detection */
		snprintf(query4, BUFSIZE,
			"SELECT SQL_NO_CACHE data_query_id, action, op, assert_value, arg1"
				" FROM poller_reindex"
				" WHERE host_id = %i", host_id);

		/* multiple polling interval query for items */
		if (set.active_profiles != 1) {
			if (set.total_snmp_ports == 1) {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" AND rrd_next_step <= 0"
					" AND poller_id = %i ORDER BY local_data_id, rrd_name %s", host_id, set.poller_id, limits);
			} else {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" AND rrd_next_step <= 0"
					" AND poller_id = %i"
					" ORDER BY snmp_port, local_data_id, rrd_name %s", host_id, set.poller_id, limits);
			}
		} else {
			if (set.total_snmp_ports == 1) {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" AND poller_id = %i ORDER BY local_data_id, rrd_name %s", host_id, set.poller_id, limits);
			} else {
				snprintf(query5, BUFSIZE,
					"SELECT SQL_NO_CACHE action, hostname, snmp_community, "
						"snmp_version, snmp_username, snmp_password, "
						"rrd_name, rrd_path, arg1, arg2, arg3, local_data_id, "
						"rrd_num, snmp_port, snmp_timeout, "
						"snmp_auth_protocol, snmp_priv_passphrase, snmp_priv_protocol, snmp_context, snmp_engine_id "
					" FROM poller_item"
					" WHERE host_id = %i"
					" AND poller_id = %i"
					" ORDER BY snmp_port, local_data_id, rrd_name %s", host_id, set.poller_id, limits);
			}
		}

		/* query to setup the next polling interval in cacti; an item polled
		 * every interval already holds 0, so it is not rewritten */
		snprintf(query6, BUFSIZE,
			"UPDATE poller_item"
			" SET rrd_next_step = IF(rrd_step = %i, 0, IF(rrd_next_step - %i < 0, rrd_step - %i, rrd_next_step - %i))"
			" WHERE host_id = %i"
			" AND (rrd_step <> %i OR rrd_next_step <> 0)"
			" AND poller_id = %i", set.poller_interval, set.poller_interval, set.poller_interval, set.poller_interval, host_id, set.poller_interval, set.poller_id);

		/* query to add output records to the poller output table */
		snprintf(query8, BUFSIZE,
			"INSERT INTO poller_output"
			" (local_data_id, rrd_name, time, output) VALUES");

		/* number of agent's count for single polling interval */
		snprintf(query9, BUFSIZE,
			"SELECT SQL_NO_CACHE snmp_port, count(snmp_port)"
			" FROM poller_item"
			" WHERE host_id = %i"
			" AND poller_id = %i"
			" GROUP BY snmp_port %s", host_id, set.poller_id, limits);

		/* number of agent's count for multiple polling intervals */
		if (set.active_profiles != 1) {
			snprintf(query10, BUFSIZE,
				"SELECT SQL_NO_CACHE snmp_port, count(snmp_port)"
				" FROM poller_item"
				" WHERE host_id = %i"
				" AND rrd_next_step <= 0"
				" AND poller_id = %i"
				" GROUP BY snmp_port %s", host_id, set.poller_id, limits);
		} else {
			snprintf(query10, BUFSIZE,
				"SELECT SQL_NO_CACHE snmp_port, count(snmp_port)"
				" FROM poller_item"
				" WHERE host_id = %i"
				" AND poller_id = %i"
				" GROUP BY snmp_port %s", host_id, set.poller_id, limits);
		}
	}

	/* query to add output records to the poller output table */
	snprintf(query11, BUFSIZE,
		"INSERT INTO poller_output_boost"
		" (local_data_id, rrd_name, time, output) VALUES");

	query8_len   = strlen(query8);
	query11_len  = strlen(query11);

	/* initialize the ping structure variables */
	snprintf(ping->ping_status,   50,            "down");
	snprintf(ping->ping_response, SMALL_BUFSIZE, "Ping not performed due to setting.");
	snprintf(ping->snmp_status,   50,            "down");
	snprintf(ping->snmp_response, SMALL_BUFSIZE, "SNMP not performed due to setting or ping result");

	/* if the host is a real host.  Note host_id=0 is not host based data source */
	if (host_id) {
		/* get data about this host */
		if ((result = db_query(mysql, LOCAL, query2)) != 0) {
			num_rows = mysql_num_rows(result);

			if (num_rows != 1) {
				db_free_result(result);

				if (local_cnn != NULL) {
					db_release_connection(LOCAL, local_cnn->id);
				} else {
					SPINE_LOG(("WARNING: Device[%i] HT[%i] Trying to close uninitialized local connection.", host_id, host_thread));
				}

				if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
					if (remote_cnn != NULL) {
						db_release_connection(REMOTE, remote_cnn->id);
					} else {
						SPINE_LOG(("WARNING: Device[%i] HT[%i] Trying to close uninitialized remote connection.", host_id, host_thread));
					}
				}

				SPINE_FREE(host);
				SPINE_FREE(reindex);
				SPINE_FREE(ping);
				SPINE_FREE(error_string);
				SPINE_FREE(buf_size);
				SPINE_FREE(buf_errors);

				/* A missing or duplicated device row means this partition never
				 * polled; report it. threads_complete is deliberately not
				 * incremented, so no partition of this device reaches
				 * last_partition: rrd_next_step does not advance and
				 * polling_time stays stale for the surviving partitions, as
				 * in 1.2.31. */
				thread_mutex_lock(LOCK_THDET);
				details[device_counter]->output_failed = TRUE;
				set.exit_code = EXIT_FAILURE;
				thread_mutex_unlock(LOCK_THDET);

				if (host_thread == 1) {
					publish_device_verdict(device_counter, TRUE, FALSE);
				}

				mysql_thread_end();

				return;
			}

			/* fetch the result */
			row = mysql_fetch_row(result);

			if (row) {
				/* initialize variables first */
				host->id                      = 0;                 // 0
				host->hostname[0]             = '\0';              // 1
				host->snmp_session            = NULL;              // -
				host->snmp_community[0]       = '\0';              // 2
				host->snmp_version            = 1;                 // 3
				host->snmp_username[0]        = '\0';              // 4
				host->snmp_password[0]        = '\0';              // 5
				host->snmp_auth_protocol[0]   = '\0';              // 6
				host->snmp_priv_passphrase[0] = '\0';              // 7
				host->snmp_priv_protocol[0]   = '\0';              // 8
				host->snmp_context[0]         = '\0';              // 9
				host->snmp_engine_id[0]       = '\0';              // 10
				host->snmp_port               = 161;               // 11
				host->snmp_timeout            = 500;               // 12
				host->snmp_retries            = set.snmp_retries;  // -
				host->max_oids                = 10;                // 13
				host->availability_method     = 0;                 // 14
				host->ping_method             = 0;                 // 15
				host->ping_port               = 23;                // 16
				host->ping_timeout            = 500;               // 17
				host->ping_retries            = 2;                 // 18
				host->status                  = HOST_UP;           // 19
				host->status_event_count      = 0;                 // 20
				host->status_fail_date[0]     = '\0';              // 21
				host->status_rec_date[0]      = '\0';              // 22
				host->status_last_error[0]    = '\0';              // 23
				host->min_time                = 0;                 // 24
				host->max_time                = 0;                 // 25
				host->cur_time                = 0;                 // 26
				host->avg_time                = 0;                 // 27
				host->total_polls             = 0;                 // 28
				host->failed_polls            = 0;                 // 29
				host->availability            = 100;               // 30
				host->snmp_sysUpTimeInstance  = 0;                 // 31
				host->snmp_sysDescr[0]        = '\0';              // 32
				host->snmp_sysObjectID[0]     = '\0';              // 33
				host->snmp_sysContact[0]      = '\0';              // 34
				host->snmp_sysName[0]         = '\0';              // 35
				host->snmp_sysLocation[0]     = '\0';              // 36
				host->stream_availability     = STREAM_AVAIL_NONE; // 37
				host->stream_state            = STREAM_STATE_UNKNOWN; // 38
				host->stream_state_time       = 0;                 // 39

				/* populate host structure */
				host->ignore_host = FALSE;
				if (row[0]  != NULL) host->id = atoi(row[0]);

				if (row[1]  != NULL) {
					name = get_namebyhost(row[1], NULL);
					STRNCOPY(host->hostname, name->hostname);
					host->ping_port = name->port;
					SPINE_FREE(name);
				}

				if (row[2]  != NULL) STRNCOPY(host->snmp_community,       row[2]);

				if (row[3]  != NULL) host->snmp_version = atoi(row[3]);

				if (row[4]  != NULL) STRNCOPY(host->snmp_username,        row[4]);
				if (row[5]  != NULL) STRNCOPY(host->snmp_password,        row[5]);
				if (row[6]  != NULL) STRNCOPY(host->snmp_auth_protocol,   row[6]);
				if (row[7]  != NULL) STRNCOPY(host->snmp_priv_passphrase, row[7]);
				if (row[8]  != NULL) STRNCOPY(host->snmp_priv_protocol,   row[8]);
				if (row[9]  != NULL) STRNCOPY(host->snmp_context,         row[9]);
				if (row[10]  != NULL) STRNCOPY(host->snmp_engine_id,       row[10]);

				if (row[11] != NULL) host->snmp_port           = atoi(row[11]);
				if (row[12] != NULL) host->snmp_timeout        = atoi(row[12]);
				if (row[13] != NULL) host->max_oids            = atoi(row[13]);

				if (row[14] != NULL) host->availability_method = atoi(row[14]);
				if (row[15] != NULL) host->ping_method         = atoi(row[15]);
				if (row[16] != NULL) host->ping_port           = atoi(row[16]);
				if (row[17] != NULL) host->ping_timeout        = atoi(row[17]);
				if (row[18] != NULL) host->ping_retries        = atoi(row[18]);

				if (row[19] != NULL) host->status              = atoi(row[19]);
				if (row[20] != NULL) host->status_event_count  = atoi(row[20]);

				if (row[21] != NULL) STRNCOPY(host->status_fail_date, row[21]);
				if (row[22] != NULL) STRNCOPY(host->status_rec_date,  row[22]);

				if (row[23] != NULL) STRNCOPY(host->status_last_error, row[23]);

				if (row[24] != NULL) host->min_time     = atof(row[24]);
				if (row[25] != NULL) host->max_time     = atof(row[25]);
				if (row[26] != NULL) host->cur_time     = atof(row[26]);
				if (row[27] != NULL) host->avg_time     = atof(row[27]);
				if (row[28] != NULL) host->total_polls  = atoi(row[28]);
				if (row[29] != NULL) host->failed_polls = atoi(row[29]);
				if (row[30] != NULL) host->availability = atof(row[30]);

				if (row[31] != NULL) host->snmp_sysUpTimeInstance=atoll(row[31]);
				if (row[32] != NULL) db_escape(mysql, host->snmp_sysDescr, sizeof(host->snmp_sysDescr), row[32]);
				if (row[33] != NULL) db_escape(mysql, host->snmp_sysObjectID, sizeof(host->snmp_sysObjectID), row[33]);
				if (row[34] != NULL) db_escape(mysql, host->snmp_sysContact, sizeof(host->snmp_sysContact), row[34]);
				if (row[35] != NULL) db_escape(mysql, host->snmp_sysName, sizeof(host->snmp_sysName), row[35]);
				if (row[36] != NULL) db_escape(mysql, host->snmp_sysLocation, sizeof(host->snmp_sysLocation), row[36]);

				if (set.has_stream_availability) {
					if (row[37] != NULL) host->stream_availability = atoi(row[37]);
					if (row[38] != NULL) host->stream_state        = atoi(row[38]);
					if (row[39] != NULL) host->stream_state_time   = (time_t) atoll(row[39]);
				}

				/* correct max_oid bounds issues */
				if ((host->max_oids == 0) || (host->max_oids > 100)) {
					SPINE_LOG(("Device[%i] HT[%i] WARNING: Max OIDS is out of range with value of '%i'.  Resetting to default of 5", host_id, host_thread, host->max_oids));
					host->max_oids = 5;
				}

				/* free the host result */
				db_free_result(result);

				/* this session serves the availability and reindex checks only */
				if (host_thread == 1 &&
					(((host->snmp_version >= 1) && (host->snmp_version <= 2) &&
					(strlen(host->snmp_community) > 0)) ||
					(host->snmp_version == 3))) {
					host->snmp_session = snmp_host_init(host->id,
						host->hostname,
						host->snmp_version,
						host->snmp_community,
						host->snmp_username,
						host->snmp_password,
						host->snmp_auth_protocol,
						host->snmp_priv_passphrase,
						host->snmp_priv_protocol,
						host->snmp_context,
						host->snmp_engine_id,
						host->snmp_port,
						host->snmp_timeout);
				} else {
					host->snmp_session = NULL;
				}

				/* perform a check to see if the host is alive by polling it's SysDesc
				 * if the host down from an snmp perspective, don't poll it.
				 * function sets the ignore_host bit */
				if (host_thread > 1) {
					if (!wait_device_verdict(device_counter, &host->ignore_host, &spike_kill)) {
						SPINE_LOG(("WARNING: Device[%i] HT[%i] polling timed out waiting for the availability check", host->id, host_thread));
					}
				} else if ((host->availability_method == AVAIL_SNMP) &&
					(strlen(host->snmp_community) == 0) &&
					(host->snmp_version < 3)) {
					host->ignore_host = FALSE;
					update_host_status(HOST_UP, host, ping, host->availability_method);

					if (is_debug_device(host->id)) {
						SPINE_LOG(("Device[%i] HT[%i] No host availability check possible for '%s'", host->id, host_thread, host->hostname));
					} else {
						SPINE_LOG_MEDIUM(("Device[%i] HT[%i] No host availability check possible for '%s'", host->id, host_thread, host->hostname));
					}
				} else {
					if (ping_host(host, ping) == HOST_UP) {
						host->ignore_host = FALSE;
						if (host_thread == 1) {
							update_host_status(HOST_UP, host, ping, host->availability_method);

							if ((host->availability_method != AVAIL_PING) && (host->availability_method != AVAIL_NONE)) {
								if (host->snmp_session != NULL && set.mibs) {
									get_system_information(host, mysql, 1);
									ignore_sysinfo = FALSE;
								}
							}
						}
					} else {
						host->ignore_host = TRUE;
						if (host_thread == 1) {
							update_host_status(HOST_DOWN, host, ping, host->availability_method);
						}
					}
				}

				/* update host table */
				if (host_thread == 1) {
					if (!ignore_sysinfo) {
						if (host->ignore_host != TRUE) {
							snprintf(update_sql, BIG_BUFSIZE, "UPDATE host "
								"SET status='%i', status_event_count='%i', status_fail_date=FROM_UNIXTIME(%s),"
									" status_rec_date=FROM_UNIXTIME(%s), status_last_error='%s', min_time='%f',"
									" max_time='%f', cur_time='%f', avg_time='%f', total_polls='%i',"
									" failed_polls='%i', availability='%.4f', snmp_sysDescr='%s', "
									" snmp_sysObjectID='%s', snmp_sysUpTimeInstance='%llu', "
									" snmp_sysContact='%s', snmp_sysName='%s', snmp_sysLocation='%s' "
								"WHERE id='%i'",
								host->status,
								host->status_event_count,
								host->status_fail_date,
								host->status_rec_date,
								host->status_last_error,
								host->min_time,
								host->max_time,
								host->cur_time,
								host->avg_time,
								host->total_polls,
								host->failed_polls,
								host->availability,
								host->snmp_sysDescr,
								host->snmp_sysObjectID,
								host->snmp_sysUpTimeInstance,
								host->snmp_sysContact,
								host->snmp_sysName,
								host->snmp_sysLocation,
								host->id);
						} else {
							snprintf(update_sql, BIG_BUFSIZE, "UPDATE host "
								"SET status='%i', status_event_count='%i', status_fail_date=FROM_UNIXTIME(%s),"
									" status_rec_date=FROM_UNIXTIME(%s), status_last_error='%s', min_time='%f',"
									" max_time='%f', cur_time='%f', avg_time='%f', total_polls='%i',"
									" failed_polls='%i', availability='%.4f' "
								"WHERE id='%i'",
								host->status,
								host->status_event_count,
								host->status_fail_date,
								host->status_rec_date,
								host->status_last_error,
								host->min_time,
								host->max_time,
								host->cur_time,
								host->avg_time,
								host->total_polls,
								host->failed_polls,
								host->availability,
								host->id);
						}
					} else {
						snprintf(update_sql, BIG_BUFSIZE, "UPDATE host "
							"SET status='%i', status_event_count='%i', status_fail_date=FROM_UNIXTIME(%s),"
								" status_rec_date=FROM_UNIXTIME(%s), status_last_error='%s', min_time='%f',"
								" max_time='%f', cur_time='%f', avg_time='%f', total_polls='%i',"
								" failed_polls='%i', availability='%.4f' "
							"WHERE id='%i'",
							host->status,
							host->status_event_count,
							host->status_fail_date,
							host->status_rec_date,
							host->status_last_error,
							host->min_time,
							host->max_time,
							host->cur_time,
							host->avg_time,
							host->total_polls,
							host->failed_polls,
							host->availability,
							host->id);
					}

					if (!db_insert(mysql, LOCAL, update_sql)) output_failed = TRUE;
				}
			} else {
				SPINE_LOG(("Device[%i] HT[%i] ERROR: MySQL Returned a Null Device Result", host->id, host_thread));
				num_rows = 0;
				output_failed = TRUE;
				host->ignore_host = TRUE;
			}
		} else {
			num_rows = 0;
			output_failed = TRUE;
			host->ignore_host = TRUE;
		}
	} else {
		host->id           = 0;
		host->max_oids     = 1;
		host->snmp_session = NULL;
		host->ignore_host  = FALSE;
	}

	if (set.ping_only) {
		SPINE_FREE(host);
		SPINE_FREE(reindex);
		SPINE_FREE(ping);
		SPINE_FREE(error_string);
		SPINE_FREE(buf_size);
		SPINE_FREE(buf_errors);

		if (local_cnn != NULL) {
			db_release_connection(LOCAL, local_cnn->id);
		} else {
			SPINE_LOG(("WARNING: Device[%i] HT[%i] Trying to close uninitialized local connection.", host_id, host_thread));
		}

		if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
			if (remote_cnn != NULL) {
				db_release_connection(REMOTE, remote_cnn->id);
			} else {
				SPINE_LOG(("WARNING: Device[%i] HT[%i] Trying to close uninitialized remote connection.", host_id, host_thread));
			}
		}

		mysql_thread_end();

		return;
	}

	/* do the reindex check for this host if not script based */
	if ((!host->ignore_host) && (host_id) && (host_thread == 1)) {
		if ((result = db_query(mysql, LOCAL, query4)) != 0) {
			num_rows = mysql_num_rows(result);

			if (num_rows > 0) {
				if (is_debug_device(host->id)) {
					SPINE_LOG(("DEBUG: Device[%i] HT[%i] RECACHE: Processing %i items in the auto reindex cache for '%s'", host->id, host_thread, num_rows, host->hostname));
				} else {
					SPINE_LOG_DEBUG(("DEBUG: Device[%i] HT[%i] RECACHE: Processing %i items in the auto reindex cache for '%s'", host->id, host_thread, num_rows, host->hostname));
				}

				// Cache uptime in case we need it again
				sysUptime[0] = '\0';
				for (reindex_row = 0; (row = mysql_fetch_row(result)); reindex_row++) {
					assert_fail = FALSE;
					assert_read = FALSE;
					reindex_err = FALSE;

					/* initialize the reindex struction */
					reindex->data_query_id   = 0;
					reindex->action          = -1;
					reindex->op[0]           = '\0';
					reindex->assert_value[0] = '\0';
					reindex->arg1[0]         = '\0';

					if (row[0] != NULL) reindex->data_query_id = atoi(row[0]);
					if (row[1] != NULL) reindex->action        = atoi(row[1]);

					if (row[2] != NULL) snprintf(reindex->op, sizeof(reindex->op), "%s", row[2]);

					if (row[3] != NULL) snprintf(reindex->assert_value, sizeof(reindex->assert_value), "%s", row[3]);

					if (row[4] != NULL) snprintf(reindex->arg1, sizeof(reindex->arg1), "%s", row[4]);

					/* shortcut assertion checks if a data query reindex has already been queued */
					if ((last_data_query_id == reindex->data_query_id) &&
						(!previous_assert_failure)) {
						perform_assert = TRUE;
					} else if (last_data_query_id != reindex->data_query_id) {
						last_data_query_id = reindex->data_query_id;
						perform_assert = TRUE;
						previous_assert_failure = FALSE;
					} else {
						perform_assert = FALSE;
					}

					poll_result = NULL;

					if (perform_assert) {
						switch(reindex->action) {
						case POLLER_ACTION_SNMP: /* snmp */
							/* if there is no snmp session, don't probe */
							if (host->snmp_session == NULL) {
								reindex_err = TRUE;
							}

							/* check to see if you are checking uptime */
							if (!reindex_err) {
								if ((strstr(reindex->arg1, ".1.3.6.1.2.1.1.3.0") ||
									strstr(reindex->arg1, ".1.3.6.1.6.3.10.2.1.3.0")) && strlen(sysUptime) > 0) {

									if (!(poll_result = (char *) malloc(BUFSIZE))) {
										die("ERROR: Fatal malloc error: poller.c poll_result");
									}

									poll_result[0] = '\0';

									snprintf(poll_result, BUFSIZE, "%s", sysUptime);
								} else if (strstr(reindex->arg1, ".1.3.6.1.2.1.1.3.0") ||
									strstr(reindex->arg1, ".1.3.6.1.6.3.10.2.1.3.0")) {
								     // Ensure uptime is empty to start with
								     sysUptime[0] = '\0';

									/* Pin the uptime-goes-backward calculation to a single OID for this poll.
									   Previously the legacy (centisecond) and modern (second) OIDs could each
									   supply the value on different reindex rows or different poll cycles,
									   and a mismatch between the two caused false "uptime went backward"
									   detections and constant reindexing. Prefer the modern engine OID, since
									   it offers seconds granularity, and only fall back to the legacy OID
									   when the engine OID isn't present with numeric data. */
									poll_result = snmp_get_base(host, ".1.3.6.1.6.3.10.2.1.3.0", false);

									uptime_use_engine_oid = parse_uptime(poll_result, &curr_uptime) && curr_uptime <= ULLONG_MAX / 100;

									if (uptime_use_engine_oid) {
										snprintf(sysUptime, BUFSIZE, "%llu", curr_uptime * 100);
									}

									SPINE_FREE(poll_result);

									if (is_debug_device(host->id)) {
										SPINE_LOG(("Device[%i] HT[%i] DQ[%i] Engine Uptime OID Present: %d", host->id, host_thread, reindex->data_query_id, uptime_use_engine_oid));
									} else {
										SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] Engine Uptime OID Present: %d", host->id, host_thread, reindex->data_query_id, uptime_use_engine_oid));
									}

									if (!uptime_use_engine_oid) {
										// Engine OID unavailable, fall back to the legacy sysUpTime OID
										poll_result = snmp_get(host, ".1.3.6.1.2.1.1.3.0");

										if (parse_uptime(poll_result, &curr_uptime)) {
											snprintf(sysUptime, BUFSIZE, "%llu", curr_uptime);
										}

										if (is_debug_device(host->id)) {
											SPINE_LOG(("Device[%i] HT[%i] DQ[%i] Legacy Uptime Result: %s, Is Numeric: %d", host->id, host_thread, reindex->data_query_id, poll_result, is_numeric(poll_result) ));
										} else {
											SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] Legacy Uptime Result: %s, Is Numeric: %d", host->id, host_thread, reindex->data_query_id, poll_result, is_numeric(poll_result) ));
										}

										SPINE_FREE(poll_result);
									}

									// Use the primed uptime to repopulate the poll_result
									// This ensures whichever response was valid gets used
									if (!(poll_result = (char *) malloc(BUFSIZE))) {
										die("ERROR: Fatal malloc error: poller.c poll_result");
									}
									snprintf(poll_result, BUFSIZE, "%s", sysUptime);

									if (is_debug_device(host->id)) {
										SPINE_LOG(("Device[%i] HT[%i] DQ[%i] Extended Uptime Result: %s, Is Numeric: %d", host->id, host_thread, reindex->data_query_id, poll_result, is_numeric(poll_result) ));
									} else {
										SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] Extended Uptime Result: %s, Is Numeric: %d", host->id, host_thread, reindex->data_query_id, poll_result, is_numeric(poll_result) ));
									}
								} else {
									poll_result = poll_reindex_assert(host, result, reindex_row, reindex->arg1, &assert_batch);

									/* the agent answered, so even U is the value to compare */
									assert_read = !host->ignore_host;
								}

								if (is_debug_device(host->id)) {
									SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE OID: %s, (assert: %s %s output: %s)", host->id, host_thread, reindex->data_query_id, reindex->arg1, reindex->assert_value, reindex->op, poll_result));
								} else {
									SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] RECACHE OID: %s, (assert: %s %s output: %s)", host->id, host_thread, reindex->data_query_id, reindex->arg1, reindex->assert_value, reindex->op, poll_result));
								}
							} else {
								SPINE_LOG(("WARNING: Device[%i] HT[%i] DQ[%i] Reindex Check FAILED: No SNMP Session.  If not an SNMP host, don't use Uptime Goes Backwards!", host->id, host_thread, reindex->data_query_id));
							}

							break;
						case POLLER_ACTION_SCRIPT: /* script (popen) */
							poll_result = exec_poll(host, reindex->arg1, reindex->data_query_id, "DQ");
							if (poll_result == NULL) {
								/* A missing result means the script could not be run, not that Spine is
								   out of memory. Mark this one reindex check undefined instead of killing
								   every polling thread over a single failed script. */
								SPINE_LOG(("WARNING: Device[%i] HT[%i] DQ[%i] RECACHE CMD: %s returned no result, marking undefined", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script))));
								STRDUP_OR_DIE(poll_result, "U", "poll_host recache script result");
							} else {
								command_result = trim(poll_result);
								if (command_result != poll_result) {
									memmove(poll_result, command_result, strlen(command_result) + 1);
								}
							}

							if (is_debug_device(host->id)) {
								SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE CMD: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							} else {
								SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] RECACHE CMD: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							}

							break;
						case POLLER_ACTION_PHP_SCRIPT_SERVER: /* script (php script server) */
							php_process = php_get_process();

							if (php_process >= 0) {
								poll_result = php_cmd(reindex->arg1, php_process);
							} else {
								STRDUP_OR_DIE(poll_result, "U", "unavailable PHP Script Server pool");
							}
							if (poll_result == NULL) {
								/* A missing result means the script server could not be reached, not that
								   Spine is out of memory. Mark this one reindex check undefined instead of
								   killing every polling thread over a single unavailable script server. */
								SPINE_LOG(("WARNING: Device[%i] HT[%i] DQ[%i] RECACHE SERVER: %s returned no result, marking undefined", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script))));
								STRDUP_OR_DIE(poll_result, "U", "poll_host recache php result");
							} else {
								command_result = trim(poll_result);
								if (command_result != poll_result) {
									memmove(poll_result, command_result, strlen(command_result) + 1);
								}
							}

							if (is_debug_device(host->id)) {
								SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE SERVER: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							} else {
								SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] RECACHE SERVER: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							}

							break;
						case POLLER_ACTION_SNMP_COUNT: { /* snmp; count items */
							int snmp_items;

							if (!(poll_result = (char *) malloc(BUFSIZE))) {
								die("ERROR: Fatal malloc error: poller.c poll_result");
							}
							poll_result[0] = '\0';

							snmp_items = snmp_count(host, reindex->arg1);
							if (snmp_items < 0) {
								SET_UNDEFINED(poll_result);
							} else {
								snprintf(poll_result, BUFSIZE, "%d", snmp_items);
							}

							if (is_debug_device(host->id)) {
								SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE OID COUNT: %s, output: %s", host->id, host_thread, reindex->data_query_id, reindex->arg1, poll_result));
							} else {
								SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] RECACHE OID COUNT: %s, output: %s", host->id, host_thread, reindex->data_query_id, reindex->arg1, poll_result));
							}

							break;
						}
						case POLLER_ACTION_SCRIPT_COUNT: /* script (popen); count items by counting line feeds */
							if (!(poll_result = (char *) malloc(BUFSIZE))) {
								die("ERROR: Fatal malloc error: poller.c poll_result");
							}
							poll_result[0] = '\0';

							command_result = exec_poll(host, reindex->arg1, reindex->data_query_id, "DQ");
							if (command_result == NULL || IS_UNDEFINED(command_result)) {
								SET_UNDEFINED(poll_result);
							} else {
								snprintf(poll_result, BUFSIZE, "%d", char_count(command_result, '\n'));
							}
							SPINE_FREE(command_result);

							if (is_debug_device(host->id)) {
								SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE CMD COUNT: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							} else {
								SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] RECACHE CMD COUNT: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							}

							break;
						case POLLER_ACTION_PHP_SCRIPT_SERVER_COUNT: /* script (php script server); count number of lines */
							if (!(poll_result = (char *) malloc(BUFSIZE))) {
								die("ERROR: Fatal malloc error: poller.c poll_result");
							}
							poll_result[0] = '\0';

							php_process = php_get_process();

							if (php_process < 0) {
								SET_UNDEFINED(poll_result);
							} else {
								command_result = php_cmd(reindex->arg1, php_process);
								if (command_result == NULL || IS_UNDEFINED(command_result)) {
									SET_UNDEFINED(poll_result);
								} else {
									snprintf(poll_result, BUFSIZE, "%d", char_count(command_result, '\n'));
								}
								SPINE_FREE(command_result);
							}

							if (is_debug_device(host->id)) {
								SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE SERVER COUNT: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							} else {
								SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DQ[%i] RECACHE SERVER COUNT: %s, output: %s", host->id, host_thread, reindex->data_query_id, script_log_name(reindex->arg1, script, sizeof(script)), poll_result));
							}

							break;
						default:
							SPINE_LOG(("Device[%i] HT[%i] ERROR: Unknown Assert Action!", host->id, host_thread));
						}

						if (!reindex_err) {
							if (!(query3 = (char *)malloc(LRG_BUFSIZE))) {
								die("ERROR: Fatal malloc error: poller.c reindex insert!");
							}
							query3[0] = '\0';
							queue_succeeded = TRUE;

							/* Assume ok if host is up and result wasn't obtained.  A plain
							 * SNMP assertion the agent answered is compared even when it
							 * reads U, as cmd.php does, so a missing OID queues a reindex
							 * once and the U stored below matches on later cycles. */
							if (poll_result == NULL || (!assert_read && (IS_UNDEFINED(poll_result) || STRIMATCH(poll_result, "No Such Instance")))) {
								if (is_debug_device(host->id) || set.spine_log_level == 2) {
									SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE ASSERT FAILED: '%s = %s'", host->id, host_thread, reindex->data_query_id, reindex->assert_value, poll_result != NULL ? poll_result : "U"));
								}

								assert_fail = FALSE;
							} else if ((!strcmp(reindex->op, "=")) && (strcmp(reindex->assert_value, poll_result))) {
								if (is_debug_device(host->id) || set.spine_log_level == 2) {
									SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE ASSERT FAILED: '%s = %s'", host->id, host_thread, reindex->data_query_id, reindex->assert_value, poll_result));
								} else {
									if (set.spine_log_level == 1) {
										errors++;
									}

									SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE ASSERT FAILED: '%s = %s'", host->id, host_thread, reindex->data_query_id, reindex->assert_value, poll_result));
								}

								if (host_thread == 1) {
									snprintf(query3, LRG_BUFSIZE, "REPLACE INTO poller_command (poller_id, time, action,command) values (%i, NOW(), %i, '%i:%i')", set.poller_id, POLLER_COMMAND_REINDEX, host->id, reindex->data_query_id);

									if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
										queue_succeeded = db_insert(mysqlr, REMOTE, query3);
									} else {
										queue_succeeded = db_insert(mysql, LOCAL, query3);
									}

									/* set zeros */
									memset(query3, 0, LRG_BUFSIZE);
								}

								assert_fail = TRUE;
								previous_assert_failure = TRUE;
							} else {
								/* Do not compare or persist a malformed uptime response. */
								if (!parse_uptime(poll_result, &curr_uptime)) {
									SET_UNDEFINED(poll_result);
								}
								previous_uptime = 0;
								parse_uptime(reindex->assert_value, &previous_uptime);

								/* if uptime is set to '0' don't fail out */
								if (strcmp(reindex->assert_value, "0")) {
									if (!IS_UNDEFINED(poll_result) && (!strcmp(reindex->op, "<")) && (previous_uptime > curr_uptime) &&
										(uptime_use_engine_oid || !uptime_wrapped(previous_uptime, curr_uptime, set.poller_interval))) {
										if (is_debug_device(host->id) || set.spine_log_level == 2) {
											SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE ASSERT FAILED: '%llu > %llu'", host->id, host_thread, reindex->data_query_id, previous_uptime, curr_uptime));
										} else {
											if (set.spine_log_level == 1) {
												errors++;
											}

											SPINE_LOG(("Device[%i] HT[%i] DQ[%i] RECACHE ASSERT FAILED: '%llu > %llu'", host->id, host_thread, reindex->data_query_id, previous_uptime, curr_uptime));
										}

										if (host_thread == 1) {
											snprintf(query3, LRG_BUFSIZE, "REPLACE INTO poller_command (poller_id, time, action, command) VALUES (%i, NOW(), %i, '%i:%i')", set.poller_id, POLLER_COMMAND_REINDEX, host->id, reindex->data_query_id);

											if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
												queue_succeeded = db_insert(mysqlr, REMOTE, query3);
											} else {
												queue_succeeded = db_insert(mysql, LOCAL, query3);
											}

											/* set zeros */
											memset(query3, 0, LRG_BUFSIZE);
										}

										assert_fail = TRUE;
										previous_assert_failure = TRUE;
									}
								}
							}

							/* update 'poller_reindex' with the correct information if:
							 * 1) the assert fails
							 *
							 * or
							 *
							 * 2) the OP code is < for uptime goes backward where we have to track the previous uptime
							 */
							if (!queue_succeeded) output_failed = TRUE;
							if (queue_succeeded && poll_result != NULL && (assert_read || !IS_UNDEFINED(poll_result)) &&
								(assert_fail || !strcmp(reindex->op, "<"))) {
								if (host_thread == 1) {
									db_escape(mysql, temp_poll_result, sizeof(temp_poll_result), poll_result);
									db_escape(mysql, temp_arg1, sizeof(temp_arg1), reindex->arg1);

									snprintf(query3, LRG_BUFSIZE, "UPDATE poller_reindex SET assert_value='%s' WHERE host_id='%i' AND data_query_id='%i' AND arg1='%s'", temp_poll_result, host_id, reindex->data_query_id, temp_arg1);

									if (!db_insert(mysql, LOCAL, query3)) output_failed = TRUE;

									/* set zeros */
									memset(query3, 0, LRG_BUFSIZE);
								}

								if (assert_fail &&
									(!strcmp(reindex->op, "<") || !strcmp(reindex->arg1, ".1.3.6.1.2.1.1.3.0") || !strcmp(reindex->arg1, ".1.3.6.1.6.3.10.2.1.3.0"))) {
									spike_kill = TRUE;

									if (is_debug_device(host->id) || set.spine_log_level == 2) {
										SPINE_LOG(("Device[%i] HT[%i] NOTICE: Spike Kill in Effect for '%s'", host_id, host_thread, host->hostname));
									} else {
										if (set.spine_log_level == 1) {
											errors++;
										}

										SPINE_LOG_MEDIUM(("Device[%i] HT[%i] NOTICE: Spike Kill in Effect for '%s'", host_id, host_thread, host->hostname));
									}
								}
							}

							SPINE_FREE(query3);
							SPINE_FREE(poll_result);
						}
					}
				}
			} else {
				if (is_debug_device(host->id)) {
					SPINE_LOG(("Device[%i] HT[%i] Device has no information for recache.", host->id, host_thread));
				} else {
					SPINE_LOG_HIGH(("Device[%i] HT[%i] Device has no information for recache.", host->id, host_thread));
				}
			}

			SPINE_FREE(assert_batch.oids);

			/* free the host result */
			db_free_result(result);
		} else {
			SPINE_LOG(("Device[%i] HT[%i] ERROR: RECACHE Query Returned Null Result!", host->id, host_thread));
			output_failed = TRUE;
		}

		/* close the host snmp session, we will create again momentarily */
		if (host->snmp_session != NULL) {
			snmp_host_cleanup(host->snmp_session);
			host->snmp_session = NULL;
		}
	}

	if (host_id && host_thread == 1) {
		publish_device_verdict(device_counter, host->ignore_host, spike_kill);
	}

	/* calculate the number of poller items to poll this cycle */
	num_rows = 0;
	if (set.poller_interval == 0) {
		/* get the poller items */
		if ((result = db_query(mysql, LOCAL, query1)) != 0) {
			num_rows = mysql_num_rows(result);
		} else {
			SPINE_LOG(("Device[%i] HT[%i] ERROR: Unable to Retrieve Rows due to Null Result!", host->id, host_thread));
			output_failed = TRUE;
		}
	} else {
		/* get the poller items */
		if ((result = db_query(mysql, LOCAL, query5)) != 0) {
			num_rows = mysql_num_rows(result);
		} else {
			SPINE_LOG(("Device[%i] HT[%i] ERROR: Unable to Retrieve Rows due to Null Result!", host->id, host_thread));
			output_failed = TRUE;
		}
	}

	if (num_rows > 0) {
		/* retreive each hosts polling items from poller cache and load into array */
		poller_items = (target_t *) calloc(num_rows, sizeof(target_t));
		if (poller_items == NULL) {
			SPINE_LOG(("Device[%i] HT[%i] ERROR: Unable to allocate %i polling items of %zu bytes", host_id, host_thread, num_rows, sizeof(target_t)));
			output_failed = TRUE;
			poll_failed = TRUE;
			db_free_result(result);
			goto poll_items_cleanup;
		}

		i = 0;
		while ((row = mysql_fetch_row(result))) {
			/* initialize monitored object */
			poller_items[i].target_id                = 0;
			poller_items[i].action                   = -1;
			poller_items[i].hostname[0]              = '\0';
			poller_items[i].snmp_community[0]        = '\0';
			poller_items[i].snmp_version             = 1;
			poller_items[i].snmp_username[0]         = '\0';
			poller_items[i].snmp_password[0]         = '\0';
			poller_items[i].snmp_auth_protocol[0]    = '\0';
			poller_items[i].snmp_priv_passphrase[0]  = '\0';
			poller_items[i].snmp_priv_protocol[0]    = '\0';
			poller_items[i].snmp_context[0]          = '\0';
			poller_items[i].snmp_engine_id[0]        = '\0';
			poller_items[i].snmp_port                = 161;
			poller_items[i].snmp_timeout             = 500;
			poller_items[i].rrd_name[0]              = '\0';
			poller_items[i].rrd_path[0]              = '\0';
			poller_items[i].arg1[0]                  = '\0';
			poller_items[i].arg2[0]                  = '\0';
			poller_items[i].arg3[0]                  = '\0';
			poller_items[i].local_data_id            = 0;
			poller_items[i].rrd_num                  = 0;

			if (row[0] != NULL)  poller_items[i].action = atoi(row[0]);

			if (row[1] != NULL)  snprintf(poller_items[i].hostname, sizeof(poller_items[i].hostname), "%s", row[1]);
			if (row[2] != NULL)  snprintf(poller_items[i].snmp_community, sizeof(poller_items[i].snmp_community), "%s", row[2]);

			if (row[3] != NULL)  poller_items[i].snmp_version = atoi(row[3]);

			if (row[4] != NULL)  snprintf(poller_items[i].snmp_username, sizeof(poller_items[i].snmp_username), "%s", row[4]);
			if (row[5] != NULL)  snprintf(poller_items[i].snmp_password, sizeof(poller_items[i].snmp_password), "%s", row[5]);

			if (row[6]  != NULL) snprintf(poller_items[i].rrd_name,      sizeof(poller_items[i].rrd_name),      "%s", row[6]);
			if (row[7]  != NULL) snprintf(poller_items[i].rrd_path,      sizeof(poller_items[i].rrd_path),      "%s", row[7]);
			if (row[8]  != NULL) snprintf(poller_items[i].arg1,          sizeof(poller_items[i].arg1),          "%s", row[8]);
			if (row[9]  != NULL) snprintf(poller_items[i].arg2,          sizeof(poller_items[i].arg2),          "%s", row[9]);
			if (row[10] != NULL) snprintf(poller_items[i].arg3,          sizeof(poller_items[i].arg3),          "%s", row[10]);

			if (row[11] != NULL) poller_items[i].local_data_id = atoi(row[11]);

			if (row[12] != NULL) poller_items[i].rrd_num       = atoi(row[12]);
			if (row[13] != NULL) poller_items[i].snmp_port     = atoi(row[13]);
			if (row[14] != NULL) poller_items[i].snmp_timeout  = atoi(row[14]);

			if (row[15] != NULL)  snprintf(poller_items[i].snmp_auth_protocol,
				sizeof(poller_items[i].snmp_auth_protocol), "%s", row[15]);
			if (row[16] != NULL)  snprintf(poller_items[i].snmp_priv_passphrase,
				sizeof(poller_items[i].snmp_priv_passphrase), "%s", row[16]);
			if (row[17] != NULL)  snprintf(poller_items[i].snmp_priv_protocol,
				sizeof(poller_items[i].snmp_priv_protocol), "%s", row[17]);
			if (row[18] != NULL)  snprintf(poller_items[i].snmp_context,
				sizeof(poller_items[i].snmp_context), "%s", row[18]);
			if (row[19] != NULL)  snprintf(poller_items[i].snmp_engine_id,
				sizeof(poller_items[i].snmp_engine_id), "%s", row[19]);

			SET_UNDEFINED(poller_items[i].result);

			if (poller_items[i].action == POLLER_ACTION_SNMP) {
				snmp_poller_items++;
			}

			i++;
		}

		/* free the mysql result */
		db_free_result(result);

		/* create an array for snmp oids */
		snmp_oids = (snmp_oids_t *) calloc(host->max_oids, sizeof(snmp_oids_t));
		if (snmp_oids == NULL) {
			SPINE_LOG(("Device[%i] HT[%i] ERROR: Unable to allocate %i SNMP items of %zu bytes", host_id, host_thread, host->max_oids, sizeof(snmp_oids_t)));
			output_failed = TRUE;
			poll_failed = TRUE;
			goto poll_items_cleanup;
		}

		/* log an informative message */
		if (is_debug_device(host_id)) {
			SPINE_LOG(("Device[%i] HT[%i] NOTE: There are '%i' Polling Items for this Device", host_id, host_thread, num_rows));
		} else {
			SPINE_LOG_MEDIUM(("Device[%i] HT[%i] NOTE: There are '%i' Polling Items for this Device", host_id, host_thread, num_rows));
		}

		i = 0; k = 0;
		while ((i < num_rows) && (!host->ignore_host)) {
			thread_start = get_time_as_double();

			switch(poller_items[i].action) {
			case POLLER_ACTION_SNMP: /* raw SNMP poll */
				/* initialize or reinitialize snmp as required */
				if (k == 0) {
					last_snmp_port = poller_items[i].snmp_port;
					last_snmp_version = poller_items[i].snmp_version;
					last_snmp_timeout = poller_items[i].snmp_timeout;

					STRNCOPY(last_snmp_hostname,        poller_items[i].hostname);
					STRNCOPY(last_snmp_community,       poller_items[i].snmp_community);
					STRNCOPY(last_snmp_username,        poller_items[i].snmp_username);
					STRNCOPY(last_snmp_password,        poller_items[i].snmp_password);
					STRNCOPY(last_snmp_auth_protocol,   poller_items[i].snmp_auth_protocol);
					STRNCOPY(last_snmp_priv_passphrase, poller_items[i].snmp_priv_passphrase);
					STRNCOPY(last_snmp_priv_protocol,   poller_items[i].snmp_priv_protocol);
					STRNCOPY(last_snmp_context,         poller_items[i].snmp_context);
					STRNCOPY(last_snmp_engine_id,       poller_items[i].snmp_engine_id);

					host->snmp_session = snmp_host_init(host->id, poller_items[i].hostname,
						poller_items[i].snmp_version, poller_items[i].snmp_community,
						poller_items[i].snmp_username, poller_items[i].snmp_password,
						poller_items[i].snmp_auth_protocol, poller_items[i].snmp_priv_passphrase,
						poller_items[i].snmp_priv_protocol, poller_items[i].snmp_context,
						poller_items[i].snmp_engine_id,
						poller_items[i].snmp_port, poller_items[i].snmp_timeout);

					k++;
				}

				/* catch snmp initialization issues */
				if (host->snmp_session == NULL) {
					host->ignore_host = TRUE;
					break;
				}

				/* some snmp data changed from poller item to poller item.  therefore, poll host and store data */
				if (!STRMATCH(last_snmp_hostname, poller_items[i].hostname) ||
					(last_snmp_port != poller_items[i].snmp_port) ||
					(last_snmp_timeout != poller_items[i].snmp_timeout) ||
					(last_snmp_version != poller_items[i].snmp_version) ||
					(poller_items[i].snmp_version < 3 &&
					(!STRMATCH(last_snmp_community, poller_items[i].snmp_community))) ||
					(poller_items[i].snmp_version > 2 &&
					((!STRMATCH(last_snmp_username, poller_items[i].snmp_username)) ||
					(!STRMATCH(last_snmp_password, poller_items[i].snmp_password)) ||
					(!STRMATCH(last_snmp_auth_protocol, poller_items[i].snmp_auth_protocol)) ||
					(!STRMATCH(last_snmp_priv_passphrase, poller_items[i].snmp_priv_passphrase)) ||
					(!STRMATCH(last_snmp_priv_protocol, poller_items[i].snmp_priv_protocol)) ||
					(!STRMATCH(last_snmp_context, poller_items[i].snmp_context)) ||
					(!STRMATCH(last_snmp_engine_id, poller_items[i].snmp_engine_id))))) {

					if (num_oids > 0) {
						snmp_get_multi(host, poller_items, snmp_oids, num_oids);

						for (j = 0; j < num_oids; j++) {

							normalize_poll_result(snmp_oids[j].result, sizeof(snmp_oids[j].result));
							if (host->ignore_host) {
								SPINE_LOG(("Device[%i] HT[%i] DS[%i] WARNING: SNMP timeout detected [%i ms], ignoring host '%s'", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, host->snmp_timeout, host->hostname));
								SET_UNDEFINED(snmp_oids[j].result);
							} else if (IS_UNDEFINED(snmp_oids[j].result)) {
								if (set.spine_log_level == 2) {
									SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
										host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id,
										host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
										poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
								} else if (set.spine_log_level == 1) {
									errors++;
									buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
								}

								/* continue */
							} else if ((is_numeric(snmp_oids[j].result)) || (is_multipart_output(snmp_oids[j].result))) {
								/* continue */
							} else if (is_hexadecimal(snmp_oids[j].result, TRUE)) {
								hex_result(snmp_oids[j].result, RESULTS_BUFFER, snmp_oids[j].result);
							} else if ((STRIMATCH(snmp_oids[j].result, "U")) ||
								(STRIMATCH(snmp_oids[j].result, "Nan"))) {
								if (set.spine_log_level == 2) {
									SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
										host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id,
										host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
										poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
								} else if (set.spine_log_level == 1) {
									errors++;
									buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
								}

								/* is valid output, continue */
							} else {
								/* remove double or single quotes from string */
								snprintf(temp_result, RESULTS_BUFFER, "%s", strip_alpha(trim(snmp_oids[j].result)));
								snprintf(snmp_oids[j].result , RESULTS_BUFFER, "%s", temp_result);

								/* detect erroneous non-numeric result */
								if (!validate_result(snmp_oids[j].result)) {
									if (set.spine_log_level == 2) {
										SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
											host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id,
											host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
											poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
									} else if (set.spine_log_level == 1) {
										errors++;
										buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
									}

									SET_UNDEFINED(snmp_oids[j].result);
								}
							}

							snprintf(poller_items[snmp_oids[j].array_position].result, RESULTS_BUFFER, "%s", snmp_oids[j].result);

							thread_end = get_time_as_double();

							if (is_debug_device(host_id)) {
								SPINE_LOG(("Device[%i] HT[%i] DS[%i] TT[%.2f] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, (float) ((thread_end - thread_start) * 1000), host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name, poller_items[snmp_oids[j].array_position].arg1, poller_items[snmp_oids[j].array_position].result));
							} else {
								SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DS[%i] TT[%.2f] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, (float) ((thread_end - thread_start) * 1000), host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name, poller_items[snmp_oids[j].array_position].arg1, poller_items[snmp_oids[j].array_position].result));
							}

							spike_kill_result(poller_items[snmp_oids[j].array_position].result, spike_kill);
						}

						/* reset num_snmps */
						num_oids = 0;

						/* initialize all the memory to insure we don't get issues */
						memset(snmp_oids, 0, sizeof(snmp_oids_t)*host->max_oids);
					}

					if (host->snmp_session != NULL) {
						snmp_host_cleanup(host->snmp_session);
						host->snmp_session = NULL;
					}

					host->snmp_session = snmp_host_init(host->id, poller_items[i].hostname,
						poller_items[i].snmp_version, poller_items[i].snmp_community,
						poller_items[i].snmp_username, poller_items[i].snmp_password,
						poller_items[i].snmp_auth_protocol, poller_items[i].snmp_priv_passphrase,
						poller_items[i].snmp_priv_protocol, poller_items[i].snmp_context,
						poller_items[i].snmp_engine_id,
						poller_items[i].snmp_port, poller_items[i].snmp_timeout);

					last_snmp_port    = poller_items[i].snmp_port;
					last_snmp_version = poller_items[i].snmp_version;
					last_snmp_timeout = poller_items[i].snmp_timeout;

					STRNCOPY(last_snmp_hostname,        poller_items[i].hostname);
					STRNCOPY(last_snmp_community,       poller_items[i].snmp_community);
					STRNCOPY(last_snmp_username,        poller_items[i].snmp_username);
					STRNCOPY(last_snmp_password,        poller_items[i].snmp_password);
					STRNCOPY(last_snmp_auth_protocol,   poller_items[i].snmp_auth_protocol);
					STRNCOPY(last_snmp_priv_passphrase, poller_items[i].snmp_priv_passphrase);
					STRNCOPY(last_snmp_priv_protocol,   poller_items[i].snmp_priv_protocol);
					STRNCOPY(last_snmp_context,         poller_items[i].snmp_context);
					STRNCOPY(last_snmp_engine_id,       poller_items[i].snmp_engine_id);
				}

				if (num_oids >= host->max_oids) {
					snmp_get_multi(host, poller_items, snmp_oids, num_oids);

					for (j = 0; j < num_oids; j++) {

						normalize_poll_result(snmp_oids[j].result, sizeof(snmp_oids[j].result));
						if (host->ignore_host) {
							SPINE_LOG(("Device[%i] HT[%i] DS[%i] WARNING: SNMP timeout detected [%i ms], ignoring host '%s'", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, host->snmp_timeout, host->hostname));
							SET_UNDEFINED(snmp_oids[j].result);
						} else if (IS_UNDEFINED(snmp_oids[j].result)) {
							if (set.spine_log_level == 2) {
								SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
									host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id,
									host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
									poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
							} else if (set.spine_log_level == 1) {
								errors++;
								buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
							}

							/* continue */
						} else if ((is_numeric(snmp_oids[j].result)) || (is_multipart_output(snmp_oids[j].result))) {
							/* continue */
						} else if (is_hexadecimal(snmp_oids[j].result, TRUE)) {
							hex_result(snmp_oids[j].result, RESULTS_BUFFER, snmp_oids[j].result);
						} else if ((STRIMATCH(snmp_oids[j].result, "U")) ||
							(STRIMATCH(snmp_oids[j].result, "Nan"))) {
							if (set.spine_log_level == 2) {
								SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
									host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id,
									host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
									poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
							} else if (set.spine_log_level == 1) {
								errors++;
								buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
							}

							/* is valid output, continue */
						} else {
							/* remove double or single quotes from string */
							snprintf(temp_result, RESULTS_BUFFER, "%s", strip_alpha(trim(snmp_oids[j].result)));
							snprintf(snmp_oids[j].result , RESULTS_BUFFER, "%s", temp_result);

							/* detect erroneous non-numeric result */
							if (!validate_result(snmp_oids[j].result)) {
								if (set.spine_log_level == 2) {
									SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
										host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id,
										host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
										poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
								} else if (set.spine_log_level == 1) {
									errors++;
									buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
								}

								SET_UNDEFINED(snmp_oids[j].result);
							}
						}

						snprintf(poller_items[snmp_oids[j].array_position].result, RESULTS_BUFFER, "%s", snmp_oids[j].result);

						thread_end = get_time_as_double();

						if (is_debug_device(host_id)) {
							SPINE_LOG(("Device[%i] HT[%i] DS[%i] TT[%.2f] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, (float) ((thread_end - thread_start) * 1000), host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name, poller_items[snmp_oids[j].array_position].arg1, poller_items[snmp_oids[j].array_position].result));
						} else {
							SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DS[%i] TT[%.2f] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, (float) ((thread_end - thread_start) * 1000), host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name, poller_items[snmp_oids[j].array_position].arg1, poller_items[snmp_oids[j].array_position].result));
						}

						spike_kill_result(poller_items[snmp_oids[j].array_position].result, spike_kill);
					}

					/* reset num_snmps */
					num_oids = 0;

					/* initialize all the memory to insure we don't get issues */
					memset(snmp_oids, 0, sizeof(snmp_oids_t)*host->max_oids);
				}

				snprintf(snmp_oids[num_oids].oid, sizeof(snmp_oids[num_oids].oid), "%s", poller_items[i].arg1);
				snmp_oids[num_oids].array_position = i;
				num_oids++;

				break;
			case POLLER_ACTION_SCRIPT: /* execute script file */
				poll_result = exec_poll(host, poller_items[i].arg1, poller_items[i].local_data_id, "DS");

				/* process the result */
				normalize_poll_result(poll_result, RESULTS_BUFFER);
				if (IS_UNDEFINED(poll_result)) {
					SET_UNDEFINED(poller_items[i].result);
					if (set.spine_log_level == 2) {
						SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SCRIPT: %s, output: %s",
							host_id, host_thread, poller_items[i].local_data_id,
							script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
					} else if (set.spine_log_level == 1) {
						errors++;
						buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[i].local_data_id, false);
					}
				} else if ((is_numeric(poll_result)) || (is_multipart_output(trim(poll_result)))) {
					snprintf(poller_items[i].result, RESULTS_BUFFER, "%s", poll_result);
				} else if (is_hexadecimal(poll_result, TRUE)) {
					hex_result(poller_items[i].result, RESULTS_BUFFER, poll_result);
				} else {
					/* remove double or single quotes from string */
					snprintf(temp_result, RESULTS_BUFFER, "%s", strip_alpha(trim(poll_result)));
					snprintf(poller_items[i].result , RESULTS_BUFFER, "%s", temp_result);

					/* detect erroneous result. can be non-numeric */
					if (!validate_result(poller_items[i].result)) {
						if (set.spine_log_level == 2) {
							SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SCRIPT: %s, output: %s",
								host_id, host_thread, poller_items[i].local_data_id,
								script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
						} else if (set.spine_log_level == 1) {
							errors++;
							buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[i].local_data_id, false);
						}

						SET_UNDEFINED(poller_items[i].result);
					}
				}

				SPINE_FREE(poll_result);

				thread_end = get_time_as_double();

				if (is_debug_device(host_id)) {
					SPINE_LOG(("Device[%i] HT[%i] DS[%i] TT[%.2f] SCRIPT: %s, output: %s", host_id, host_thread, poller_items[i].local_data_id, (float) ((thread_end - thread_start) * 1000), script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
				} else {
					SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DS[%i] TT[%.2f] SCRIPT: %s, output: %s", host_id, host_thread, poller_items[i].local_data_id, (float) ((thread_end - thread_start) * 1000), script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
				}

				spike_kill_result(poller_items[i].result, spike_kill);

				break;
			case POLLER_ACTION_PHP_SCRIPT_SERVER: /* execute script server */
				php_process = php_get_process();

				if (php_process >= 0) {
					poll_result = php_cmd(poller_items[i].arg1, php_process);
				} else {
					STRDUP_OR_DIE(poll_result, "U", "unavailable PHP Script Server pool");
				}

				/* process the output */
				normalize_poll_result(poll_result, RESULTS_BUFFER);
				if (IS_UNDEFINED(poll_result)) {
					SET_UNDEFINED(poller_items[i].result);
					if (set.spine_log_level == 2) {
						SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SERVER: %s, output: %s",
							host_id, host_thread, poller_items[i].local_data_id,
							script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
					} else if (set.spine_log_level == 1) {
						errors++;
						buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[i].local_data_id, false);
					}
				} else if ((is_numeric(poll_result)) || (is_multipart_output(trim(poll_result)))) {
					snprintf(poller_items[i].result, RESULTS_BUFFER, "%s", poll_result);
				} else if (is_hexadecimal(poll_result, TRUE)) {
					hex_result(poller_items[i].result, RESULTS_BUFFER, poll_result);
				} else {
					/* remove double or single quotes from string */
					snprintf(temp_result, RESULTS_BUFFER, "%s", strip_alpha(trim(poll_result)));
					snprintf(poller_items[i].result , RESULTS_BUFFER, "%s", temp_result);

					/* detect erroneous result. can be non-numeric */
					if (!validate_result(poller_items[i].result)) {
						if (set.spine_log_level == 2) {
							SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SERVER: %s, output: %s",
								host_id, host_thread, poller_items[i].local_data_id,
								script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
						} else if (set.spine_log_level == 1) {
							errors++;
							buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[i].local_data_id, false);
						}

						SET_UNDEFINED(poller_items[i].result);
					}
				}

				SPINE_FREE(poll_result);

				thread_end = get_time_as_double();

				if (is_debug_device(host_id)) {
					SPINE_LOG(("Device[%i] HT[%i] DS[%i] TT[%.2f] SS[%i] SERVER: %s, output: %s", host_id, host_thread, poller_items[i].local_data_id, (float) ((thread_end - thread_start) * 1000), php_process, script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
				} else {
					SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DS[%i] TT[%.2f] SS[%i] SERVER: %s, output: %s", host_id, host_thread, poller_items[i].local_data_id, (float) ((thread_end - thread_start) * 1000), php_process, script_log_name(poller_items[i].arg1, script, sizeof(script)), poller_items[i].result));
				}

				spike_kill_result(poller_items[i].result, spike_kill);

				break;
			default: /* unknown action, generate error */
				SPINE_LOG(("Device[%i] HT[%i] DS[%i] ERROR: Unknown Poller Action: %s", host_id, host_thread, poller_items[i].local_data_id, script_log_name(poller_items[i].arg1, script, sizeof(script))));

				break;
			}

			i++;
			rows_processed++;
		}

		/* process last multi-get request if applicable */
		if (num_oids > 0) {
			snmp_get_multi(host, poller_items, snmp_oids, num_oids);

			for (j = 0; j < num_oids; j++) {

				normalize_poll_result(snmp_oids[j].result, sizeof(snmp_oids[j].result));
				if (host->ignore_host) {
					SPINE_LOG(("Device[%i] HT[%i] DS[%i] WARNING: SNMP timeout detected [%i ms], ignoring host '%s'", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, host->snmp_timeout, host->hostname));
					SET_UNDEFINED(snmp_oids[j].result);
				} else if (IS_UNDEFINED(snmp_oids[j].result)) {
					if (set.spine_log_level == 2) {
						SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
							host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, host->snmp_version,
							host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
							poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
					} else if (set.spine_log_level == 1) {
						errors++;
						buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
					}

					/* continue */
				} else if ((is_numeric(snmp_oids[j].result)) || (is_multipart_output(snmp_oids[j].result))) {
					/* continue */
				} else if (is_hexadecimal(snmp_oids[j].result, TRUE)) {
					hex_result(snmp_oids[j].result, RESULTS_BUFFER, snmp_oids[j].result);
				} else if ((STRIMATCH(snmp_oids[j].result, "U")) ||
					(STRIMATCH(snmp_oids[j].result, "Nan"))) {
					if (set.spine_log_level == 2) {
						SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
							host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, host->snmp_version,
							host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
							poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
					} else if (set.spine_log_level == 1) {
						errors++;
						buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
					}

					/* is valid output, continue */
				} else {
					/* remove double or single quotes from string */
					snprintf(temp_result, RESULTS_BUFFER, "%s", strip_alpha(trim(snmp_oids[j].result)));
					snprintf(snmp_oids[j].result , RESULTS_BUFFER, "%s", temp_result);

					/* detect erroneous non-numeric result */
					if (!validate_result(snmp_oids[j].result)) {
						if (set.spine_log_level == 2) {
							SPINE_LOG(("WARNING: Invalid Response, Device[%i] HT[%i] DS[%i] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s",
								host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, host->snmp_version,
								host->hostname, poller_items[snmp_oids[j].array_position].rrd_name,
								poller_items[snmp_oids[j].array_position].arg1, snmp_oids[j].result));
						} else if (set.spine_log_level == 1) {
							errors++;
							buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, false);
						}

						SET_UNDEFINED(snmp_oids[j].result);
					}
				}

				snprintf(poller_items[snmp_oids[j].array_position].result, RESULTS_BUFFER, "%s", snmp_oids[j].result);

				thread_end = get_time_as_double();

				if (is_debug_device(host_id)) {
					SPINE_LOG(("Device[%i] HT[%i] DS[%i] TT[%.2f] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, (float) ((thread_end - thread_start) * 1000), host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name, poller_items[snmp_oids[j].array_position].arg1, poller_items[snmp_oids[j].array_position].result));
				} else {
					SPINE_LOG_MEDIUM(("Device[%i] HT[%i] DS[%i] TT[%.2f] SNMP: v%i: %s, dsname: %s, oid: %s, value: %s", host_id, host_thread, poller_items[snmp_oids[j].array_position].local_data_id, (float) ((thread_end - thread_start) * 1000), host->snmp_version, host->hostname, poller_items[snmp_oids[j].array_position].rrd_name, poller_items[snmp_oids[j].array_position].arg1, poller_items[snmp_oids[j].array_position].result));
				}

				spike_kill_result(poller_items[snmp_oids[j].array_position].result, spike_kill);
			}
		}

		/* room for a full buffer, one more row and the suffix */
		buf_length = MAX_MYSQL_BUF_SIZE + sizeof(result_string) + sizeof(posuffix);

		/* insert the query results into the database */
		if (!(query3 = (char *)malloc(buf_length))) {
			die("ERROR: Fatal malloc error: poller.c query3 output buffer!");
		}

		/* set zeros */
		memset(query3, 0, buf_length);

		/* append data */
		out_buffer = query_append(query3, buf_length, 0, query8, query8_len);

		if (set.boost_redirect && set.boost_enabled) {
			/* insert the query results into the database */
			if (!(query12 = (char *)malloc(buf_length))) {
				die("ERROR: Fatal malloc error: poller.c query12 boost output buffer!");
			}

			/* set zeros */
			memset(query12, 0, buf_length);

			/* append data */
			boost_buffer = query_append(query12, buf_length, 0, query11, query11_len);
		}

		int mode;
		if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
			SPINE_LOG_DEBUG(("DEBUG: Setting up writes to remote database"));
			mysqlt = mysqlr;
			mode   = REMOTE;
		} else {
			SPINE_LOG_DEBUG(("DEBUG: Setting up writes to local database"));
			mysqlt = mysql;
			mode   = LOCAL;
		}

		snprintf(posuffix, sizeof(posuffix), db_row_alias(mysqlt)
			? " AS rs ON DUPLICATE KEY UPDATE output=rs.output"
			: " ON DUPLICATE KEY UPDATE output=VALUES(output)");
		posuffix_len = strlen(posuffix);

		i = 0;
		while (i < rows_processed) {
			if (!format_poller_output_row(mysqlt, result_string, sizeof(result_string),
				poller_items[i].local_data_id,
				poller_items[i].rrd_name,
				host_time,
				poller_items[i].result)) {
				SPINE_LOG(("Device[%i] HT[%i] DS[%i] ERROR: Poller output row exceeds its buffer and was skipped", host_id, host_thread, poller_items[i].local_data_id));
				output_failed = TRUE;
				i++;
				continue;
			}

			result_length = strlen(result_string);

			/* if the next element to the buffer will overflow it, write to the database */
			if ((out_buffer + result_length) >= MAX_MYSQL_BUF_SIZE) {
				/* append the suffix */
				query_append(query3, buf_length, out_buffer, posuffix, posuffix_len);

				/* insert the record */
				if (!db_insert(mysqlt, mode, query3)) output_failed = TRUE;

				/* re-initialize the query buffer */
				memset(query3, 0, buf_length);

				out_buffer = query_append(query3, buf_length, 0, query8, query8_len);

				/* insert the record for boost */
				if (set.boost_redirect && set.boost_enabled) {
					/* append the suffix */
					query_append(query12, buf_length, boost_buffer, posuffix, posuffix_len);

					if (!db_insert(mysqlt, mode, query12)) output_failed = TRUE;

					memset(query12, 0, buf_length);

					boost_buffer = query_append(query12, buf_length, 0, query11, query11_len);
				}

				/* set binary, let the system know we are a new buffer */
				new_buffer = TRUE;
			}

			/* if this is our first pass, or we just outputted to the database, need to change the delimeter */
			if (new_buffer) {
				result_string[0] = ' ';
			} else {
				result_string[0] = ',';
			}

			out_buffer = query_append(query3, buf_length, out_buffer, result_string, result_length);

			if (set.boost_redirect && set.boost_enabled) {
				boost_buffer = query_append(query12, buf_length, boost_buffer, result_string, result_length);
			}

			new_buffer = FALSE;
			i++;
		}

		/* perform the last insert if there is data to process */
		if (out_buffer > strlen(query8)) {
			/* append the suffix */
			query_append(query3, buf_length, out_buffer, posuffix, posuffix_len);

			/* insert records into database */
			if (!db_insert(mysqlt, mode, query3)) output_failed = TRUE;

			/* insert the record for boost */
			if (set.boost_redirect && set.boost_enabled) {
				/* append the suffix */
				query_append(query12, buf_length, boost_buffer, posuffix, posuffix_len);

				if (!db_insert(mysqlt, mode, query12)) output_failed = TRUE;
			}
		}

		poll_items_cleanup:
		/* Failed allocations follow the normal completion barrier and release
		 * the same resources, without publishing output or advancing a device. */
		if (host->snmp_session != NULL) {
			snmp_host_cleanup(host->snmp_session);
			host->snmp_session = NULL;
		}

		SPINE_FREE(query3);
		if (set.boost_redirect && set.boost_enabled) {
			SPINE_FREE(query12);
		}

		SPINE_FREE(poller_items);
		SPINE_FREE(snmp_oids);
	} else {
		/* free the mysql result */
		db_free_result(result);
	}

	SPINE_FREE(host);
	SPINE_FREE(reindex);
	SPINE_FREE(ping);

	/* record the polling time for the device */
	poll_time = get_time_as_double() - poll_time;
	if (is_debug_device(host_id)) {
		SPINE_LOG(("Device[%i] HT[%i] Total Time: %0.2g Seconds", host_id, host_thread, poll_time));
	} else {
		SPINE_LOG_MEDIUM(("Device[%i] HT[%i] Total Time: %0.2g Seconds", host_id, host_thread, poll_time));
	}

	/* Only the final completed partition advances the schedule. The
	 * rrd_next_step countdown always advances, as in 1.2.31: freezing it on a
	 * persistent write error (for example a full poller_output MEMORY table)
	 * would stop polling items that are not yet due and re-poll due items
	 * every cycle. Only the completion flag depends on the output writes.
	 * A partition that could not allocate its items never polled them, so
	 * the countdown holds and those items are polled on the next cycle.
	 * Never hold the shared lock across database I/O. */
	thread_mutex_lock(LOCK_THDET);
	if (output_failed) details[device_counter]->output_failed = TRUE;
	if (poll_failed) details[device_counter]->poll_failed = TRUE;
	details[device_counter]->threads_complete++;
	last_partition = details[device_counter]->threads_complete == details[device_counter]->host_threads;
	failed = details[device_counter]->output_failed;
	poll_failed = details[device_counter]->poll_failed;
	if (failed) set.exit_code = EXIT_FAILURE;
	thread_mutex_unlock(LOCK_THDET);

	if (last_partition) {
		if (set.active_profiles != 1 && !poll_failed) {
			if (!db_insert(mysql, LOCAL, query6)) failed = TRUE;
		}

		poll_time = get_time_as_double();
		snprintf(query1, BUFSIZE, "UPDATE host SET polling_time = %.3f - %.3f WHERE id = %i", poll_time, host_time_double, host_id);
		if (!db_insert(mysql, LOCAL, query1)) failed = TRUE;
		thread_mutex_lock(LOCK_THDET);
		details[device_counter]->complete = !failed;
		if (failed) set.exit_code = EXIT_FAILURE;
		thread_mutex_unlock(LOCK_THDET);
	}

	if (local_cnn != NULL) {
		db_release_connection(LOCAL, local_cnn->id);
	} else {
		SPINE_LOG(("WARNING: Device[%i] HT[%i] Trying to close uninitialized local connection.", host_id, host_thread));
	}

	if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
		if (remote_cnn != NULL) {
			db_release_connection(REMOTE, remote_cnn->id);
		} else {
			SPINE_LOG(("WARNING: Device[%i] HT[%i] Trying to close uninitialized remote connection.", host_id, host_thread));
		}
	}

	mysql_thread_end();

	if (is_debug_device(host_id)) {
		SPINE_LOG(("DEBUG: Device[%i] HT[%i] DEBUG: HOST COMPLETE: About to Exit Device Polling Thread Function", host_id, host_thread));
	} else {
		SPINE_LOG_DEBUG(("DEBUG: Device[%i] HT[%i] DEBUG: HOST COMPLETE: About to Exit Device Polling Thread Function", host_id, host_thread));
	}

	buffer_output_errors(error_string, buf_size, buf_errors, host_id, host_thread, 0, true);

	SPINE_FREE(error_string);
	SPINE_FREE(buf_size);
	SPINE_FREE(buf_errors);

	*host_errors = errors;
}

/*! \fn void buffer_output_errors(local_data_id) {
 *  \brief buffers output errors and pushes those errors to standard
 *         output as required.
 *  \param char* buffer - pointer to the output buffer
 *  \param int device_id - the device id
 *  \param int thread id - the device thread
 *  \param int local_data_id - the local data id
 *  \param boolean flush - flush any part of buffer
 */
void buffer_output_errors(char *error_string, int *buf_size, int *buf_errors, int device_id, int thread_id, int local_data_id, bool flush) {
	int error_len;
	char tbuffer[SMALL_BUFSIZE];

	if (flush && *buf_errors > 0) {
		SPINE_LOG(("WARNING: Invalid Response(s), Errors[%i] Device[%i] Thread[%i] DS[%s]", *buf_errors, device_id, thread_id, error_string));
	} else if (!flush) {
		snprintf(tbuffer, SMALL_BUFSIZE, *buf_errors > 0 ? ", %i" : "%i", local_data_id);
		error_len = strlen(tbuffer);
		if (*buf_size + error_len >= DBL_BUFSIZE) {
			SPINE_LOG(("WARNING: Invalid Response(s), Errors[%i] Device[%i] Thread[%i] DS[%s]", *buf_errors, device_id, thread_id, error_string));
			*buf_errors  = 1;
			*buf_size = snprintf(error_string, DBL_BUFSIZE, "%i", local_data_id);
		} else {
			(*buf_errors)++;
			snprintf(error_string + *buf_size, DBL_BUFSIZE, "%s", tbuffer);
			*buf_size += error_len;
		}
	}
}

/*! \fn int is_multipart_output(char *result)
 *  \brief validates the output syntax is a valid name value pair syntax
 *  \param result the value to be checked for legality
 *
 *	This function will poll a specific host using the script pointed to by
 *  the command variable.
 *
 *  \return TRUE if the result is valid, otherwise FALSE.
 *
 */
int is_multipart_output(char *result) {
	int space_cnt = 0;
	int delim_cnt = 0;
	int i;

	/* check the easy cases first */
	if (result) {
		/* it must have delimiters */
		if ((strstr(result, ":")) || (strstr(result, "!"))) {
			if (!strstr(result, " ")) {
				return TRUE;
			} else {
				const int len = strlen(result);

				for (i=0; i<len; i++) {
					if ((result[i] == ':') || (result[i] == '!')) {
						delim_cnt = delim_cnt + 1;
					} else if (result[i] == ' ') {
						space_cnt = space_cnt + 1;
					}
				}

				if (space_cnt+1 == delim_cnt) {
					return TRUE;
				} else {
					return FALSE;
				}
			}
		}
	}

	return FALSE;
}

void get_system_information(host_t *host, MYSQL *mysql, int system)  {
	char *poll_result;
	unsigned long long ticks;

	SPINE_LOG_MEDIUM(("Device[%d] Checking for System Information Update", host->id));

	if (set.mibs || system) {
		if (is_debug_device(host->id)) {
			SPINE_LOG(("Device[%d] Updating Full System Information Table", host->id));
		} else {
			SPINE_LOG_MEDIUM(("Device[%d] Updating Full System Information Table", host->id));
		}

		SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.1.0');", host->id));
		poll_result = snmp_get(host, ".1.3.6.1.2.1.1.1.0");
		SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.1.0'); [complete]", host->id));

		if (poll_result) {
			db_escape(mysql, host->snmp_sysDescr, sizeof(host->snmp_sysDescr), poll_result);
			SPINE_FREE(poll_result);
		}

		SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.2.0');", host->id));
		poll_result = snmp_get(host, ".1.3.6.1.2.1.1.2.0");
		SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.2.0'); [complete]", host->id));

		if (poll_result) {
			db_escape(mysql, host->snmp_sysObjectID, sizeof(host->snmp_sysObjectID), poll_result);
			SPINE_FREE(poll_result);
		}

		// Get the legacy system uptime instance first
		SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.3.0');", host->id));
		poll_result = snmp_get(host, ".1.3.6.1.2.1.1.3.0");
		SPINE_LOG_DEVDBG(("DEVDGB: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.3.0'); [complete]", host->id));

		if (parse_uptime(poll_result, &ticks)) {
			host->snmp_sysUpTimeInstance = ticks;
			SPINE_FREE(poll_result);

			// Attempt to get the more modern version
			SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.6.3.10.2.1.3.0');", host->id));
			poll_result = snmp_get_base(host, ".1.3.6.1.6.3.10.2.1.3.0", false);
			SPINE_LOG_DEVDBG(("DEVDGB: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.6.3.10.2.1.3.0'); [complete]", host->id));

			if (parse_uptime(poll_result, &ticks) && ticks <= ULLONG_MAX / 100) {
				host->snmp_sysUpTimeInstance = ticks * 100;
				snprintf(poll_result, BUFSIZE, "%llu", host->snmp_sysUpTimeInstance);
			}

			SPINE_FREE(poll_result);
		}

		SPINE_FREE(poll_result);

		SPINE_LOG_DEVDBG(("DEVDBG: Device [%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.4.0');", host->id));
		poll_result = snmp_get(host, ".1.3.6.1.2.1.1.4.0");
		SPINE_LOG_DEVDBG(("DEVDBG: Device [%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.4.0'); [complete]", host->id));

		if (poll_result) {
			db_escape(mysql, host->snmp_sysContact, sizeof(host->snmp_sysContact), poll_result);
			SPINE_FREE(poll_result);
		}

		SPINE_LOG_DEVDBG(("DEVDBG: Device [%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.5.0');", host->id));
		poll_result = snmp_get(host, ".1.3.6.1.2.1.1.5.0");
		SPINE_LOG_DEVDBG(("DEVDBG: Device [%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.5.0'); [complete]", host->id));

		if (poll_result) {
			db_escape(mysql, host->snmp_sysName, sizeof(host->snmp_sysName), poll_result);
			SPINE_FREE(poll_result);
		}

		SPINE_LOG_DEVDBG(("DEVDBG: Device [%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.6.0');", host->id));
		poll_result = snmp_get(host, ".1.3.6.1.2.1.1.6.0");
		SPINE_LOG_DEVDBG(("DEVDBG: Device [%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.6.0'); [complete]", host->id));

		if (poll_result) {
			db_escape(mysql, host->snmp_sysLocation, sizeof(host->snmp_sysLocation), poll_result);
			SPINE_FREE(poll_result);
		}
	} else {
		if (is_debug_device(host->id)) {
			SPINE_LOG(("Device[%d] Updating Short System Information Table", host->id));
		} else {
			SPINE_LOG_MEDIUM(("Device[%d] Updating Short System Information Table", host->id));
		}

		// Get the legacy system uptime instance first
		SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.3.0');", host->id));
		poll_result = snmp_get(host, ".1.3.6.1.2.1.1.3.0");
		SPINE_LOG_DEVDBG(("DEVDGB: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.2.1.1.3.0'); [complete]", host->id));

		if (parse_uptime(poll_result, &ticks)) {
			host->snmp_sysUpTimeInstance = ticks;
			SPINE_FREE(poll_result);

			// Attempt to get the more modern version
			SPINE_LOG_DEVDBG(("DEVDBG: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.6.3.10.2.1.3.0');", host->id));
			poll_result = snmp_get(host, ".1.3.6.1.6.3.10.2.1.3.0");
			SPINE_LOG_DEVDBG(("DEVDGB: Device[%d] poll_result = snmp_get(host, '.1.3.6.1.6.3.10.2.1.3.0'); [complete]", host->id));

			if (parse_uptime(poll_result, &ticks) && ticks <= ULLONG_MAX / 100) {
				host->snmp_sysUpTimeInstance = ticks * 100;
				snprintf(poll_result, BUFSIZE, "%llu", host->snmp_sysUpTimeInstance);
			}

			SPINE_FREE(poll_result);
		}
	}
	SPINE_FREE(poll_result);
}

/*! \fn int validate_result(char *result)
 *  \brief validates the output from the polling action is valid
 *  \param result the value to be checked for legality
 *
 *	This function will poll a specific host using the script pointed to by
 *  the command variable.
 *
 *  \return TRUE if the result is valid, otherwise FALSE.
 *
 */
int validate_result(char *result) {
	/* check the easy cases first */
	if (result) {
		if (is_numeric(result)) {
			return TRUE;
		} else {
			if (is_multipart_output(trim(result))) {
				return TRUE;
			} else {
				return FALSE;
			}
		}
	}

	return FALSE;
}

/*! \fn char *exec_poll(host_t *current_host, char *command, int id, char *type)
 *  \brief polls a host using a script
 *  \param current_host a pointer to the current host structure
 *  \param command the command to be executed
 *  \param id either the local_data_id or the data_query_id
 *
 *	This function will poll a specific host using the script pointed to by
 *  the command variable.
 *
 *  \return a pointer to a character buffer containing the result.
 *
 */
char *exec_poll(host_t *current_host, char *command, int id, char *type) {
	int cmd_fd;
	int pid;

	int bytes_read;
	double begin_time = 0;
	double end_time = 0;
	double script_timeout;
	double remaining_usec = 0;
	struct timeval timeout;
	char *proc_command;
	char *result_string;

	/* compensate for back slashes in arguments */
	#if defined(__CYGWIN__)
	proc_command = add_slashes(command);
	#else
	proc_command = command;
	#endif

	if (!(result_string = (char *) malloc(RESULTS_BUFFER))) {
		die("ERROR: Fatal malloc error: poller.c exec_poll!");
	}

	/* set zeros */
	memset(result_string, 0, RESULTS_BUFFER);

	/* set script timeout as double */
	script_timeout = set.script_timeout;

	/* establish timeout of 25 seconds for pipe response */
	timeout.tv_sec = set.script_timeout;
	timeout.tv_usec = 0;

	/* don't run too many scripts, operating systems do not like that. */
	int retries = 0;
	int sem_err = 0;
	int needs_cleanup = 0;

	/* used for checking executable status */
	char executable[BUFSIZE];
	size_t executable_length;

	pthread_cleanup_push(child_cleanup_script, NULL);

	// use the script server timeout value, allow for 50% leeway
	while (++retries < (set.script_timeout * 15)) {
		sem_err = sem_trywait(&available_scripts);
		if (sem_err == 0) {
			break;
		} else if (sem_err == EAGAIN || sem_err == EWOULDBLOCK) {
			if (is_debug_device(current_host->id)) {
				SPINE_LOG(("DEBUG: Device[%i]: Pausing as unable to obtain a script execution lock", current_host->id));
			} else {
				SPINE_LOG_DEVDBG(("DEBUG: Device[%i]: Pausing as unable to obtain a script execution lock", current_host->id));
			}
		} else {
			if (is_debug_device(current_host->id)) {
				SPINE_LOG(("DEBUG: Device[%i]: Pausing as error %d whilst obtaining a script execution lock", current_host->id, sem_err));
			} else {
				SPINE_LOG_DEVDBG(("DEBUG: Device[%i]: Pausing as error %d whilst obtaining a script execution lock", current_host->id, sem_err));
			}
		}
		usleep(10000);
	}

	if (sem_err) {
		SPINE_LOG(("ERROR: Device[%i]: Failed to obtain a script execution lock within 30 seconds", current_host->id));
	} else {
		/* Mark for cleanup */
		needs_cleanup = 1;

		/* record start time */
		begin_time = get_time_as_double();

		/* Check only the executable token, never copy the whole argument stream. */
		executable_length = strcspn(proc_command, " \t\r\n");
		if (executable_length >= sizeof(executable)) {
			SET_UNDEFINED(result_string);
			goto script_done;
		}
		memcpy(executable, proc_command, executable_length);
		executable[executable_length] = '\0';
		if (strchr(executable, '/') == NULL) {
			if (executable_length + 9 >= sizeof(executable)) {
				SET_UNDEFINED(result_string);
				goto script_done;
			}
			memmove(executable + 9, executable, executable_length + 1);
			memcpy(executable, "/usr/bin/", 9);
		}

		SPINE_LOG_DEBUG(("The executable is '%s'", executable));

		if (access(executable, X_OK | F_OK) != -1) {
			cmd_fd = nft_popen((char *)proc_command, "r");
			if (is_debug_device(current_host->id)) {
				SPINE_LOG(("DEBUG: Device[%i] DEBUG: The NIFTY POPEN returned the following File Descriptor %i", current_host->id, cmd_fd));
			} else {
				SPINE_LOG_DEBUG(("DEBUG: Device[%i] DEBUG: The NIFTY POPEN returned the following File Descriptor %i", current_host->id, cmd_fd));
			}

			if (cmd_fd > 0) {
				retry:

				/* wait x seconds for pipe response */
				switch (wait_fd_readable(cmd_fd, &timeout)) {
					case -1:
						switch (errno) {
							case EBADF:
								SPINE_LOG(("Device[%i] ERROR: One or more of the file descriptor sets specified a file descriptor that is not a valid open file descriptor.", current_host->id));
								SET_UNDEFINED(result_string);

								break;
							case EINTR:
								#ifndef SOLAR_THREAD
								/* take a moment */
								usleep(2000);
								#endif

								/* record end time */
								end_time = get_time_as_double();

								/* re-establish new timeout value */
								timeout.tv_sec  = rint(floor(script_timeout-(end_time-begin_time)));
								remaining_usec  = set.script_timeout - timeout.tv_sec - (end_time - begin_time);

								if (remaining_usec > 0) {
									timeout.tv_usec = rint(remaining_usec * 1000000);
								} else {
									timeout.tv_usec = 0;
								}
								timeout.tv_sec = rint(floor(script_timeout-(end_time-begin_time)));
								timeout.tv_usec = rint((script_timeout-(end_time-begin_time)-timeout.tv_sec)*1000000);

								if (timeout.tv_sec + timeout.tv_usec > 0) {
									goto retry;
								} else {
									SPINE_LOG(("WARNING: A script timed out while processing EINTR's."));
									SET_UNDEFINED(result_string);
								}
								break;
							case EINVAL:
								SPINE_LOG(("Device[%i] ERROR: Possible invalid timeout specified in select() statement.", current_host->id));
								SET_UNDEFINED(result_string);

								break;
							default:
								SPINE_LOG(("Device[%i] ERROR: The script/command select() failed", current_host->id));
								SET_UNDEFINED(result_string);

								break;
						}

						break;
				case 0:
					SPINE_LOG_MEDIUM(("Device[%i] ERROR: The NIFTY POPEN timed out", current_host->id));

					pid = nft_pchild(cmd_fd);
					nft_kill_group(pid);

					SET_UNDEFINED(result_string);
					break;
				default:
					/* Read once, using full capacity to detect a truncated response. */
					bytes_read = read(cmd_fd, result_string, RESULTS_BUFFER);
					if (bytes_read > 0 && bytes_read < RESULTS_BUFFER &&
						memchr(result_string, '\0', (size_t)bytes_read) == NULL) {
						result_string[bytes_read] = '\0';
					} else {
						if (STRIMATCH(type,"DS")) {
							SPINE_LOG(("Device[%i] DS[%i] ERROR: Empty result [%s]: '%s'", current_host->id, id, current_host->hostname, executable));
						} else {
							SPINE_LOG(("Device[%i] DQ[%i] ERROR: Empty result [%s]: '%s'", current_host->id, id, current_host->hostname, executable));
						}
						SET_UNDEFINED(result_string);
					}
				}

				/* close pipe */
				nft_pclose(cmd_fd);
			} else {
				SPINE_LOG(("Device[%i] ERROR: Problem executing POPEN [%s]: '%s'", current_host->id, current_host->hostname, executable));
				SET_UNDEFINED(result_string);
			}
		} else {
			SPINE_LOG(("Device[%i] ERROR: Problem executing POPEN.  File '%s' does not exist or is not executable.", current_host->id, executable));
			SET_UNDEFINED(result_string);
		}

		script_done: ;
		#if defined(__CYGWIN__)
		SPINE_FREE(proc_command);
		#endif
	}

	/* reduce the active script count */
	pthread_cleanup_pop(needs_cleanup);

	return result_string;
}

