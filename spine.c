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
 *
 * COMMAND-LINE PARAMETERS
 *
 * -h | --help
 * -v | --version
 *
 *	Show a brief help listing, then exit.
 *
 * -C | --conf=F
 *
 *	Provide the name of the Spine configuration file, which contains
 *	the parameters for connecting to the database. In the absence of
 *	this, it looks [WHERE?]
 *
 * -f | --first=ID
 *
 *	Start polling with device <ID> (else starts at the beginning)
 *
 * -l | --last=ID
 *
 *	Stop polling after device <ID> (else ends with the last one)
 *
 * -m | --mibs
 *
 *	Collect all system mibs this pass
 *
 * -N | --mode=online|offline|recovery
 *
 *	For remote pollers, the polling mode.  The default is 'online'
 *
 * -H | --hostlist="hostid1,hostid2,hostid3,...,hostidn"
 *
 *	Override the expected first host, last host behavior with a list of hostids.
 *
 * -O | --option=setting:value
 *
 *	Override a DB-provided value from the settings table in the DB.
 *
 * -C | -conf=FILE
 *
 *	Specify the location of the Spine configuration file.
 *
 * -R | --readonly
 *
 *	This processing is readonly with respect to the database: it's
 *	meant only for developer testing.
 *
 * -S | --stdout
 *
 *	All logging goes to the standard output
 *
 * -V | --verbosity=V
 *
 * Set the debug logging verbosity to <V>. Can be 1..5 or
 *	NONE/LOW/MEDIUM/HIGH/DEBUG (case insensitive).
 *
 * The First/Last device IDs are all relative to the "hosts" table in the
 * Cacti database, and this mechanism allows us to split up the polling
 * duties across multiple "spine" instances: each one gets a subset of
 * the polling range.
 *
 * For compatibility with poller.php, we also accept the first and last
 * device IDs as standalone parameters on the command line.
*/

#include "common.h"
#include "spine.h"
#include <stdint.h>
#include <limits.h>

/* Global Variables */
int entries = 0;
int num_hosts = 0;
sem_t available_threads;
sem_t available_scripts;
double start_time;
double total_time;

config_t set;
php_t	*php_processes = 0;
char	config_paths[CONFIG_PATHS][BUFSIZE];
int     *debug_devices;

pool_t  *db_pool_local;
pool_t  *db_pool_remote;

poller_thread_t** details = NULL;

static char *getarg(char *opt, char ***pargv);
static void display_help(int only_version);
bool poller_push_data_to_main();

#ifdef HAVE_LCAP
/* This patch is adapted (copied) patch for ntpd from Jarno Huuskonen and
 * Pekka Savola that was adapted (copied) from a patch by Chris Wings to drop
 * root for xntpd.
 */
void drop_root(uid_t server_uid, gid_t server_gid) {
	cap_t caps;
	if (prctl(PR_SET_KEEPCAPS, 1)) {
		SPINE_LOG_HIGH(("prctl(PR_SET_KEEPCAPS, 1) failed"));
		exit(1);
	}

	if (setgroups(0, NULL) == -1) {
		SPINE_LOG_HIGH(("setgroups failed."));
		exit(1);
	}

	if (setegid(server_gid) == -1 || seteuid(server_uid) == -1) {
		SPINE_LOG_HIGH(("setegid/seteuid to uid=%d/gid=%d failed.", server_uid, server_gid));
		exit(1);
	}

	caps = cap_from_text("cap_net_raw=eip");
	if (caps == NULL) {
		SPINE_LOG_HIGH(("cap_from_text failed."));
		exit(1);
	}

	if (cap_set_proc(caps) == -1) {
		SPINE_LOG_HIGH(("cap_set_proc failed."));
		exit(1);
	}

	/* Try to free the memory from cap_from_text */
	cap_free( caps );

	if ( setregid(server_gid, server_gid) == -1 ||
		setreuid(server_uid, server_uid) == -1 ) {
		SPINE_LOG_HIGH(("setregid/setreuid to uid=%d/gid=%d failed.",
			server_uid, server_gid));
		exit(1);
	}

	SPINE_LOG_LOW(("running as uid(%d)/gid(%d) euid(%d)/egid(%d) with cap_net_raw=eip.",
		getuid(), getgid(), geteuid(), getegid()));
}
#endif /* HAVE_LCAP */

/*! \fn main(int argc, char *argv[])
 *  \brief The Spine program entry point
 *  \param argc The number of arguments passed to the function plus one (+1)
 *  \param argv An array of the command line arguments
 *
 *  The Spine entry point.  This function performs the following tasks.
 *  1) Processes command line input parameters
 *  2) Processes the Spine configuration file to obtain database access information
 *  3) Process runtime parameters from the settings table
 *  4) Initialize the runtime threads and mutexes for the threaded environment
 *  5) Initialize Net-SNMP, MySQL, and the PHP Script Server (if required)
 *  6) Spawns X threads in order to process hosts
 *  7) Loop until either all hosts have been processed or until the poller runtime
 *     has been exceeded
 *  8) Close database and free variables
 *  9) Log poller process statistics if required
 *  10) Exit
 *
 *  Note: Command line runtime parameters override any database settings.
 *
 *  \return 0 if SUCCESS, or -1 if FAILED
 *
 */

/* Reject invalid sizes before the stack formula can overflow. */
#if RESULTS_BUFFER < 2
#error RESULTS_BUFFER must hold a value and terminator
#endif
#if RESULTS_BUFFER > (SIZE_MAX - (2 * 180 * 1024 + 65535)) / 10
#error RESULTS_BUFFER overflows the worker stack size
#endif
#define SPINE_THREAD_STACK_SIZE \
	(((size_t) 2 * ((size_t) 180 * 1024 + 5 * (size_t) RESULTS_BUFFER) + 65535) & ~(size_t) 65535)

static int spine_thread_attr_init(pthread_attr_t *attributes) {
	size_t current = 0;
	size_t wanted = SPINE_THREAD_STACK_SIZE;
	int status;

#ifdef PTHREAD_STACK_MIN
	if (wanted < (size_t) PTHREAD_STACK_MIN) wanted = (size_t) PTHREAD_STACK_MIN;
#endif

	status = pthread_attr_init(attributes);
	if (status != 0) {
		return status;
	}

	if (pthread_attr_getstacksize(attributes, &current) == 0 && current >= wanted) {
		return 0;
	}

	status = pthread_attr_setstacksize(attributes, wanted);
	if (status != 0) {
		pthread_attr_destroy(attributes);
	}

	return status;
}


/* Accept a whole in-range decimal before sizing workers or selecting hosts. */
static bool parse_cli_int(const char *text, long minimum, long maximum, int *value) {
	char *end;
	long parsed;

	if (text[0] < '0' || text[0] > '9') return FALSE;
	errno = 0;
	parsed = strtol(text, &end, 10);
	if (errno != 0 || *end != '\0' || parsed < minimum || parsed > maximum) return FALSE;
	*value = (int)parsed;
	return TRUE;
}

static void parse_host_list(const char *input) {
	size_t used = 0;
	const char *cursor = input;
	char *end;
	unsigned long id;

	if (strlen(input) >= sizeof(set.host_id_list)) {
		die("ERROR: invalid or oversized host list");
	}
	for (;;) {
		while (isspace((unsigned char) *cursor)) cursor++;
		if (*cursor < '0' || *cursor > '9') die("ERROR: invalid or oversized host list");
		errno = 0;
		id = strtoul(cursor, &end, 10);
		if (errno == ERANGE || id > INT_MAX) die("ERROR: invalid or oversized host list");
		while (isspace((unsigned char) *end)) end++;
		if (*end != '\0' && *end != ',') die("ERROR: invalid or oversized host list");
		/* SQL receives only converted integer values and owned separators. */
		used += (size_t) snprintf(set.host_id_list + used,
			sizeof(set.host_id_list) - used, "%s%lu", used == 0 ? "" : ",", id);
		if (*end == '\0') return;
		cursor = end + 1;
	}
}

/* cmd.php polls device 0 only when 0 lies within --first and --last.
 * Without this check every concurrent process polled the device 0 items.
 * parse_host_list() leaves only decimal ids and commas in the list. */
static bool device_0_selected(void) {
	const char *cursor = set.host_id_list;

	if (cursor[0] != '\0') {
		while (cursor != NULL) {
			if (cursor[0] == '0' && (cursor[1] == ',' || cursor[1] == '\0')) {
				return TRUE;
			}

			cursor = strchr(cursor, ',');
			if (cursor != NULL) cursor++;
		}

		return FALSE;
	}

	return !HOSTID_DEFINED(set.start_host_id) || set.start_host_id == 0;
}

/* The poller_item condition for the items a device polls this cycle,
 * matching the worker item query in poller.c: the poller and, without
 * active profiles, the items that are due.  main() has already replaced a
 * zero polling interval with 300, so the worker's full-run query, and its
 * deleted column that Cacti's poller_item does not have, is never used. */
static void eligible_item_filter(char *filter, size_t size) {
	char poller_filter[64] = "";
	const char *item_filter = "";

	if (set.poller_id != 0) {
		snprintf(poller_filter, sizeof(poller_filter), " AND poller_id=%i", set.poller_id);
	}
	if (set.active_profiles != 1) {
		item_filter = " AND rrd_next_step<=0";
	}

	snprintf(filter, size, "1%s%s", poller_filter, item_filter);
}

/* A device without poller items has no row in the grouped count. */
static int parse_item_count(const char *text, int host_id) {
	char *count_end;
	unsigned long count;

	if (text == NULL) return 0;

	errno = 0;
	count = strtoul(text, &count_end, 10);
	if (errno || count_end == text || *count_end != '\0' || count > INT_MAX) {
		die("ERROR: Device[%i] poller item count exceeds supported range", host_id);
	}

	return (int) count;
}

/* Take a semaphore by the deadline, a get_time_as_double() value.
 * sem_timedwait() returns as soon as a permit is posted; where it is
 * missing, or reports an unexpected error, poll at the former 10 ms. */
static int spine_sem_wait(sem_t *sem, double deadline) {
	int sem_err;

	while (TRUE) {
#if defined(_POSIX_TIMEOUTS) && _POSIX_TIMEOUTS > 0
		struct timespec until;

		until.tv_sec  = (time_t) deadline;
		until.tv_nsec = (long) ((deadline - (double) until.tv_sec) * 1000000000.0);
		if (until.tv_nsec < 0) until.tv_nsec = 0;
		if (until.tv_nsec > 999999999L) until.tv_nsec = 999999999L;

		if (sem_timedwait(sem, &until) == 0) return 0;
#else
		if (sem_trywait(sem) == 0) return 0;
#endif
		sem_err = errno;

		if (sem_err == EINTR) continue;
		if (sem_err == ETIMEDOUT || get_time_as_double() >= deadline) return ETIMEDOUT;

		usleep(10000);
	}
}

int main(int argc, char *argv[]) {
	char *conf_file = NULL;
	double begin_time, end_time, cur_time;
	int num_rows = 0;
	int device_counter = 0;
	int valid_conf_file = FALSE;
	char querybuf[MEGA_BUFSIZE], *qp = querybuf;
	char eligible_filter[BUFSIZE];
	int host_eligible = 0;
	char *host_time = NULL;
	double host_time_double = 0;
	int items_per_thread = 0;
	int device_threads;
	sem_t thread_init_sem;
	int a_threads_value;

	start_time = get_time_as_double();
	total_time = 0;

	#ifdef HAVE_LCAP
	if (geteuid() == 0) {
		drop_root(getuid(), getgid());
	}
	#endif /* HAVE_LCAP */

	pthread_t* threads = NULL;
	poller_thread_t* poller_details = NULL;
	pthread_attr_t attr;

	int* ids = NULL;
	int mode = REMOTE;
	MYSQL mysql;
	MYSQL mysqlr;
	MYSQL_RES *result  = NULL;
	MYSQL_RES *tresult = NULL;
	MYSQL_ROW mysql_row;
	int canexit = FALSE;
	int host_id = 0;
	int i;
	int thread_status = 0;
	int total_items   = 0;
	int change_host   = TRUE;
	int current_thread;
	int threads_final = 0;
	int threads_missing = -1;
	int threads_count;

	/* we must initilize snmp in the main thread */
	struct snmp_session session;

	UNUSED_PARAMETER(argc);		/* we operate strictly with argv */

	/* install the spine signal handler */
	install_spine_signal_handler();

	/* establish php processes and initialize space */
	if (!(php_processes = (php_t*) calloc(MAX_PHP_SERVERS, sizeof(php_t)))) {
		die("ERROR: Fatal malloc error: spine.c php_processes!");
	}

	for (i = 0; i < MAX_PHP_SERVERS; i++) {
		php_processes[i].php_state    = PHP_BUSY;
		php_processes[i].php_read_fd  = -1;
		php_processes[i].php_write_fd = -1;
		php_processes[i].php_pid      = -1;
	}

	/* create the array of debug devices */
	if (!(debug_devices = calloc(100, sizeof(int)))) {
		die("ERROR: Fatal malloc error: spine.c debug_devices!");
	}

	/* initialize icmp_avail */
	set.icmp_avail = TRUE;

	/* initialize number of threads */
	set.threads = 1;
	set.threads_set = FALSE;

	/* detect and compensate for stdin/stderr ttys */
	if (!isatty(fileno(stdout))) {
		set.stdout_notty = TRUE;
	} else {
		set.stdout_notty = FALSE;
	}

	if (!isatty(fileno(stderr))) {
		set.stderr_notty = TRUE;
	} else {
		set.stderr_notty = FALSE;
	}

	/* set start time for cacti */
	begin_time = get_time_as_double();

	/* set default verbosity */
	set.log_level = POLLER_VERBOSITY_LOW;

	/* set default log separator */
	set.log_datetime_separator = GDC_DEFAULT;

	/* set default log format */
	set.log_datetime_format = GD_DEFAULT;

	/* set the default exit code */
	set.exit_code = 0;
	set.exit_size = 0;

	/* get static defaults for system */
	config_defaults();

	/*! ----------------------------------------------------------------
	 * PROCESS COMMAND LINE
	 *
	 * Run through the list of ARGV words looking for parameters we
	 * know about. Most have two flavors (-C + --conf), and many
	 * themselves take a parameter.
	 *
	 * These parameters can be structured in two ways:
	 *
	 *	--conf=FILE		both parts in one argv[] string
	 *	--conf FILE		two separate argv[] strings
	 *
	 * We set "arg" to point to "--conf", and "opt" to point to FILE.
	 * The helper routine
	 *
	 * In each loop we set "arg" to next argv[] string, then look
	 * to see if it has an equal sign. If so, we split it in half
	 * and point to the option separately.
	 *
	 * NOTE: most direction to the program is given with dash-type
	 * parameters, but we also allow standalone numeric device IDs
	 * in "first last" format: this is how poller.php calls this
	 * program.
	 */

	/* initialize some global variables */
	set.poller_id         = 1;
	set.start_host_id     = -1;
	set.end_host_id       = -1;
	set.host_id_list[0]   = '\0';
	set.php_initialized   = FALSE;
	set.logfile_processed = FALSE;
	set.parent_fork       = SPINE_PARENT;
	set.mode              = REMOTE_ONLINE;
	set.has_device_0      = FALSE;

	for (argv++; *argv; argv++) {
		char	*arg = *argv;
		char	*opt = strchr(arg, '=');	/* pick off the =VALUE part */

		if (opt) *opt++ = '\0';

		if (STRMATCH(arg, "-f") || STRMATCH(arg, "--first")) {
			if (HOSTID_DEFINED(set.start_host_id)) {
				die("ERROR: %s can only be used once", arg);
			}

			opt = getarg(opt, &argv);

			if (!parse_cli_int(opt, 0, INT_MAX, &set.start_host_id)) {
				die("ERROR: '%s=%s' is invalid first-host ID", arg, opt);
			}
		}

		else if (STRMATCH(arg, "-l") || STRIMATCH(arg, "--last")) {
			if (HOSTID_DEFINED(set.end_host_id)) {
				die("ERROR: %s can only be used once", arg);
			}

			opt = getarg(opt, &argv);

			if (!parse_cli_int(opt, 0, INT_MAX, &set.end_host_id)) {
				die("ERROR: '%s=%s' is invalid last-host ID", arg, opt);
			}
		}

		else if (STRMATCH(arg, "-p") || STRIMATCH(arg, "--poller")) {
			set.poller_id = atoi(getarg(opt, &argv));
		}

		else if (STRMATCH(arg, "-t") || STRIMATCH(arg, "--threads")) {
			opt = getarg(opt, &argv);
			if (!parse_cli_int(opt, 1, INT_MAX, &set.threads)) {
				die("ERROR: Invalid thread count");
			}
			if (set.threads > MAX_THREADS) {
				fprintf(stderr, "WARNING: Thread count exceeds maximum; using %d\n", MAX_THREADS);
				set.threads = MAX_THREADS;
			}
			set.threads_set = TRUE;
		}

		else if (STRMATCH(arg, "-P") || STRIMATCH(arg, "--pingonly")) {
			set.ping_only = TRUE;
		}

		else if (STRMATCH(arg, "-N") || STRIMATCH(arg, "--mode")) {
			/* getarg() consumes the next argv entry for "--mode offline" */
			opt = getarg(opt, &argv);

			if (STRIMATCH(opt, "online")) {
				set.mode = REMOTE_ONLINE;
			} else if (STRIMATCH(opt, "offline")) {
				set.mode = REMOTE_OFFLINE;
			} else if (STRIMATCH(opt, "recovery")) {
				set.mode = REMOTE_RECOVERY;
			} else {
				die("ERROR: invalid polling mode '%s' specified", opt);
			}
		}

		else if (STRMATCH(arg, "-H") || STRIMATCH(arg, "--hostlist")) {
			parse_host_list(getarg(opt, &argv));
		}

		else if (STRMATCH(arg, "-M") || STRMATCH(arg, "--mibs")) {
			set.mibs = 1;
		}

		else if (STRMATCH(arg, "-h") || STRMATCH(arg, "--help")) {
			display_help(FALSE);

			exit(EXIT_SUCCESS);
		}

		else if (STRMATCH(arg, "-v") || STRMATCH(arg, "--version")) {
			display_help(TRUE);

			exit(EXIT_SUCCESS);
		}

		else if (STRMATCH(arg, "-O") || STRIMATCH(arg, "--option")) {
			char *setting = getarg(opt, &argv);
			char *value   = strchr(setting, ':');

			if (value != NULL) {
				*value++ = '\0';
			} else {
				die("ERROR: -O requires setting:value");
			}

			set_option(setting, value);
		}

		else if (STRMATCH(arg, "-R") || STRMATCH(arg, "--readonly") || STRMATCH(arg, "--read-only")) {
			set.SQL_readonly = TRUE;
		}

		else if (STRMATCH(arg, "-C") || STRMATCH(arg, "--conf")) {
			conf_file = strdup(getarg(opt, &argv));
		}

		else if (STRMATCH(arg, "-S") || STRMATCH(arg, "--stdout")) {
			set_option("log_destination", "STDOUT");
		}

		else if (STRMATCH(arg, "-L") || STRMATCH(arg, "--log")) {
			set_option("log_destination", getarg(opt, &argv));
		}

		else if (STRMATCH(arg, "-V") || STRMATCH(arg, "--verbosity")) {
			set_option("log_verbosity", getarg(opt, &argv));
		}

		else if (!HOSTID_DEFINED(set.start_host_id) && all_digits(arg)) {
			if (!parse_cli_int(arg, 0, INT_MAX, &set.start_host_id)) {
				die("ERROR: Invalid host ID");
			}
		}

		else if (!HOSTID_DEFINED(set.end_host_id) && all_digits(arg)) {
			if (!parse_cli_int(arg, 0, INT_MAX, &set.end_host_id)) {
				die("ERROR: Invalid host ID");
			}
		}

		else {
			die("ERROR: %s is an unknown command-line parameter", arg);
		}
	}

	if (set.ping_only) {
		set.mibs = 0;
	}

	/* we attempt to support scripts better in cygwin */
	#if defined(__CYGWIN__)
	setenv("CYGWIN", "nodosfilewarning", 1);
	if (file_exists("./sh.exe")) {
		set.cygwinshloc = 0;
		if (set.log_level == POLLER_VERBOSITY_DEBUG) {
			printf("The Shell Command Exists in the current directory\n");
		}
	} else {
		set.cygwinshloc = 1;
		if (set.log_level == POLLER_VERBOSITY_DEBUG) {
			printf("The Shell Command Exists in the /bin directory\n");
		}
	}
	#endif

	/* we require either both the first and last hosts, or niether host */
	if ((HOSTID_DEFINED(set.start_host_id) != HOSTID_DEFINED(set.end_host_id)) &&
		(!strlen(set.host_id_list))) {
		die("ERROR: must provide both -f/-l, a hostlist (-H/--hostlist), or neither");
	}

	if (set.start_host_id > set.end_host_id) {
		die("ERROR: Invalid row spec; first host_id must be less than the second");
	}

	/* read configuration file to establish local environment */
	if (conf_file) {
		if ((read_spine_config(conf_file)) < 0) {
			die("ERROR: Could not read config file: %s", conf_file);
		} else {
			valid_conf_file = TRUE;
		}
	} else {
		if (!(conf_file = calloc(CONFIG_PATHS, LRG_BUFSIZE))) {
			die("ERROR: Fatal malloc error: spine.c conf_file!");
		}

		for (i=0; i<CONFIG_PATHS; i++) {
			snprintf(conf_file, LRG_BUFSIZE, "%s%s", config_paths[i], DEFAULT_CONF_FILE);

			if (read_spine_config(conf_file) >= 0) {
				valid_conf_file = TRUE;
				break;
			}

			if (i == CONFIG_PATHS-1) {
				snprintf(conf_file, LRG_BUFSIZE, "%s%s", config_paths[0], DEFAULT_CONF_FILE);
			}
		}
	}

	if (valid_conf_file) {
		/* read settings table from the database to further establish environment */
		read_config_options();
	} else {
		die("FATAL: Unable to read configuration file!");
	}

	/* set the poller interval for those who use less than 5 minute intervals */
	if (set.poller_interval == 0) {
		set.poller_interval = 300;
	}

	/* tokenize the debug devices */
	if (strlen(set.selective_device_debug)) {
		SPINE_LOG_DEBUG(("DEBUG: Selective Debug Devices %s", set.selective_device_debug));
		int i = 0;
		char *token = strtok(set.selective_device_debug, ",");
		/* debug_devices holds 100 ids, the last one the terminator */
		while (token && i < 99) {
			debug_devices[i]   = atoi(token);
			debug_devices[i+1] = '\0';
			token = strtok(NULL, ",");
			i++;
		}
	} else {
		debug_devices[0] = '\0';
	}

	/* initialize mysql objects for threads */
	mysql_library_init(0, NULL, NULL);

	/* connect for main loop */
	db_connect(LOCAL, &mysql);

	/* setup local connection pool for hosts */
	if (!(db_pool_local = (pool_t *) calloc(set.threads, sizeof(pool_t)))) {
		die("ERROR: Fatal malloc error: spine.c db_pool_local!");
	}

	db_create_connection_pool(LOCAL);

	if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
		db_connect(REMOTE, &mysqlr);
		mode = REMOTE;

		/* setup remote connection pool for hosts */
		if (!(db_pool_remote = (pool_t *) calloc(set.threads, sizeof(pool_t)))) {
			die("ERROR: Fatal malloc error: spine.c db_pool_remote!");
		}

		db_create_connection_pool(REMOTE);
	} else {
		mode = LOCAL;
	}


	/* check for device 0 items */
	if (device_0_selected()) {
		result = db_query(&mysql, LOCAL, "SELECT * FROM (SELECT COUNT(*) AS items FROM poller_item WHERE host_id = 0 AND poller_id = 1) AS rs WHERE rs.items > 0");
		if (mysql_num_rows(result)) {
			set.has_device_0 = TRUE;
		}
		db_free_result(result);
	}

	/* Cacti 1.2.32 adds the Stream Availability columns; older databases poll as before */
	result = db_query(&mysql, LOCAL, "SELECT COUNT(*) FROM information_schema.COLUMNS"
		" WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'host'"
		" AND COLUMN_NAME IN ('stream_availability', 'stream_state', 'stream_state_time')");
	if (result != NULL) {
		mysql_row = mysql_fetch_row(result);
		if (mysql_row != NULL && mysql_row[0] != NULL && atoi(mysql_row[0]) == 3) {
			set.has_stream_availability = TRUE;
		}
		db_free_result(result);
	}

	/* Since MySQL 5.7 the sql_mode defaults are too strict for cacti.  An
	 * online remote collector writes its poller_time row through the main
	 * server connection, so that session needs the same relaxation. */
	db_insert(&mysql, LOCAL, "SET SESSION sql_mode = (SELECT REPLACE(@@sql_mode,'NO_ZERO_DATE', ''))");
	db_insert(&mysql, LOCAL, "SET SESSION sql_mode = (SELECT REPLACE(@@sql_mode,'ONLY_FULL_GROUP_BY', ''))");

	if (mode == REMOTE) {
		db_insert(&mysqlr, REMOTE, "SET SESSION sql_mode = (SELECT REPLACE(@@sql_mode,'NO_ZERO_DATE', ''))");
		db_insert(&mysqlr, REMOTE, "SET SESSION sql_mode = (SELECT REPLACE(@@sql_mode,'ONLY_FULL_GROUP_BY', ''))");
	}

	if (set.log_level == POLLER_VERBOSITY_DEBUG) {
		SPINE_LOG_DEBUG(("DEBUG: Version %s starting", VERSION));

		if (set.poller_id > 1) {
			if (mode == REMOTE) {
				SPINE_LOG_DEBUG(("DEBUG: Sending entries to remote database in 'online' mode"));
			} else {
				SPINE_LOG_DEBUG(("DEBUG: Sending entries to local database in 'offline', or 'recovery' mode"));
			}
		}
	} else {
		if (!set.stdout_notty) {
			printf("Version %s starting\n", VERSION);

			if (set.poller_id > 1) {
				if (mode == REMOTE) {
					printf("Sending entries to remote database in 'online' mode\n");
				} else {
					printf("Sending entries to local database in 'offline', or 'recovery' mode\n");
				}
			}
		}
	}

	if (set.has_device_0) {
		SPINE_LOG_MEDIUM(("Device 0 Poller Items found.  Ensure that these entries are accurate"));
	} else {
		SPINE_LOG_MEDIUM(("No Device 0 Poller Items found."));
	}

	/* see if mysql is thread safe */
	if (mysql_thread_safe()) {
		if (set.log_level == POLLER_VERBOSITY_DEBUG) {
			SPINE_LOG(("DEBUG: MySQL is Thread Safe!"));
		}
	} else {
		SPINE_LOG(("WARNING: MySQL is NOT Thread Safe!"));
	}

	/* test for asroot permissions for ICMP */
	checkAsRoot();

	/* initialize SNMP */
	SPINE_LOG_DEBUG(("DEBUG: Initializing Net-SNMP API"));
	snmp_spine_init();

	/* initialize PHP if required */
	SPINE_LOG_DEBUG(("DEBUG: Initializing PHP Script Server(s)"));

	/* tell spine that it is parent, and set the poller id */
	set.parent_fork = SPINE_PARENT;

	/* initialize the script server */
	if (set.php_required && !set.ping_only) {
		set.php_initialized = TRUE;
		if (!php_init(PHP_INIT)) {
			SPINE_LOG(("ERROR: Unable to initialize any PHP Script Server; script-server data sources will remain undefined"));
		}
		set.php_current_server = 0;
	}

	/* obtain the list of hosts to poll.  The grouped scan that orders the
	 * devices also counts the items each one polls this cycle, so the
	 * launch loop does not query the count once per device. */
	eligible_item_filter(eligible_filter, sizeof(eligible_filter));
	qp += snprintf(qp, sizeof(querybuf) - (size_t)(qp - querybuf), "SELECT SQL_NO_CACHE id, device_threads, picount, picount/device_threads AS tppi, eligible FROM host LEFT JOIN (SELECT host_id, COUNT(*) AS picount, SUM(%s) AS eligible FROM poller_item GROUP BY host_id) AS pi ON host.id = pi.host_id", eligible_filter);
	qp += sprintf(qp, " WHERE disabled = ''");

	/* stream devices are fed by a stream receiver, never polled or pinged */
	qp += snprintf(qp, sizeof(querybuf) - (qp - querybuf), " AND availability_method != %d", AVAIL_STREAM);

	if (!strlen(set.host_id_list)) {
		qp += append_hostrange(qp, "id");	/* AND id BETWEEN a AND b */
	} else {
		qp += sprintf(qp, " AND id IN(%s)", set.host_id_list);
	}

	qp += sprintf(qp, " AND host.poller_id = %i", set.poller_id);

	qp += sprintf(qp, " ORDER BY picount DESC");

	result = db_query(&mysql, LOCAL, querybuf);

	if (set.poller_id == 1) {
		if (set.has_device_0) {
			num_rows = mysql_num_rows(result) + 1; /* pollerid 1 takes care of non host based data sources */
		} else {
			num_rows = mysql_num_rows(result); /* pollerid 1 takes care of non host based data sources */
		}
	} else {
		num_rows = mysql_num_rows(result);
	}

	if (!(threads = (pthread_t *)malloc(num_rows * sizeof(pthread_t)))) {
		die("ERROR: Fatal malloc error: spine.c threads!");
	}

	if (!(details = (poller_thread_t **)calloc(num_rows, sizeof(poller_thread_t*)))) {
		die("ERROR: Fatal malloc error: spine.c details!");
	}

	if (!(ids = (int *)malloc(num_rows * sizeof(int)))) {
		die("ERROR: Fatal malloc error: spine.c host id's!");
	}

	if (!(host_time = (char *) malloc(SMALL_BUFSIZE))) {
		die("ERROR: Fatal malloc error: util.c host_time");
	}

	memset(host_time, 0, SMALL_BUFSIZE);

	/* initialize winsock library on Windows */
	SOCK_STARTUP;

	/* mark the spine process as started */
	if (!set.ping_only) {
		snprintf(querybuf, BIG_BUFSIZE, "INSERT INTO poller_time (poller_id, pid, start_time, end_time) VALUES (%i, %i, NOW(), '0000-00-00 00:00:00')", set.poller_id, getpid());
		if (mode == REMOTE) {
			db_insert(&mysqlr, REMOTE, querybuf);
		} else {
			db_insert(&mysql, LOCAL, querybuf);
		}
	}

	/* initialize threads and mutexes */
	if (spine_thread_attr_init(&attr) != 0 ||
		pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) != 0) {
		die("ERROR: Unable to initialize polling thread attributes");
	}

	init_mutexes();

	/* initialize available_threads semaphore */
	sem_init(&available_threads, 0, set.threads);

	/* initialize available_scripts semaphore */
	sem_init(&available_scripts, 0, MAX_SIMULTANEOUS_SCRIPTS);

	/* initialize thread initialization semaphore */
	sem_init(&thread_init_sem, 0, 1);

	sem_getvalue(&available_threads, &a_threads_value);
	SPINE_LOG_HIGH(("DEBUG: Initial Value of Available Threads is %i (%i outstanding)", a_threads_value, set.threads - a_threads_value));

	/* tell fork processes that they are now active */
	set.parent_fork = SPINE_FORK;

	/* initialize the threading code */
	device_threads   = 1;
	current_thread   = 0;

	/* poller 1 always polls host 0 but only if it exists */
	if (set.poller_id == 1 && set.has_device_0 == TRUE) {
		host_id     = 0;
		change_host = FALSE;
	} else {
		change_host = TRUE;
	}

	/**
     * We must initilize the first snmp session
     * in the main thread to initilize the mib files
     * and other structures.  After which it's snmp
     * is thread safe in threads
     */
	snmp_sess_init(&session);

	/* loop through devices until done */
	while (canexit == FALSE && device_counter < num_rows) {
		if (change_host) {
			mysql_row       = mysql_fetch_row(result);
			if (mysql_row == NULL || mysql_row[0] == NULL || mysql_row[1] == NULL) {
				die("ERROR: Unable to fetch the next device row");
			}
			host_id         = atoi(mysql_row[0]);
			device_threads  = atoi(mysql_row[1]);
			host_eligible   = parse_item_count(mysql_row[4], host_id);
			current_thread  = 1;

			if (device_threads < 1) {
				device_threads = 1;
			}
		} else {
			current_thread++;
		}

		/* Determine the eligible partition once, before launching its workers.
		 * Recounts can see a different set and needlessly scan it per worker. */
		if (current_thread == 1) {
			if (set.ping_only) {
				device_threads = 1;
				items_per_thread = 0;
			} else {
				if (host_id == 0) {
					/* device 0 is not in the device list */
					eligible_item_filter(eligible_filter, sizeof(eligible_filter));
					snprintf(querybuf, BIG_BUFSIZE,
						"SELECT SQL_NO_CACHE COUNT(local_data_id) FROM poller_item WHERE host_id=0 AND %s",
						eligible_filter);
					tresult = db_query(&mysql, LOCAL, querybuf);
					mysql_row = (tresult != NULL) ? mysql_fetch_row(tresult) : NULL;
					if (mysql_row == NULL || mysql_row[0] == NULL) {
						if (tresult != NULL) db_free_result(tresult);
						die("ERROR: Device[%i] unable to determine the poller item count", host_id);
					}
					total_items = parse_item_count(mysql_row[0], host_id);
					db_free_result(tresult);
				} else {
					total_items = host_eligible;
				}
				if (total_items < device_threads) {
					device_threads = total_items > 0 ? total_items : 1;
				}
				items_per_thread = total_items / device_threads + (total_items % device_threads != 0);
			}
			sprintf(host_time, "%lu", (unsigned long)time(NULL));
			host_time_double = get_time_as_double();
		}
		change_host = (current_thread >= device_threads) ? TRUE : FALSE;

		/* populate the thread structure */
		if (!(poller_details = (poller_thread_t *)malloc(sizeof(poller_thread_t)))) {
			die("ERROR: Fatal malloc error: spine.c poller_details!");
		}

		poller_details->device_counter   = device_counter;
		poller_details->host_id          = host_id;
		poller_details->host_thread      = current_thread;
		poller_details->host_threads     = device_threads;
		poller_details->host_data_ids    = items_per_thread;

		snprintf(poller_details->host_time, 40, "%s", host_time);

		poller_details->host_time_double = host_time_double;
		poller_details->thread_init_sem  = &thread_init_sem;
		poller_details->complete         = FALSE;
		poller_details->threads_complete = 0;
		poller_details->output_failed    = FALSE;
		poller_details->poll_failed      = FALSE;
		poller_details->verdict_ready    = FALSE;
		poller_details->ignore_host      = FALSE;
		poller_details->spike_kill       = FALSE;

		thread_mutex_lock(LOCK_THDET);
		if (current_thread == 1) details[device_counter] = poller_details;
		thread_mutex_unlock(LOCK_THDET);

		/* Launching stops one second before the polling interval ends. */
		double launch_deadline = start_time + set.poller_interval - 1;
		int spine_timeout = FALSE;
		int have_permit = FALSE;

		if (spine_sem_wait(&available_threads, launch_deadline) == 0) {
			have_permit = TRUE;
		} else {
			SPINE_LOG(("ERROR: Device[%i] HT[%i] polling timed out while acquiring Available Thread Lock", host_id, current_thread));
			spine_timeout = TRUE;
			canexit = TRUE;
			/* this device and the rest are not polled */
			set.exit_code = EXIT_FAILURE;
		}

		if (!spine_timeout && spine_sem_wait(&thread_init_sem, launch_deadline) != 0) {
			SPINE_LOG(("ERROR: Device[%i] HT[%i] polling timed out while acquiring Thread Init Lock", host_id, current_thread));
			spine_timeout = TRUE;
			canexit = TRUE;
			set.exit_code = EXIT_FAILURE;
		}

		/* no worker will run to return the permit */
		if (spine_timeout && have_permit) {
			sem_post(&available_threads);
		}

		if (!spine_timeout) {
			/* child_cleanup frees every partition after the first as soon as
			 * its poll ends, which can precede the logging below. */
			int created_host_id       = poller_details->host_id;
			int created_host_thread   = poller_details->host_thread;
			int created_host_threads  = poller_details->host_threads;
			int created_host_data_ids = poller_details->host_data_ids;
			int created_complete      = poller_details->complete;

			/* create child process.  The child reads only its own
			 * poller_details copy, so no lock is handed to it. */
			thread_retry:

			thread_status = pthread_create(&threads[device_counter], &attr, child, poller_details);

			if (thread_status == 0) {
				SPINE_LOG_DEBUG(("DEBUG: Device[%i] Valid Thread to be Created (%ld)", created_host_id, (unsigned long int)threads[device_counter]));

				if (change_host) {
					device_counter++;
				}

				sem_getvalue(&available_threads, &a_threads_value);
				SPINE_LOG_HIGH(("DEBUG: Device[%i] Available Threads is %i (%i outstanding)", created_host_id, a_threads_value, set.threads - a_threads_value));

				sem_post(&thread_init_sem);

				SPINE_LOG_DEVDBG(("DEBUG: DTS: device = %d, host_id = %d, host_thread = %d,"
					" host_threads = %d, host_data_ids = %d, complete = %d",
					device_counter-1,
					created_host_id,
					created_host_thread,
					created_host_threads,
					created_host_data_ids,
					created_complete));
			} else if (thread_status == EAGAIN && get_time_as_double() < launch_deadline) {
				usleep(10000);
				goto thread_retry;
			} else if (thread_status == EAGAIN) {
				SPINE_LOG(("ERROR: Device[%i] HT[%i] polling timed out while the system could not create a thread", created_host_id, created_host_thread));
				canexit = TRUE;
			} else if (thread_status == EINVAL) {
				SPINE_LOG(("ERROR: The Thread Attribute is Not Initialized"));
			}

			/* Restore thread initialization semaphore if thread creation failed,
			 * and return the worker permit child_cleanup() would have released */
			if (thread_status) {
				sem_post(&thread_init_sem);
				sem_post(&available_threads);
				/* the device's items are not polled this cycle */
				set.exit_code = EXIT_FAILURE;

				/* the device row is consumed either way; the next device must
				 * not take over this one's details[] record */
				if (change_host) {
					device_counter++;
				}

				/* the later partitions must not wait for a first one that never ran */
				if (current_thread == 1) {
					thread_mutex_lock(LOCK_THDET);
					poller_details->ignore_host   = TRUE;
					poller_details->verdict_ready = TRUE;
					thread_mutex_unlock(LOCK_THDET);
				}
			}
		}

		/* A partition that never started has no child_cleanup() to free it,
		 * and only the first partition is reachable through details[].  A
		 * first partition skipped at the deadline started none of its device's
		 * partitions, so its record is dropped and the device is reported as
		 * not run; one whose create failed stays, as the verdict for the
		 * later partitions. */
		if ((spine_timeout || thread_status != 0) && current_thread > 1) {
			SPINE_FREE(poller_details);
		} else if (spine_timeout && current_thread == 1) {
			thread_mutex_lock(LOCK_THDET);
			details[device_counter] = NULL;
			thread_mutex_unlock(LOCK_THDET);
			SPINE_FREE(poller_details);
		}
	}

	/* wait for all threads to 'complete'.  child_cleanup_thread() posts
	 * the semaphore and then broadcasts the LOCK_THDET condition, so the
	 * wait ends when the last worker finishes instead of on the next half
	 * second.  The half second remains as the longest single wait, for the
	 * log line and the polling interval check. */
	thread_mutex_lock(LOCK_THDET);
	sem_getvalue(&available_threads, &a_threads_value);
	while (a_threads_value < set.threads) {
		struct timespec until;
		double wake;
		int waiting = set.threads - a_threads_value;

		cur_time = get_time_as_double();

		if (cur_time - begin_time > set.poller_interval) {
			thread_mutex_unlock(LOCK_THDET);
			SPINE_LOG(("ERROR: Polling timed out while waiting for %d Threads to End", waiting));
			/* Unfinished threads have not written their output. */
			set.exit_code = EXIT_FAILURE;
			thread_mutex_lock(LOCK_THDET);
			break;
		}

		wake = cur_time + 0.5;
		until.tv_sec  = (time_t) wake;
		until.tv_nsec = (long) ((wake - (double) until.tv_sec) * 1000000000.0);
		if (until.tv_nsec < 0) until.tv_nsec = 0;
		if (until.tv_nsec > 999999999L) until.tv_nsec = 999999999L;

		if (pthread_cond_timedwait(get_cond(LOCK_THDET), get_lock(LOCK_THDET), &until) == ETIMEDOUT) {
			thread_mutex_unlock(LOCK_THDET);
			SPINE_LOG_HIGH(("NOTE: Polling sleeping while waiting for %d Threads to End", waiting));
			thread_mutex_lock(LOCK_THDET);
		}

		sem_getvalue(&available_threads, &a_threads_value);
	}
	thread_mutex_unlock(LOCK_THDET);

	threads_final = set.threads - a_threads_value;

	SPINE_LOG_HIGH(("The final count of Threads is %i", threads_final));

	if (!set.ping_only) {
		thread_mutex_lock(LOCK_THDET);

		for (threads_count = 0; threads_count < num_rows; threads_count++) {
			poller_thread_t* det = details[threads_count];

			if (threads_missing == -1 && det == NULL) {
				threads_missing = threads_count;
			}

			if (det != NULL) { // && !det->complete) {
				SPINE_LOG_HIGH(("INFO: Device[%i] Thread %scomplete and %d to %d sources",
					det->host_id,
					det->complete ? "":"in",
					det->host_data_ids * (det->host_thread - 1),
					det->host_data_ids * (det->host_thread)));

				SPINE_LOG_DEVDBG(("DEBUG: DTF: device = %d, host_id = %d, host_thread = %d,"
					" host_threads = %d, host_data_ids = %d, complete = %d",
					threads_count,
					det->host_id,
					det->host_thread,
					det->host_threads,
					det->host_data_ids,
					det->complete));
			}
		}

		thread_mutex_unlock(LOCK_THDET);
	}

	if (threads_missing > -1) {
		SPINE_LOG(("WARNING: There were %d threads which did not run", num_rows - threads_missing));
	}

	/* tell Spine that it is now parent */
	set.parent_fork = SPINE_PARENT;

	/* push data back to the main server */
	if (set.poller_id > 1 && set.mode == REMOTE_ONLINE && !set.SQL_readonly) {
		if (!poller_push_data_to_main()) set.exit_code = EXIT_FAILURE;
	}

	/* update the db for |data_time| on graphs */
	if (!set.ping_only) {
		if (set.poller_id == 1) {
			db_insert(&mysql, LOCAL, "REPLACE INTO settings (name,value) VALUES ('date',NOW())");
		}

		snprintf(querybuf, BIG_BUFSIZE, "UPDATE poller_time SET end_time=NOW() WHERE poller_id=%i AND pid=%i", set.poller_id, getpid());
		if (!db_insert(mode == REMOTE ? &mysqlr : &mysql, mode, querybuf)) {
			set.exit_code = EXIT_FAILURE;
		}
	}

	/* After a polling timeout some workers are still running.  They use the
	 * connection pools, the Script Servers, SNMP, details[], debug_devices
	 * and php_processes until they finish, so none of it is torn down here;
	 * the process exit releases it. */
	if (db_pool_local && threads_final == 0) {
		db_close_connection_pool(LOCAL);
	}

	if (db_pool_remote && threads_final == 0) {
		db_close_connection_pool(REMOTE);
	}

	/* cleanup and exit program */
	pthread_attr_destroy(&attr);

	SPINE_LOG_DEBUG(("DEBUG: Thread Cleanup Complete"));

	if (nft_popen_cleanup() != 0) set.exit_code = EXIT_FAILURE;

	/* close the php script server */
	if (set.php_required && !set.ping_only && threads_final == 0) {
		php_close(PHP_INIT);
	}

	SPINE_LOG_DEBUG(("DEBUG: PHP Script Server Pipes Closed"));

	/* free malloc'd variables, except those running workers still use */
	if (threads_final == 0) {
		for (i = 0; i < num_rows; i++) {
			if (details[i] != NULL) {
				SPINE_FREE(details[i]);
			}
		}

		SPINE_FREE(details);
		SPINE_FREE(debug_devices);
		SPINE_FREE(php_processes);
	}

	SPINE_FREE(threads);
	SPINE_FREE(ids);
	SPINE_FREE(conf_file);
	SPINE_FREE(host_time);

	SPINE_LOG_DEBUG(("DEBUG: Allocated Variable Memory Freed"));

	/* close mysql */
	db_free_result(result);
	db_disconnect(&mysql);

	if (set.poller_id > 1 && set.mode == REMOTE_ONLINE) {
		db_disconnect(&mysqlr);
	}

	SPINE_LOG_DEBUG(("DEBUG: MYSQL Free & Close Completed"));

	/* close snmp */
	if (threads_final == 0) {
		snmp_spine_close();
	}

	SPINE_LOG_DEBUG(("DEBUG: Net-SNMP Close Completed"));

	/* finally add some statistics to the log and exit */
	end_time = get_time_as_double();

	if (set.log_level >= POLLER_VERBOSITY_MEDIUM) {
		SPINE_LOG(("Time: %.4f s, Threads: %i, Devices: %i", (end_time - begin_time), set.threads, num_rows));
	} else {
		/* provide output if running from command line */
		if (!set.stdout_notty) {
			fprintf(stdout, "Time: %.4f s, Threads: %i, Devices: %i\n", (end_time - begin_time), set.threads, num_rows);
		}
	}

	/* uninstall the spine signal handler */
	uninstall_spine_signal_handler();

	/* clueanup winsock library on Windows */
	SOCK_CLEANUP;

	/* poller.c records a failed output write in set.exit_code. 1.2.31 exited
	 * zero after a completed run, and wrappers may treat any other status as
	 * a crash, so a non-zero status is opt-in. */
	exit(set.strict_mode && set.exit_code != 0 ? EXIT_FAILURE : EXIT_SUCCESS);
}

/*! \fn static void display_help()
 *  \brief Display Spine usage information to the caller.
 *
 *	Display the help listing: the first line is created at runtime with
 *	the version information, and the rest is strictly static text which
 *	is dumped literally.
 *
 */
static void display_help(int only_version) {
	static const char *const *p;
	static const char * const helptext[] = {
		"Usage: spine [options] [[firstid lastid] || [-H/--hostlist='hostid1,hostid2,...,hostidn']]",
		"",
		"Options:",
		"  -h/--help          Show this brief help listing",
		"  -f/--first=X       Start polling with host id X",
		"  -l/--last=X        End polling with host id X",
		"  -H/--hostlist=X    Poll the list of host ids, separated by comma's",
		"  -p/--poller=X      Set the poller id to X",
		"  -t/--threads=X     Override the database threads setting.",
		"  -C/--conf=F        Read spine configuration from file F",
		"  -O/--option=S:V    Override DB settings 'set' with value 'V'",
		"  -M/--mibs          Refresh the device System Mib data",
		"  -N/--mode=online   For remote pollers, the operating mode.",
		"                     Options include: online, offline, recovery.",
		"                     The default is 'online'.",
		"  -R/--readonly      Spine will not write output to the DB",
		"  -S/--stdout        Logging is performed to standard output",
		"  -P/--pingonly      Ping device and update device status only",
		"  -V/--verbosity=V   Set logging verbosity to <V>",
		"",
		"Either both of --first/--last must be provided, a valid hostlist must be provided.",
        "In their absence, all hosts are processed.",
		"",
		"Without the --conf parameter, spine searches for its spine.conf",
		"file in the usual places.",
		"",
		"Verbosity is one of NONE/LOW/MEDIUM/HIGH/DEBUG or 1..5",
		"",
		"Runtime options are read from the 'settings' table in the Cacti",
		"database, but they can be overridden with the --option=S:V",
		"parameter.",
		"",
		"Spine is distributed under the Terms of the GNU Lesser",
		"General Public License Version 2.1. (http://www.gnu.org/licenses/lgpl.txt)",
		"For more information, see http://www.cacti.net",

		0 /* ENDMARKER */
	};

	printf("SPINE %s  Copyright 2004-2024 by The Cacti Group\n", VERSION);

	if (only_version == FALSE) {
		printf("\n");
		for (p = helptext; *p; p++) {
			puts(*p);	/* automatically adds a newline */
		}
	}
}

/*! \fn static char *getarg(char *opt, char ***pargv)
 *  \brief A function to parse calling parameters
 *
 *	This is a helper for the main arg-processing loop: we work with
 *	options which are either of the form "-X=FOO" or "-X FOO"; we
 *	want an easy way to handle either one.
 *
 *	The idea is that if the parameter has an = sign, we use the rest
 *	of that same argv[X] string, otherwise we have to get the *next*
 *	argv[X] string. But it's an error if an option-requiring param
 *	is at the end of the list with no argument to follow.
 *
 *	The option name could be of the form "-C" or "--conf", but we
 *	grab it from the existing argv[] so we can report it well.
 *
 * \return character pointer to the argument
 *
 */
static char *getarg(char *opt, char ***pargv) {
	const char *const optname = **pargv;

	/* option already set? */
	if (opt) return opt;

	/* advance to next argv[] and try that one */
	if ((opt = *++(*pargv)) != 0) return opt;

	die("ERROR: option %s requires a parameter", optname);
}
