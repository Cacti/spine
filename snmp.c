/*
 ex: set tabstop=4 shiftwidth=4 autoindent:
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2024 The Cacti Group                                 |
 |                                                                         |
 | This program is free software; you can redistribute it and/or           |
 | modify it under the terms of the GNU Lesser General Public              |
 | License as published by the Free Software Foundation; either            |
 | version 2.1 of the License, or (at your option) any later version. 	   |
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

/* resolve problems in debian */
#ifndef NETSNMP_DS_LIB_DONT_PERSIST_STATE
 #define NETSNMP_DS_LIB_DONT_PERSIST_STATE 32
#endif

#define OIDSIZE(p) (sizeof(p)/sizeof(oid))

/*! \fn void snmp_spine_init()
 *  \brief wrapper function for init_snmp
 *
 *	Initializes snmp for the given application ID
 *
 */
void snmp_spine_init(void) {

/* Only do numeric output */
#ifdef NETSNMP_DS_LIB_PRINT_NUMERIC_ENUM
	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_PRINT_NUMERIC_ENUM, 1);
#endif

/* Prevent update of the snmpapp.conf file */
#ifdef NETSNMP_DS_LIB_DONT_PERSIST_STATE
	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
#endif

/* Prevent update of the snmpapp.conf file */
#ifdef NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD
	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD, 1);
#endif

#ifdef NETSNMP_DS_LIB_DONT_PRINT_UNITS
	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_PRINT_UNITS, 1);
#endif

setenv("MIBS", "", 1);
netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_QUICK_PRINT, 1);
netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_QUICKE_PRINT, 1);
netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_PRINT_BARE_VALUE, 1);
netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_NUMERIC_TIMETICKS, 1);

/* don't check the range of the OID */
netsnmp_ds_toggle_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_CHECK_RANGE);

#if defined(VERIFY_PACKAGE_VERSION) && defined(PACKAGE_VERSION)
	/* check that the headers we compiled with match the library we linked with */
	SPINE_LOG_DEBUG(("DEBUG: SNMP Header Version is %s", PACKAGE_VERSION));
	SPINE_LOG_DEBUG(("DEBUG: SNMP Library Version is %s", netsnmp_get_version()));

	if (STRMATCH(PACKAGE_VERSION,netsnmp_get_version())) {
		init_snmp("spine");
	} else {
		/* report the error and quit spine */
		die("ERROR: SNMP Library Version Mismatch (%s vs %s)",PACKAGE_VERSION,netsnmp_get_version());
	}
#else
	SPINE_LOG_DEBUG(("DEBUG: Issues with SNMP Header Version information, assuming old version of Net-SNMP."));
	init_snmp("spine");
#endif
}

/*! \fn void snmp_spine_close()
 *  \brief wrapper function for the snmp_shutdown function
 *
 *	Closes the snmp api for the given application ID
 *
 */
void snmp_spine_close(void) {
	snmp_shutdown("spine");
}

typedef struct {
	int host_id;
	char *hostname;
	int snmp_version;
	char *snmp_community;
	char *snmp_username;
	const char *snmp_password;
	char *snmp_auth_protocol;
	const char *snmp_priv_passphrase;
	char *snmp_priv_protocol;
	char *snmp_context;
	char *snmp_engine_id;
	int snmp_port;
	int snmp_timeout;
} maintenance_snmp_options_t;

static int spine_snmpv3_protocol_is_set(const char *value) {
	if (value == NULL) {
		return FALSE;
	}

	if (value[0] == '\0') {
		return FALSE;
	}

	if (strcmp(value, "[None]") == 0) {
		return FALSE;
	}

	return TRUE;
}

/*! \fn int spine_snmpv3_passphrase_is_set(const char *value)
 *  \brief Whether a Cacti-supplied SNMPv3 passphrase is nonempty.
 *
 *  Unlike protocol fields, passphrases do not use the "[None]" sentinel. That
 *  text is therefore a valid (if weak) passphrase and must not be discarded.
 */
static int spine_snmpv3_passphrase_is_set(const char *value) {
	return value != NULL && value[0] != '\0';
}

/*! \fn int spine_snmpv3_security_level(...)
 *  \brief Pick the SNMPv3 security level from the values Cacti stores.
 *
 *  Authentication needs both a protocol and a password; privacy additionally
 *  needs a privacy protocol and passphrase, and is only meaningful on top of
 *  authentication. The session builder separately refuses half-configured
 *  credential pairs before using this computed level.
 *
 *  \return SNMP_SEC_LEVEL_NOAUTH, SNMP_SEC_LEVEL_AUTHNOPRIV or
 *          SNMP_SEC_LEVEL_AUTHPRIV
 */
static int spine_snmpv3_security_level(const char *auth_protocol, const char *auth_password,
	const char *priv_protocol, const char *priv_passphrase) {
	int authenticates;
	int encrypts;

	authenticates = spine_snmpv3_protocol_is_set(auth_protocol) &&
		spine_snmpv3_passphrase_is_set(auth_password);

	encrypts = authenticates &&
		spine_snmpv3_protocol_is_set(priv_protocol) &&
		spine_snmpv3_passphrase_is_set(priv_passphrase);

	if (encrypts) {
		return SNMP_SEC_LEVEL_AUTHPRIV;
	}

	if (authenticates) {
		return SNMP_SEC_LEVEL_AUTHNOPRIV;
	}

	return SNMP_SEC_LEVEL_NOAUTH;
}


static void spine_clear_sensitive(void *buffer, size_t length) {
	volatile unsigned char *bytes = buffer;
	while (length > 0) { *bytes++ = 0; length--; }
}

static bool snmp_set_security_keys(struct snmp_session *session, int host_id,
	const char *auth_password, const char *priv_password) {
	char *Apsz = NULL;
	char *Xpsz = NULL;
	// Auth Protocol Setup

	Apsz = strdup(auth_password);
	if (Apsz == NULL) die("ERROR: Fatal malloc error: SNMP authentication passphrase");

	// Privacy Protocol Setup

	Xpsz = strdup(priv_password);
	if (Xpsz == NULL) {
		spine_clear_sensitive(Apsz, strlen(Apsz));
		free(Apsz);
		die("ERROR: Fatal malloc error: SNMP privacy passphrase");
	}

	session->securityAuthKeyLen = USM_AUTH_KU_LEN;
	if (session->securityAuthProto == NULL) {
		/*
		 * get .conf set default
		 */
		const oid *def = get_default_authtype(&session->securityAuthProtoLen);
		session->securityAuthProto = snmp_duplicate_objid(def, session->securityAuthProtoLen);
	}

	if (session->securityAuthProto == NULL) {
		session->securityAuthProto = snmp_duplicate_objid(SNMP_DEFAULT_AUTH_PROTO, SNMP_DEFAULT_AUTH_PROTOLEN);
		session->securityAuthProtoLen = SNMP_DEFAULT_AUTH_PROTOLEN;
	}

	if (generate_Ku(session->securityAuthProto,
			(u_int) session->securityAuthProtoLen,
			(u_char *) Apsz, strlen(Apsz),
			session->securityAuthKey,
			&session->securityAuthKeyLen) != SNMPERR_SUCCESS) {
		SPINE_LOG(("SNMP: Device[%i] Error generating SNMPv3 Ku from authentication passphrase.", host_id));
		if (Apsz != NULL) spine_clear_sensitive(Apsz, strlen(Apsz));
		free(Apsz);
		spine_clear_sensitive(Xpsz, strlen(Xpsz));
		free(Xpsz);
		return FALSE;
	}

	if (Apsz != NULL) spine_clear_sensitive(Apsz, strlen(Apsz));
	free(Apsz);
	Apsz = NULL;
	if (session->securityLevel == SNMP_SEC_LEVEL_AUTHNOPRIV) {
		spine_clear_sensitive(Xpsz, strlen(Xpsz));
		free(Xpsz);
		return TRUE;
	}

	session->securityPrivKeyLen = USM_PRIV_KU_LEN;
	if (session->securityPrivProto == NULL) {
		/*
		 * get .conf set default
		 */
		const oid *def = get_default_privtype(&session->securityPrivProtoLen);
		session->securityPrivProto =
			snmp_duplicate_objid(def, session->securityPrivProtoLen);
	}

	if (session->securityPrivProto == NULL) {
#ifdef HAVE_USM_DES_PRIV_PROTOCOL
		session->securityPrivProto = snmp_duplicate_objid(SNMP_DEFAULT_PRIV_PROTO, SNMP_DEFAULT_PRIV_PROTOLEN);
		session->securityPrivProtoLen = SNMP_DEFAULT_PRIV_PROTOLEN;
#else
		/* The header's default macro expands to usmDESPrivProtocol, but some
		 * distributions (e.g. Fedora) ship a net-snmp-config.h that advertises it
		 * without libnetsnmp actually exporting the symbol, which fails to link.
		 * Fall back to AES, which configure confirmed libnetsnmp provides. */
		session->securityPrivProto = snmp_duplicate_objid(usmAESPrivProtocol, OID_LENGTH(usmAESPrivProtocol));
		session->securityPrivProtoLen = OID_LENGTH(usmAESPrivProtocol);
#endif
	}

	if (generate_Ku(session->securityAuthProto,
			(u_int) session->securityAuthProtoLen,
			(u_char *) Xpsz, strlen(Xpsz),
			session->securityPrivKey,
			&session->securityPrivKeyLen) != SNMPERR_SUCCESS) {
		SPINE_LOG(("SNMP: Device[%i] Error generating SNMPv3 Ku from privacy pass phrase.", host_id));
		if (Apsz != NULL) spine_clear_sensitive(Apsz, strlen(Apsz));
		free(Apsz);
		spine_clear_sensitive(Xpsz, strlen(Xpsz));
		free(Xpsz);
		return FALSE;
	}

	spine_clear_sensitive(Xpsz, strlen(Xpsz));
	free(Xpsz);
	Xpsz = NULL;
	return TRUE;
}

static void snmp_host_init_release(struct snmp_session *session, char *auth, char *priv) {
	if (auth != NULL) spine_clear_sensitive(auth, strlen(auth));
	if (priv != NULL) spine_clear_sensitive(priv, strlen(priv));
	free(auth);
	free(priv);
#if SNMP_LOCALNAME == 1
	free(session->localname);
#endif
	free(session->securityAuthProto);
	free(session->securityPrivProto);
	spine_clear_sensitive(session->securityAuthKey, sizeof(session->securityAuthKey));
	spine_clear_sensitive(session->securityPrivKey, sizeof(session->securityPrivKey));
}

static bool snmp_install_auth_protocol(struct snmp_session *session, const maintenance_snmp_options_t *options) {
	int auth_type;
	const oid *auth_proto;

	/* A protocol that is set but unrecognised is a configuration error at any
	 * security level; validating only on the authenticated path would let a
	 * typo through as noAuthNoPriv. Install it whenever it is configured so a
	 * device never falls back to the library default. */
	auth_type = usm_lookup_auth_type(options->snmp_auth_protocol);
	if (auth_type <= 0) {
		SPINE_LOG(("SNMP: Device[%i] Error auth protocol %s is invalid.", options->host_id, options->snmp_auth_protocol));
		return FALSE;
	}

	auth_proto = sc_get_auth_oid(auth_type, &session->securityAuthProtoLen);
	free(session->securityAuthProto);
	session->securityAuthProto = auth_proto == NULL ? NULL : snmp_duplicate_objid(auth_proto, session->securityAuthProtoLen);
	if (session->securityAuthProto == NULL) {
		SPINE_LOG(("SNMP: Device[%i] Error installing auth protocol %s.", options->host_id, options->snmp_auth_protocol));
		return FALSE;
	}
	return TRUE;
}

static bool snmp_set_security_protocols(struct snmp_session *session, const maintenance_snmp_options_t *options) {
	int security_level;
	int priv_type;
	const oid *priv_proto;

	/* Cacti stores "[None]" when no protocol is selected. Match cmd.php's
	 * effective-level rules for incomplete pairs, but report the downgrade
	 * explicitly so an operator does not mistake it for auth or privacy. */
	security_level = spine_snmpv3_security_level(options->snmp_auth_protocol, options->snmp_password,
		options->snmp_priv_protocol, options->snmp_priv_passphrase);

	/* Refusals precede downgrade warnings so the log never promises that a
	 * device will be polled when this function is about to reject it. */
	if (spine_snmpv3_passphrase_is_set(options->snmp_password) && options->snmp_auth_protocol[0] == '\0') {
		SPINE_LOG(("SNMP: Device[%i] Error authentication password is set but the authentication protocol is empty.", options->host_id));
		return FALSE;
	}

	if (spine_snmpv3_passphrase_is_set(options->snmp_priv_passphrase) && options->snmp_priv_protocol[0] == '\0') {
		SPINE_LOG(("SNMP: Device[%i] Error privacy passphrase is set but the privacy protocol is empty.", options->host_id));
		return FALSE;
	}

	/* Complete privacy credentials with no usable authentication cannot be
	 * honoured by USM. */
	if (security_level == SNMP_SEC_LEVEL_NOAUTH &&
		spine_snmpv3_protocol_is_set(options->snmp_priv_protocol) &&
		spine_snmpv3_passphrase_is_set(options->snmp_priv_passphrase)) {
		SPINE_LOG(("SNMP: Device[%i] Error privacy passphrase is configured but authentication is unavailable; set an auth protocol and password, or clear the privacy passphrase.", options->host_id));
		return FALSE;
	}

	if (spine_snmpv3_protocol_is_set(options->snmp_auth_protocol) !=
		spine_snmpv3_passphrase_is_set(options->snmp_password)) {
		SPINE_LOG_LOW(("SNMP: Device[%i] WARNING incomplete authentication settings; Cacti's effective security level is noAuthNoPriv.", options->host_id));
	}

	if (spine_snmpv3_protocol_is_set(options->snmp_priv_protocol) !=
		spine_snmpv3_passphrase_is_set(options->snmp_priv_passphrase)) {
		SPINE_LOG_LOW(("SNMP: Device[%i] WARNING incomplete privacy settings; Cacti's effective security level does not include encryption.", options->host_id));
	}

	if (spine_snmpv3_protocol_is_set(options->snmp_auth_protocol) && !snmp_install_auth_protocol(session, options)) {
		return FALSE;
	}

	session->securityLevel = security_level;

	/* Privacy follows the computed level, which requires authentication
	 * before encryption. */
	if (security_level != SNMP_SEC_LEVEL_AUTHPRIV) {
		session->securityPrivProto = snmp_duplicate_objid(usmNoPrivProtocol, OID_LENGTH(usmNoPrivProtocol));
		session->securityPrivProtoLen = OID_LENGTH(usmNoPrivProtocol);
		session->securityPrivKeyLen = 0;
		if (session->securityPrivProto == NULL) {
			session->securityPrivProtoLen = 0;
			SPINE_LOG(("SNMP: Device[%i] Error installing the no-privacy protocol.", options->host_id));
			return FALSE;
		}

		/* authNoPriv needs its authentication key derived here too. */
		if (security_level == SNMP_SEC_LEVEL_AUTHNOPRIV) {
			return snmp_set_security_keys(session, options->host_id, options->snmp_password, options->snmp_priv_passphrase);
		}
		return TRUE;
	}

	priv_type = usm_lookup_priv_type(options->snmp_priv_protocol);
	if (priv_type < 0) {
		SPINE_LOG(("SNMP: Device[%i] Error privacy protocol %s is invalid.", options->host_id, options->snmp_priv_protocol));
		return FALSE;
	}

	priv_proto = sc_get_priv_oid(priv_type, &session->securityPrivProtoLen);
	free(session->securityPrivProto);
	session->securityPrivProto = priv_proto == NULL ? NULL : snmp_duplicate_objid(priv_proto, session->securityPrivProtoLen);
	if (session->securityPrivProto == NULL) {
		SPINE_LOG(("SNMP: Device[%i] Error installing privacy protocol %s.", options->host_id, options->snmp_priv_protocol));
		return FALSE;
	}

	return snmp_set_security_keys(session, options->host_id, options->snmp_password, options->snmp_priv_passphrase);
}


/* Session construction body; the caller holds LOCK_SNMP. */
static void *snmp_host_init_unlocked(int host_id, char *hostname, int snmp_version, char *snmp_community,
	char *snmp_username, char *snmp_password, char *snmp_auth_protocol,
	char *snmp_priv_passphrase, char *snmp_priv_protocol,
	char *snmp_context, char *snmp_engine_id, int snmp_port, int snmp_timeout) {

	void   *sessp = NULL;
	struct snmp_session session;
	char   hostnameport[BUFSIZE];

	char   *Apsz = NULL;
	char   *Xpsz = NULL;
	char   *Cpsz = NULL;


	maintenance_snmp_options_t options = {
		.host_id = host_id, .hostname = hostname, .snmp_version = snmp_version,
		.snmp_community = snmp_community, .snmp_username = snmp_username,
		.snmp_password = snmp_password, .snmp_auth_protocol = snmp_auth_protocol,
		.snmp_priv_passphrase = snmp_priv_passphrase, .snmp_priv_protocol = snmp_priv_protocol,
		.snmp_context = snmp_context, .snmp_engine_id = snmp_engine_id,
		.snmp_port = snmp_port, .snmp_timeout = snmp_timeout
	};

	if (snmp_timeout <= 0) return NULL;
#if LONG_MAX / 1000L < INT_MAX
	if (snmp_timeout > LONG_MAX / 1000L) return NULL;
#endif

	/* initialize SNMP */
	snmp_sess_init(&session);

	/* Bind to snmp_clientaddr if specified */
	size_t len = strlen(set.snmp_clientaddr);
	if (len > 0 && len <= SMALL_BUFSIZE) {
		#if SNMP_LOCALNAME == 1
		session.localname = strdup(set.snmp_clientaddr);
		#endif
	}

	/* Prevent update of the snmpapp.conf file */
	#ifdef NETSNMP_DS_LIB_DONT_PERSIST_STATE
		netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
	#endif

	/* Prevent update of the snmpapp.conf file */
	#ifdef NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD
		netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DISABLE_PERSISTENT_LOAD, 1);
	#endif

	#ifdef NETSNMP_DS_LIB_DONT_PRINT_UNITS
		netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_PRINT_UNITS, 1);
	#endif

	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_QUICK_PRINT, 1);
	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_QUICKE_PRINT, 1);
	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_PRINT_BARE_VALUE, 1);
	netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_NUMERIC_TIMETICKS, 1);

	session.securityEngineID    = 0;
	session.securityEngineIDLen = 0;

	session.securityName    = 0;
	session.securityNameLen = 0;

	session.contextEngineID    = 0;
	session.contextEngineIDLen = 0;

	session.contextName    = 0;
	session.contextNameLen = 0;

	session.contextEngineID    = 0;
	session.contextEngineIDLen = 0;

	/* verify snmp version is accurate */
	if (snmp_version == 2) {
		session.version       = SNMP_VERSION_2c;
		session.securityModel = SNMP_SEC_MODEL_SNMPv2c;
	} else if (snmp_version == 1) {
		session.version       = SNMP_VERSION_1;
		session.securityModel = SNMP_SEC_MODEL_SNMPv1;
	} else if (snmp_version == 3) {
		session.version       = SNMP_VERSION_3;
		session.securityModel = USM_SEC_MODEL_NUMBER;
	} else {
		SPINE_LOG(("Device[%i] ERROR: SNMP Version Error for Device '%s'", host_id, hostname));
		snmp_host_init_release(&session, Apsz, Xpsz);
		return 0;
	}

	snprintf(hostnameport, BUFSIZE, "%s:%i", hostname, snmp_port);
	session.peername    = hostnameport;
	session.retries     = set.snmp_retries;
	session.timeout     = ((long)snmp_timeout * 1000L); /* net-snmp likes microseconds */

	SPINE_LOG_HIGH(("Device[%i] INFO: SNMP Device '%s' has a timeout of %ld (%d), with %d retries", host_id, hostnameport, session.timeout, snmp_timeout, session.retries));

	if ((snmp_version == 2) || (snmp_version == 1)) {
		session.community     = (unsigned char*) snmp_community;
		session.community_len = strlen(snmp_community);
	} else {
		session.community       = (unsigned char *) Cpsz;
		session.community_len   = 0;

		session.securityName    = snmp_username;
		session.securityNameLen = strlen(session.securityName);

		if (snmp_context && strlen(snmp_context)) {
			session.contextName    = snmp_context;
			session.contextNameLen = strlen(session.contextName);
		}

		if (snmp_engine_id && strlen(snmp_engine_id)) {
			session.contextEngineID    = (unsigned char*) snmp_engine_id;
			session.contextEngineIDLen = strlen(snmp_engine_id);
		}

		if (!snmp_set_security_protocols(&session, &options)) {
			snmp_host_init_release(&session, Apsz, Xpsz);
			return NULL;
		}

		SPINE_LOG_MEDIUM(("Device[%i] SNMPv3 Using AuthProto: %s, PrivProto: %s", host_id, snmp_auth_protocol, snmp_priv_protocol));
	}

	/* open SNMP Session */
	sessp = snmp_sess_open(&session);

	if (!sessp) {
		if (is_debug_device(host_id)) {
			SPINE_LOG(("ERROR: Device[%i] Problem initializing SNMP session '%s'", host_id, hostname));
		} else {
			SPINE_LOG_MEDIUM(("ERROR: Device[%i] Problem initializing SNMP session '%s'", host_id, hostname));
		}
	}

	snmp_host_init_release(&session, Apsz, Xpsz);
	return sessp;
}


/*! \fn void *snmp_host_init(int host_id, char *hostname, int snmp_version,
 * char *snmp_community, char *snmp_username, char *snmp_password,
 * char *snmp_auth_protocol, char *snmp_priv_passphrase, char *snmp_priv_protocol,
 * char *snmp_context, char *snmp_engine_id, int snmp_port, int snmp_timeout)
 *  \brief initializes an snmp_session object for a Spine host
 *
 *	This function will initialize NET-SNMP for the Spine host
 *  in question.
 *
 */
/* Serialize v3 session construction and requests, keeping v1/v2c requests
 * parallel. Net-SNMP's README.thread says "SNMPv3 support was never checked
 * for multi-threading correctness", so spine takes the conservative course of
 * allowing only one v3 transaction in the library at a time.
 *
 * The lock is held for the whole blocking v3 request, so an unresponsive agent
 * delays other v3 polls and session opens by up to timeout * (retries + 1).
 * Bounding the wait needs the asynchronous interface, which is a develop-branch
 * change rather than a maintenance fix. */
void *snmp_host_init(int host_id, char *hostname, int snmp_version, char *snmp_community,
	char *snmp_username, char *snmp_password, char *snmp_auth_protocol,
	char *snmp_priv_passphrase, char *snmp_priv_protocol,
	char *snmp_context, char *snmp_engine_id, int snmp_port, int snmp_timeout) {
	void *session;
	int cancellation_state;

	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancellation_state);
	thread_mutex_lock(LOCK_SNMP);
	session = snmp_host_init_unlocked(host_id, hostname, snmp_version, snmp_community,
		snmp_username, snmp_password, snmp_auth_protocol, snmp_priv_passphrase,
		snmp_priv_protocol, snmp_context, snmp_engine_id, snmp_port, snmp_timeout);
	thread_mutex_unlock(LOCK_SNMP);
	pthread_setcancelstate(cancellation_state, NULL);
	return session;
}

static int snmp_synchronized_response(const host_t *host, struct snmp_pdu *request,
	struct snmp_pdu **response) {
	int status;
	int cancellation_state;
	const struct snmp_session *session = snmp_sess_session(host->snmp_session);
	bool serialized = session == NULL || session->version == SNMP_VERSION_3;

	if (serialized) {
		pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancellation_state);
		thread_mutex_lock(LOCK_SNMP);
	}
	status = snmp_sess_synch_response(host->snmp_session, request, response);
	if (serialized) {
		thread_mutex_unlock(LOCK_SNMP);
		pthread_setcancelstate(cancellation_state, NULL);
	}
	return status;
}

/*! \fn void snmp_host_cleanup(void *snmp_session)
 *  \brief closes an established snmp session
 *
 *	This function performs cleanup of the snmp sessions once polling is completed
 *  for a host.
 *
 */
void snmp_host_cleanup(void *snmp_session) {
	if (snmp_session != NULL) {
		thread_mutex_lock(LOCK_SNMP);
		snmp_sess_close(snmp_session);
		thread_mutex_unlock(LOCK_SNMP);
	}
}

/*! \fn int snmp_format_value(char *output, size_t output_len, struct variable_list *vars)
 *  \brief render a varbind value into a terminated buffer
 *  \param output the buffer to receive the value
 *  \param output_len the size of output, at least 2 bytes
 *  \param vars the varbind to render
 *
 *	snprint_value() returns -1 when the value does not fit and may leave the
 *  buffer unterminated, so start from a cleared buffer, force a terminator
 *  and record a value that cannot be rendered as undefined.
 *
 *  \return TRUE when output holds the value, FALSE when it holds 'U'
 *
 */
int snmp_format_value(char *output, size_t output_len, struct variable_list *vars) {
	memset(output, 0, output_len);

	if (vars == NULL || vars->name == NULL ||
		snprint_value(output, output_len, vars->name, vars->name_length, vars) < 0) {
		SET_UNDEFINED(output);
		return FALSE;
	}

	output[output_len - 1] = '\0';

	return TRUE;
}

/*! \fn static char *snmp_get_value(host_t *current_host, char *snmp_oid, bool should_fail, bool exception_fails)
 *  \brief performs a single snmp_get for a specific snmp OID
 *
 *	This function will poll a specific snmp OID for a host.  The host snmp
 *  session must already be established.  With should_fail, a failed get
 *  gives the host up for the cycle; without exception_fails, a response
 *  that carries a noSuchObject, noSuchInstance or endOfMibView value for
 *  the OID, or an error status, reads as "U" without doing so.
 *
 *  \return returns the character representaton of the snmp OID, or "U" if
 *  unsuccessful.
 *
 */
static char *snmp_get_value(host_t *current_host, char *snmp_oid, bool should_fail, bool exception_fails) {
	struct snmp_pdu *pdu       = NULL;
	struct snmp_pdu *response  = NULL;
	struct variable_list *vars = NULL;
	size_t anOID_len           = MAX_OID_LEN;
	oid    anOID[MAX_OID_LEN];
	int    status;
	bool   exception           = FALSE;
	char   *result_string;
	char   temp_result[RESULTS_BUFFER];

	if (!(result_string = (char *) malloc(RESULTS_BUFFER))) {
		die("ERROR: Fatal malloc error: snmp.c snmp_get!");
	}
	result_string[0] = '\0';

	if (current_host->ignore_host) {
		SPINE_LOG_HIGH(("WARNING: Skipped oid '%s' for Device[%i] as host ignore flag is active", snmp_oid, current_host->id));
		SET_UNDEFINED(result_string);
		return result_string;
	}

	status = STAT_DESCRIP_ERROR;

	if (current_host->snmp_session != NULL) {
		anOID_len = MAX_OID_LEN;

		SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_pdu_create(%s)", current_host->id, snmp_oid));
		pdu = snmp_pdu_create(SNMP_MSG_GET);
		SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_pdu_create(%s) [complete]", current_host->id, snmp_oid));

		if (pdu != NULL) {
			SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_parse_oid(%s)", current_host->id, snmp_oid));

			if (!snmp_parse_oid(snmp_oid, anOID, &anOID_len)) {
				SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_parse_oid(%s) [complete]", current_host->id, snmp_oid));
				SPINE_LOG(("Device[%i] ERROR: SNMP Get Problems parsing SNMP OID %s", current_host->id, snmp_oid));
				SET_UNDEFINED(result_string);
				return result_string;
			} else {
				SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_parse_oid(%s) [complete]", current_host->id, snmp_oid));
				SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_add_null_var(%s)", current_host->id, snmp_oid));
				snmp_add_null_var(pdu, anOID, anOID_len);
				SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_add_null_var(%s) [complete]", current_host->id, snmp_oid));
			}

			/* poll host */
			SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_sess_sync_response(%s)", current_host->id, snmp_oid));
			status = snmp_synchronized_response(current_host, pdu, &response);
			SPINE_LOG_DEVDBG(("Device[%i] DEBUG: snmp_sess_sync_response(%s) [complete]", current_host->id, snmp_oid));
		}

		/* add status to host structure */
		current_host->snmp_status = status;

		/* liftoff, successful poll, process it!! */
		if (status == STAT_DESCRIP_ERROR) {
			SPINE_LOG(("ERROR: Unable to create SNMP PDU"));

			SET_UNDEFINED(result_string);
			status = STAT_ERROR;
			response = NULL;
		} else if (status == STAT_SUCCESS) {
			if (response == NULL) {
				SPINE_LOG(("ERROR: An internal Net-Snmp error condition detected in Cacti snmp_get"));

				SET_UNDEFINED(result_string);
				status = STAT_ERROR;
			} else if (response->errstat == SNMP_ERR_NOERROR &&
				response->variables != NULL &&
				response->variables->name != NULL) {

				vars = response->variables;

				if (vars->type == SNMP_NOSUCHOBJECT) {
					if (!strstr(snmp_oid, ".1.3.6.1.2.1.1.1.0") && !strstr(snmp_oid, ".1.3.6.1.2.1.1.3.0")) {
						SET_UNDEFINED(result_string);
						status    = STAT_ERROR;
						exception = TRUE;
						SPINE_LOG_DEBUG(("DEBUG: OID '%s' for Device[%i], SNMP_NOSUCHOBJECT not sysDesc or sysUptime", snmp_oid, current_host->id));
					} else {
						SPINE_LOG_HIGH(("DEBUG: OID '%s' for Device[%i], SNMP_NOSUCHOBJECT for sysDesc or sysUptime", snmp_oid, current_host->id));
						snmp_format_value(temp_result, sizeof(temp_result), vars);
						snprintf(result_string, RESULTS_BUFFER, "%s", trim(temp_result));
					}
				} else if (vars->type == SNMP_NOSUCHINSTANCE) {
					SET_UNDEFINED(result_string);
					status    = STAT_ERROR;
					exception = TRUE;

					// We will ignore the new OID error
					if (!strstr(snmp_oid, ".1.3.6.1.6.3.10.2.1.3.0")) {
						SPINE_LOG_HIGH(("WARNING: No such Instance for oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
					} else {
						SPINE_LOG_DEBUG(("NOTE: Legacy SNMP agent found!  No per second Uptime oid found '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
					}
				} else if (vars->type == SNMP_ENDOFMIBVIEW) {
					SET_UNDEFINED(result_string);
					status    = STAT_ERROR;
					exception = TRUE;
					SPINE_LOG_HIGH(("ERROR: End of Mib for oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
				} else {
					snmp_format_value(temp_result, sizeof(temp_result), vars);

					snprintf(result_string, RESULTS_BUFFER, "%s", trim(temp_result));
				}
			} else {
				SPINE_LOG_HIGH(("ERROR: Failed to get oid '%s' for Device[%i] with Response[%ld]",  snmp_oid, current_host->id, response->errstat));

				/* PHP's get reports an error status as a failure too */
				if (!exception_fails) {
					SET_UNDEFINED(result_string);
				}
			}
		} else if (response != NULL && response->variables != NULL) {
			vars = response->variables;

			if (vars->type == SNMP_NOSUCHOBJECT) {
				SET_UNDEFINED(result_string);
				status = STAT_ERROR;
				SPINE_LOG_HIGH(("ERROR: No such Object for oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
			} else if (vars->type == SNMP_NOSUCHINSTANCE) {
				SET_UNDEFINED(result_string);
				status = STAT_ERROR;

				// We will ignore the new OID error
				if (!strstr(snmp_oid, ".1.3.6.1.6.3.10.2.1.3.0")) {
					SPINE_LOG_HIGH(("WARNING: No such Instance for oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
				} else {
					SPINE_LOG_DEBUG(("NOTE: Per second level uptime oid missing oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
				}
			} else if (vars->type == SNMP_ENDOFMIBVIEW) {
				SET_UNDEFINED(result_string);
				status = STAT_ERROR;
				SPINE_LOG_HIGH(("ERROR: End of Mib for oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
			} else {
				SET_UNDEFINED(result_string);
				status = STAT_ERROR;
				SPINE_LOG_HIGH(("ERROR: Unknown error getting oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
			}
		} else if (status == STAT_TIMEOUT) {
			SPINE_LOG_HIGH(("ERROR: Timeout getting oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
		} else {
			SPINE_LOG_HIGH(("ERROR: Unknown error getting oid '%s' for Device[%i] with Status[%d]",  snmp_oid, current_host->id, status));
		}

		if (response != NULL && status != STAT_DESCRIP_ERROR) {
			snmp_free_pdu(response);
			response = NULL;
		}
	}

	if (status != STAT_SUCCESS && should_fail && (exception_fails || !exception)) {
		current_host->ignore_host = TRUE;

		SET_UNDEFINED(result_string);
	}

	return result_string;
}

char *snmp_get_base(host_t *current_host, char *snmp_oid, bool should_fail) {
	return snmp_get_value(current_host, snmp_oid, should_fail, should_fail);
}

char *snmp_get(host_t *current_host, char *snmp_oid) {
	return snmp_get_value(current_host, snmp_oid, true, true);
}

/*! \fn char *snmp_get_assert(host_t *current_host, char *snmp_oid)
 *  \brief gets a reindex assertion value
 *
 *	As snmp_get(), except that a noSuchObject, noSuchInstance or
 *  endOfMibView value or an error status reads as "U" and leaves the host
 *  polled, as Cacti's cmd.php does for the same assertion.  A request that
 *  gets no response still gives the host up.
 *
 */
char *snmp_get_assert(host_t *current_host, char *snmp_oid) {
	return snmp_get_value(current_host, snmp_oid, true, false);
}

/*! \fn char *snmp_getnext(host_t *current_host, char *snmp_oid)
 *  \brief performs a single snmp_getnext for a specific snmp OID
 *
 *	This function will poll a specific snmp OID for a host.  The host snmp
 *  session must already be established.
 *
 *  \return returns the character representaton of the snmp OID, or "U" if
 *  unsuccessful.
 *
 */
char *snmp_getnext(host_t *current_host, char *snmp_oid) {
	struct snmp_pdu *pdu       = NULL;
	struct snmp_pdu *response  = NULL;
	struct variable_list *vars = NULL;
	size_t anOID_len           = MAX_OID_LEN;
	oid    anOID[MAX_OID_LEN];
	int    status;
	char   *result_string;
	char   temp_result[RESULTS_BUFFER];

	if (!(result_string = (char *) malloc(RESULTS_BUFFER))) {
		die("ERROR: Fatal malloc error: snmp.c snmp_get!");
	}
	result_string[0] = '\0';

	status = STAT_DESCRIP_ERROR;

	if (current_host->snmp_session != NULL) {
		anOID_len = MAX_OID_LEN;
		pdu       = snmp_pdu_create(SNMP_MSG_GETNEXT);

		if (!snmp_parse_oid(snmp_oid, anOID, &anOID_len)) {
			SPINE_LOG(("Device[%i] ERROR: SNMP Getnext Problems parsing SNMP OID %s", current_host->id, snmp_oid));
			SET_UNDEFINED(result_string);
			return result_string;
		} else {
			snmp_add_null_var(pdu, anOID, anOID_len);
		}

		/* poll host */
		status = snmp_synchronized_response(current_host, pdu, &response);

		/* add status to host structure */
		current_host->snmp_status = status;

		/* liftoff, successful poll, process it!! */
		if (status == STAT_SUCCESS) {
			if (response == NULL) {
				SPINE_LOG(("ERROR: An internal Net-Snmp error condition detected in Cacti snmp_get"));

				SET_UNDEFINED(result_string);
				status = STAT_ERROR;
			} else {
				if (response->errstat == SNMP_ERR_NOERROR) {
					vars = response->variables;

					if (vars != NULL) {
						if (snmp_format_value(temp_result, sizeof(temp_result), vars)) {
							snprint_asciistring(result_string, RESULTS_BUFFER, (unsigned char *)temp_result, strlen(temp_result));
						} else {
							SET_UNDEFINED(result_string);
						}
					} else {
						SET_UNDEFINED(result_string);
						status = STAT_ERROR;
					}
				}
			}
		}

		if (response) {
			snmp_free_pdu(response);
			response = NULL;
		}
	} else {
		status = STAT_DESCRIP_ERROR;
	}

	if (status != STAT_SUCCESS) {
		current_host->ignore_host = TRUE;

		SET_UNDEFINED(result_string);
	}

	return result_string;
}

/*! \fn char *snmp_count(host_t *current_host, char *snmp_oid)
 *  \brief counts entries of snmp table specified by a specific snmp OID
 *
 *	This function will poll a specific snmp OID for a host.  The host snmp
 *  session must already be established.
 *
 *  \return count of table entries, or -1 when the walk is incomplete
 *
 */
int snmp_count(host_t *current_host, char *snmp_oid) {
	struct snmp_pdu *pdu       = NULL;
	struct snmp_pdu *response  = NULL;
	struct variable_list *vars = NULL;
	size_t anOID_len           = MAX_OID_LEN;
	size_t rootlen             = MAX_OID_LEN;
	oid    anOID[MAX_OID_LEN];
	oid    root[MAX_OID_LEN];
	int    status;
	int    ok = 1;
	int    error_occurred = 0;
	int    count = 0;

	status = STAT_DESCRIP_ERROR;

	if (is_debug_device(current_host->id)) {
		SPINE_LOG(("DEBUG: walk starts at OID %s", snmp_oid));
	} else {
		SPINE_LOG_DEBUG(("DEBUG: walk starts at OID %s", snmp_oid));
	}

	if (current_host->snmp_session != NULL) {
		rootlen = MAX_OID_LEN;
		/* parse input parm to an array for use with snmp functions */
		if (!snmp_parse_oid(snmp_oid, root, &rootlen)) {
			SPINE_LOG(("Device[%i] ERROR: SNMP Count Problems parsing SNMP OID %s", current_host->id, snmp_oid));
			/* This is a local configuration error, not evidence that the
			 * device is unavailable; leave host status unchanged. */
			return -1;
		}
		memmove(anOID, root, rootlen * sizeof(oid));
		anOID_len = rootlen;

		while (ok && !error_occurred) {
			/* create PDU for GETNEXT request */
			pdu = snmp_pdu_create(SNMP_MSG_GETNEXT);
			snmp_add_null_var(pdu, anOID, anOID_len);

			/* do the request, use thread safe call */
			status = snmp_synchronized_response(current_host, pdu, &response);

			//SPINE_LOG_DEBUG(("TRACE: Status %i Response %i", status, response->errstat));

			if (status == STAT_SUCCESS) {
				if (response == NULL) {
					SPINE_LOG(("ERROR: An internal Net-Snmp error condition detected in Cacti snmp_count"));
					status = STAT_ERROR;
					ok = 0;
					error_occurred = 1;
					count = -1;
				} else if (response->errstat == SNMP_ERR_NOERROR) {
					if (response->variables == NULL) {
						SPINE_LOG_DEBUG(("DEBUG: Empty Net-SNMP response ended Cacti snmp_count walk"));
						ok = 0;
					}

					/* check resulting variables */
					for (vars = response->variables; vars; vars	= vars->next_variable) {
						if ((vars->name_length < rootlen) || (memcmp(root, vars->name, rootlen * sizeof(oid)) != 0)) {
							/* next OID is not part of snmptable */
							ok = 0;
							continue;
						}

						/* END OF MIB or NO SUCH OBJECT or NO SUCH INSTANCE */
						if ((vars->type != SNMP_ENDOFMIBVIEW) &&
							(vars->type	!= SNMP_NOSUCHOBJECT) &&
							(vars->type	!= SNMP_NOSUCHINSTANCE)) {
							/* an exception marks the end of the walk, not a row */
							count++;

							/* valid data, so perform a compare  */
							if (snmp_oid_compare(anOID, anOID_len, vars->name, vars->name_length) >= 0) {
								SPINE_LOG(("ERROR: OID not increasing"));
								ok = 0;
								error_occurred = 1;
							}
							/* prepare next turn */
							memmove((char *) anOID, (char *) vars->name, vars->name_length * sizeof(oid));
							anOID_len = vars->name_length;
						} else {
							/* abnormal end of loop */
							ok = 0;
						}
					}
				} else {
					ok = 0;

					/* SNMPv1 reports the normal end of a GETNEXT walk as
					 * noSuchName rather than an endOfMibView variable. */
					if (response->errstat != SNMP_ERR_NOSUCHNAME) {
						SPINE_LOG(("ERROR: Net-SNMP error %ld detected in Cacti snmp_count", response->errstat));
						error_occurred = 1;
						count = -1;
						/* The walk result is unusable, but a valid SNMP response
						 * still proves that the device is reachable. */
					}
				}
			} else if (status == STAT_TIMEOUT) {
				SPINE_LOG(("ERROR: Timeout detected in Cacti snmp_count"));
				ok = 0;
				error_occurred = 1;
			} else { /* status == STAT_ERROR */
				SPINE_LOG(("ERROR: An internal Net-Snmp error condition detected in Cacti snmp_count (STAT_ERROR)"));
				ok = 0;
				error_occurred = 1;
			}

			if (response) {
				snmp_free_pdu(response);
				response = NULL;
			}
		}
	} else {
		status = STAT_DESCRIP_ERROR;
		count = -1;
	}

	current_host->snmp_status = status;

	if (status != STAT_SUCCESS) {
		current_host->ignore_host = TRUE;
	}

	return error_occurred ? -1 : count;
}

/*! \fn int snmp_get_assert_values(host_t *current_host, snmp_oids_t *snmp_oids, int *state, int num_oids)
 *  \brief fetches reindex assertion values in a single request
 *
 *	Each OID ends in the state snmp_get_assert() of it alone would have
 *  produced: SNMP_ASSERT_VALUE with the same text, which is U for a
 *  noSuchObject, noSuchInstance or endOfMibView value, or
 *  SNMP_ASSERT_FAILED with U where the request would give the host up.  A
 *  response that cannot be matched that way, such as an error status,
 *  leaves every OID SNMP_ASSERT_PENDING for the caller to get one at a
 *  time as before.
 *
 *  Returns TRUE when a request with more than one OID timed out, so the
 *  caller can stop batching for the device, and FALSE otherwise.
 *
 */
int snmp_get_assert_values(host_t *current_host, snmp_oids_t *snmp_oids, int *state, int num_oids) {
	struct snmp_pdu *pdu       = NULL;
	struct snmp_pdu *response  = NULL;
	struct variable_list *vars = NULL;
	oid    name[MAX_OID_LEN];
	size_t name_len;
	int    *requested;
	int    count = 0;
	int    batch_timeout = FALSE;
	int    status;
	int    i;
	char   *result;
	char   temp_result[RESULTS_BUFFER];

	for (i = 0; i < num_oids; i++) state[i] = SNMP_ASSERT_PENDING;

	if (num_oids <= 0 || current_host->ignore_host || current_host->snmp_session == NULL) {
		return FALSE;
	}

	if ((requested = (int *) calloc(num_oids, sizeof(int))) == NULL) {
		return FALSE;
	}

	if ((pdu = snmp_pdu_create(SNMP_MSG_GET)) == NULL) {
		free(requested);
		return FALSE;
	}

	/* an OID that does not parse is left to snmp_get_assert(), which reports it */
	for (i = 0; i < num_oids; i++) {
		name_len = MAX_OID_LEN;
		if (snmp_parse_oid(snmp_oids[i].oid, name, &name_len)) {
			snmp_add_null_var(pdu, name, name_len);
			requested[count++] = i;
		}
	}

	if (count == 0) {
		snmp_free_pdu(pdu);
		free(requested);
		return FALSE;
	}

	status = snmp_synchronized_response(current_host, pdu, &response);
	current_host->snmp_status = status;

	if (status == STAT_TIMEOUT && count == 1) {
		/* snmp_get_assert() would time out the same way and give the host up */
		SET_UNDEFINED(snmp_oids[requested[0]].result);
		state[requested[0]] = SNMP_ASSERT_FAILED;
	} else if (status == STAT_TIMEOUT) {
		/* Some agents drop a request with many OIDs and answer each OID on
		 * its own, so a batch timeout leaves the OIDs pending for
		 * snmp_get_assert(), which gives the host up if the first single get
		 * times out as well.  The caller stops batching for the device, so
		 * this is at most one timeout more than before. */
		batch_timeout = TRUE;
	} else if (status == STAT_SUCCESS && response != NULL && response->errstat == SNMP_ERR_NOERROR) {
		vars = response->variables;

		for (i = 0; i < count && vars != NULL && vars->name != NULL; i++, vars = vars->next_variable) {
			result = snmp_oids[requested[i]].result;

			if (vars->type == SNMP_NOSUCHINSTANCE || vars->type == SNMP_ENDOFMIBVIEW ||
				(vars->type == SNMP_NOSUCHOBJECT &&
				!strstr(snmp_oids[requested[i]].oid, ".1.3.6.1.2.1.1.1.0") &&
				!strstr(snmp_oids[requested[i]].oid, ".1.3.6.1.2.1.1.3.0"))) {
				SET_UNDEFINED(result);
				state[requested[i]] = SNMP_ASSERT_VALUE;
			} else {
				snmp_format_value(temp_result, sizeof(temp_result), vars);
				snprintf(result, RESULTS_BUFFER, "%s", trim(temp_result));
				state[requested[i]] = SNMP_ASSERT_VALUE;
			}
		}

		/* a short response is not matched by position */
		if (i < count) {
			for (i = 0; i < num_oids; i++) state[i] = SNMP_ASSERT_PENDING;
		}
	}

	if (response != NULL) {
		snmp_free_pdu(response);
	}

	free(requested);

	return batch_timeout;
}

/*! \fn char *snmp_get_multi(host_t *current_host, target_t *poller_items, snmp_oids_t *snmp_oids, int num_oids)
 *  \brief performs multiple OID snmp_get's in a single network call
 *
 *	This function will a group of snmp OID's for a host.  The host snmp
 *  session must already be established.  The function will modify elements of
 *  the snmp_oids array with the results from the snmp api call.
 *
 */
void snmp_get_multi(host_t *current_host, target_t *poller_items, snmp_oids_t *snmp_oids, int num_oids) {
	struct snmp_pdu *pdu       = NULL;
	struct snmp_pdu *response  = NULL;
	struct variable_list *vars = NULL;
	int status;
	int attempts = 0;
	int i;
	int array_count;
	int index_count;
	char   temp_result[RESULTS_BUFFER];

	struct nameStruct {
		oid             name[MAX_OID_LEN];
		size_t          name_len;
	} *name, *namep;

	/* load up oids */
	if (num_oids <= 0) {
		return;
	}
	if (!(namep = name = (struct nameStruct *) calloc(num_oids, sizeof(*name)))) {
		die("ERROR: Fatal malloc error: snmp.c snmp_get_multi!");
	}
	pdu = snmp_pdu_create(SNMP_MSG_GET);
	if (pdu == NULL) {
		for (i = 0; i < num_oids; i++) SET_UNDEFINED(snmp_oids[i].result);
		free(name);
		current_host->snmp_status = STAT_ERROR;
		return;
	}
	for (i = 0; i < num_oids; i++) {
		namep->name_len = MAX_OID_LEN;

		if (!snmp_parse_oid(snmp_oids[i].oid, namep->name, &namep->name_len)) {
			SPINE_LOG(("Device[%i] DS[%i] ERROR: Problems parsing Multi SNMP OID! (oid: %s), Set MAX_OIDS to 1 for this host to isolate bad OID", current_host->id, poller_items[snmp_oids[i].array_position].local_data_id, snmp_oids[i].oid));

			/* Mark this OID as "bad" */
			SET_UNDEFINED(snmp_oids[i].result);
		} else {
			snmp_add_null_var(pdu, namep->name, namep->name_len);
		}

		namep++;
	}

	status = STAT_DESCRIP_ERROR;

	/* execute the multi-get request */
	retry:
	if (++attempts > num_oids) {
		snmp_free_pdu(pdu);
		pdu = NULL;
		status = STAT_ERROR;
		goto finish;
	}
	status = snmp_synchronized_response(current_host, pdu, &response);

	/* liftoff, successful poll, process it!! */
	if (status == STAT_SUCCESS) {
		if (response == NULL) {
			SPINE_LOG(("ERROR: An internal Net-Snmp error condition detected in Cacti snmp_get_multi"));
			status = STAT_ERROR;
		} else {
			if (response->errstat == SNMP_ERR_NOERROR) {
				vars = response->variables;

				for (i = 0; i < num_oids && vars; i++) {
					if (!IS_UNDEFINED(snmp_oids[i].result)) {
						snmp_format_value(temp_result, sizeof(temp_result), vars);

						snprintf(snmp_oids[i].result, RESULTS_BUFFER, "%s", trim(temp_result));

						vars = vars->next_variable;
					}
				}
			} else {
				if (response->errindex != 0) {
					index_count = 1;
					array_count = 0;

					/* Find our index against errindex */
					while (array_count < num_oids) {
						if (IS_UNDEFINED(snmp_oids[array_count].result) ) {
							array_count++;
						} else {
							/* if we have found our error, exit */
							if (index_count == response->errindex) {
								SET_UNDEFINED(snmp_oids[array_count].result);

								break;
							}
							array_count++;
							index_count++;
						}

					}

					/* remove the invalid OID from the PDU */
					pdu = snmp_fix_pdu(response, SNMP_MSG_GET);

					/* free the previous response */
					snmp_free_pdu(response);

					response = NULL;
					if (pdu != NULL) {
						/* retry the request */
						goto retry;
					} else {
						/* all OID's errored out so exit cleanly */
						status = STAT_SUCCESS;
					}
				} else {
					status = STAT_ERROR;
				}
			}
		}
	}

finish:
	if (status != STAT_SUCCESS) {
		for (i = 0; i < num_oids; i++) SET_UNDEFINED(snmp_oids[i].result);
	}
	if (status == STAT_TIMEOUT) {
		current_host->ignore_host = 1;
		for (i = 0; i < num_oids; i++) {
			SET_UNDEFINED(snmp_oids[i].result);
		}
	}

	/* Record the final classified result, including response-level errors. */
	current_host->snmp_status = status;

	if (response != NULL) {
		snmp_free_pdu(response);
	}

	free(name);
}
