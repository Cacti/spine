#!/usr/bin/env python3
"""Run offline contracts against maintenance production functions and blocks.

Configure/build first, then run: mise exec -- python tests/backport_contracts.py
Only compile-time and operating-system boundaries are substituted. No database,
network endpoint, installation, or poller setting is changed.
"""
from pathlib import Path
import os
import re
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
workspace = tempfile.TemporaryDirectory(prefix="spine-backport-contracts-")
out = Path(workspace.name)
makefile = (root / "Makefile").read_text()
def make_variable(name):
    return shlex.split(re.search(r"^" + name + r" = (.*)$", makefile, re.M).group(1))
flags = ["-DHAVE_CONFIG_H", "-I" + str(root), "-I" + str(root / "config"),
         *make_variable("CPPFLAGS"), *make_variable("CFLAGS")]
compiler = shlex.split(os.environ.get("CC", "cc"))

def function(source, name):
    start = source.index("\n" + name) + 1
    end = source.index("\n}", start) + 2
    return source[start:end]

def braced(source, start):
    """Return the braced statement that begins at or after start."""
    begin = source.index('{', start)
    depth = 0
    quote = None
    i = begin
    while True:
        c = source[i]
        if quote:
            if c == '\\':
                i += 1
            elif c == quote:
                quote = None
        elif c in '"\'':
            quote = c
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
        i += 1

def run(name, source):
    path = out / (name + ".c")
    path.write_text(source)
    executable = out / name
    subprocess.run([*compiler, *flags, str(path), "-pthread", "-lm", "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True, timeout=20)
    print(name + ": passed")

s=(root/'snmp.c').read_text();helper=function(s,'static int snmp_synchronized_response(')
run('maintenance-snmp-lock-contract','''#include "common.h"
#include "spine.h"
static int locked,locks,unlocks,expect_lock,cancel_changes;
static struct snmp_session active;
static int missing;
struct snmp_session *snmp_sess_session(void *session) { (void)session;return missing?NULL:&active; }
void thread_mutex_lock(int id) { assert(id==LOCK_SNMP&&!locked);locked=1;locks++; }
void thread_mutex_unlock(int id) { assert(id==LOCK_SNMP&&locked);locked=0;unlocks++; }
static int fixture_cancel(int state,int *previous) { if(previous)*previous=PTHREAD_CANCEL_ENABLE; if(state==PTHREAD_CANCEL_DISABLE)assert(!locked);else assert(!locked); cancel_changes++;return 0; }
int snmp_sess_synch_response(void *session,struct snmp_pdu *pdu,struct snmp_pdu **response) { (void)session;(void)pdu;(void)response;assert(locked==expect_lock);return STAT_TIMEOUT; }
#define pthread_setcancelstate fixture_cancel
'''+helper+'''
int main(void) { host_t host={0}; struct snmp_pdu *response=NULL;
 host.snmp_version=1;active.version=SNMP_VERSION_3;expect_lock=1;
 assert(snmp_synchronized_response(&host,NULL,&response)==STAT_TIMEOUT);assert(locks==1&&unlocks==1&&cancel_changes==2);
 host.snmp_version=3;active.version=SNMP_VERSION_2c;expect_lock=0;
 snmp_synchronized_response(&host,NULL,&response);assert(locks==1&&cancel_changes==2);
 missing=1;expect_lock=1;snmp_synchronized_response(&host,NULL,&response);assert(locks==2&&unlocks==2&&!locked);return 0;
}
''')
s=(root/'spine.c').read_text();a=s.index('#if RESULTS_BUFFER < 2');b=s.index('\nstatic int spine_thread_attr_init',a);size=s[a:b];helper=function(s,'static int spine_thread_attr_init(')
run('maintenance-thread-stack-contract','''#include "common.h"
#include "spine.h"
#include <stdint.h>
static size_t initial_size,configured;static int init_error,set_error,destroyed;
static int fixture_init(pthread_attr_t *a) { (void)a;return init_error; }
static int fixture_get(const pthread_attr_t *a,size_t *size) { (void)a;*size=initial_size;return 0; }
static int fixture_set(pthread_attr_t *a,size_t size) { (void)a;configured=size;return set_error; }
static int fixture_destroy(pthread_attr_t *a) { (void)a;destroyed++;return 0; }
#define pthread_attr_init fixture_init
#define pthread_attr_getstacksize fixture_get
#define pthread_attr_setstacksize fixture_set
#define pthread_attr_destroy fixture_destroy
'''+size+'\n'+helper+'''
int main(void) { pthread_attr_t a;
 initial_size=128*1024;assert(spine_thread_attr_init(&a)==0&&configured>=384*1024);
 configured=0;initial_size=8*1024*1024;assert(spine_thread_attr_init(&a)==0&&configured==0);
 initial_size=128*1024;set_error=EINVAL;assert(spine_thread_attr_init(&a)==EINVAL&&destroyed==1);
 init_error=ENOMEM;assert(spine_thread_attr_init(&a)==ENOMEM&&destroyed==1);return 0;
}
''')
s=(root/'util.c').read_text();helper=function(s,'static bool config_line_complete(')
run('maintenance-config-line-contract','''#include "common.h"
#include "spine.h"
'''+helper+'''
int main(void) { FILE *f=tmpfile();char line[16];assert(f);
 fputs("DB_Host localhost\\nDB_Pass secret\\n",f);rewind(f);
 line[15]=1;assert(fgets(line,sizeof(line),f));assert(!config_line_complete(f,line,sizeof(line)));
 assert(fgets(line,sizeof(line),f));assert(strcmp(line,"DB_Pass secret\\n")==0);fclose(f);
 f=tmpfile();fputs("DB_Host x",f);rewind(f);line[15]=1;assert(fgets(line,sizeof(line),f));assert(config_line_complete(f,line,sizeof(line)));fclose(f);return 0;
}
''')


s=(root/'poller.c').read_text();a=s.index('/* Only the final completed partition');b=s.index('\n\tif (local_cnn != NULL)',a);block=s[a:b]
run('maintenance-completion-contract','''#include "common.h"
#include "spine.h"
config_t set;
static poller_thread_t record;
poller_thread_t *details[]={&record};
static int locked,schedules,times,fail_time,fail_schedule;
void thread_mutex_lock(int id){(void)id;assert(!locked);locked=1;}
void thread_mutex_unlock(int id){(void)id;assert(locked);locked=0;}
double get_time_as_double(void){return 1;}
int db_insert(MYSQL *mysql,int mode,const char *query){(void)mysql;(void)mode;assert(!locked);if(strcmp(query,"schedule")==0){schedules++;return !fail_schedule;}times++;return !fail_time;}
static void complete(bool output_failed) {
 int device_counter=0,host_id=1;double poll_time=0,host_time_double=0;
 MYSQL *mysql=NULL;char query1[BUFSIZE];const char *query6="schedule";
 bool last_partition,failed,poll_failed=FALSE;
'''+block+'''
}
static void reset(void){memset(&record,0,sizeof(record));record.host_threads=2;set.exit_code=0;set.active_profiles=0;schedules=times=fail_time=fail_schedule=0;}
int main(void){
 reset();complete(false);assert(!schedules&&!times&&!record.complete);complete(false);assert(schedules==1&&times==1&&record.complete);
 /* A failed output write must not freeze the rrd_next_step countdown. */
 reset();complete(true);complete(false);assert(schedules==1&&times==1&&!record.complete&&set.exit_code==EXIT_FAILURE);
 reset();complete(false);fail_time=1;complete(false);assert(schedules==1&&!record.complete&&set.exit_code==EXIT_FAILURE);
 reset();complete(false);fail_schedule=1;complete(false);assert(schedules==1&&!record.complete&&set.exit_code==EXIT_FAILURE);
 reset();set.active_profiles=1;complete(false);complete(false);assert(!schedules&&record.complete);
 /* a partition that never polled its items holds the countdown */
 reset();record.poll_failed=1;complete(true);complete(false);assert(!schedules&&times==1&&!record.complete&&set.exit_code==EXIT_FAILURE);return 0;
}
''')
s=(root/'sql.c').read_text();a=s.index('bool db_row_alias(');b=s.index('\n}',a)+2;helper=s[a:b]
run('maintenance-destination-contract','''#include "common.h"
#include "spine.h"
static const char *vendor;static unsigned long version;
/* MySQL declares a const return type and MariaDB does not. */
#define mysql_get_server_info fixture_get_server_info
char *mysql_get_server_info(MYSQL *mysql){(void)mysql;return (char*)vendor;}
unsigned long mysql_get_server_version(MYSQL *mysql){(void)mysql;return version;}
'''+helper+'''
int main(void){MYSQL mysql;
 vendor="5.5.5-10.11.6-MariaDB";version=101106;assert(!db_row_alias(&mysql));
 vendor="8.0.18";version=80018;assert(!db_row_alias(&mysql));
 vendor="8.0.19";version=80019;assert(db_row_alias(&mysql));
 vendor="9.4.0";version=90400;assert(db_row_alias(&mysql));vendor=NULL;assert(!db_row_alias(&mysql));return 0;
}
''')
a=s.index('\nint db_insert(')+1;b=s.index('\n}',a)+2;insert=function(s,'static void db_retry_disconnected(')+'\n'+s[a:b]
run('maintenance-retry-contract','''#include "common.h"
#include "spine.h"
#include <setjmp.h>
config_t set;
static jmp_buf stopped;static int calls,error_code,reconnects,interrupted_calls;
#undef SPINE_LOG
#define SPINE_LOG(...) ((void)0)
static void log_sql_statement(const char *query){(void)query;}
static void sql_statement_label(const char *query,char *label,size_t capacity){(void)query;snprintf(label,capacity,"fixture");}
int mysql_query(MYSQL *mysql,const char *query){(void)mysql;(void)query;calls++;if(interrupted_calls&&calls>interrupted_calls)return 0;errno=EINTR;return 1;}
unsigned int mysql_errno(MYSQL *mysql){(void)mysql;return error_code;}
const char *mysql_error(MYSQL *mysql){(void)mysql;return "fixture";}
int db_reconnect(MYSQL *mysql,int type,int error,char *function){(void)mysql;(void)type;(void)error;(void)function;reconnects++;return TRUE;}
int usleep(useconds_t usec){(void)usec;return 0;}
void die(const char *format,...){(void)format;longjmp(stopped,1);}
'''+insert+'''
int main(void){MYSQL mysql;
 /* a short burst of signals against a healthy database neither reconnects
  * nor counts toward the reconnect limit */
 error_code=2013;interrupted_calls=3;assert(db_insert(&mysql,LOCAL,"fixture")&&calls==4&&reconnects==0);
 /* a stale EINTR still reconnects and is bounded: three in-place retries,
  * then thirty counted reconnects before the limit */
 calls=reconnects=interrupted_calls=0;if(setjmp(stopped)==0){db_insert(&mysql,LOCAL,"fixture");assert(0);}assert(calls==34&&reconnects==30);
 calls=0;error_code=1213;assert(!db_insert(&mysql,LOCAL,"fixture")&&calls==31);
 {int attempts=0,signals=0;reconnects=0;errno=EIO;db_retry_disconnected(&mysql,LOCAL,2013,"fixture",&attempts,&signals);assert(attempts==1&&signals==0&&reconnects==1);}
 return 0;}
''')


s=(root/'ping.c').read_text();tcp=function(s,'static int ping_tcp_attempt(')
run('maintenance-tcp-deadline-contract','''#include "common.h"
#include "spine.h"
#include <fcntl.h>
#include <poll.h>
#include <limits.h>
static int closed,polls,phase,waitms;static double now;
static double ping_monotonic_time(void){now+=0.001;return now;}
static int fixture_socket(int family,int type,int protocol){(void)family;(void)type;(void)protocol;return 100;}
static int fixture_fcntl(int fd,int cmd,...){(void)fd;(void)cmd;return 0;}
static int fixture_connect(int fd,const struct sockaddr *addr,socklen_t len){(void)fd;(void)addr;(void)len;errno=EINPROGRESS;return -1;}
static int fixture_close(int fd){assert(fd==100);closed++;return 0;}
static int fixture_poll(struct pollfd *p,nfds_t n,int ms){(void)p;(void)n;assert(ms>0);waitms=ms;polls++;if(phase==0){errno=EINTR;return -1;}return 1;}
static int fixture_getsockopt(int fd,int level,int opt,void *value,socklen_t *len){(void)fd;(void)level;(void)opt;(void)len;*(int*)value=ECONNREFUSED;return 0;}
#define socket fixture_socket
#define fcntl fixture_fcntl
#define connect fixture_connect
#define close fixture_close
#define poll fixture_poll
#define getsockopt fixture_getsockopt
'''+tcp+'''
int main(void){struct sockaddr_in address={0};assert(ping_tcp_attempt(&address,0.003)==ETIMEDOUT);assert(closed==1&&polls<4);phase=1;now=0;assert(ping_tcp_attempt(&address,3)==ECONNREFUSED);assert(closed==2);now=0;ping_tcp_attempt(&address,3e9);assert(waitms==INT_MAX&&closed==3);return 0;}
''')
wait=function(s,'static void ping_wait_left(')
run('maintenance-probe-timeval-contract','''#include "common.h"
#include "spine.h"
static double now;
static double ping_monotonic_time(void){return now;}
'''+wait+'''
int main(void){struct timeval t;now=0;ping_wait_left(1.5,&t);assert(t.tv_sec==1&&t.tv_usec==500000);now=2;ping_wait_left(1.5,&t);assert(!t.tv_sec&&!t.tv_usec);return 0;}
''')
icmp_start=s.index('\t\t\t\tkeep_listening:')+len('\t\t\t\tkeep_listening:')
icmp_end=s.index('\n\t\t\t\tif (return_code > 0',icmp_start)
icmp_wait=s[icmp_start:icmp_end]
run('maintenance-icmp-interrupted-wait-contract','''#include "common.h"
#include "spine.h"
static double now;static int calls,ready_after;
static double ping_monotonic_time(void){return now;}
static int fixture_wait(int fd,const struct timeval *timeout){
 assert(fd==1);
 assert(timeout->tv_sec==0&&timeout->tv_usec>0&&timeout->tv_usec<=350000);
 calls++;now+=0.1;if(ready_after&&calls>=ready_after)return 1;errno=EINTR;return -1;
}
#define wait_fd_readable fixture_wait
'''+wait+'''
static int wait_for_reply(void){
 int icmp_socket=1,return_code;struct timeval timeout;
 double deadline=0.35,begin_time=0,total_time=0,one_thousand=1000,host_timeout=350;
'''+icmp_wait+'''
 return return_code;
}
int main(void){
 ready_after=3;assert(wait_for_reply()==1&&calls==3);
 now=0;calls=0;ready_after=0;assert(wait_for_reply()==-1&&calls==4);
 now=0;calls=0;ready_after=1;assert(wait_for_reply()==1&&calls==1);return 0;
}
''')
s=(root/'spine.c').read_text();hostlist=function(s,'static void parse_host_list(')
run('maintenance-hostlist-contract','''#include "common.h"
#include "spine.h"
#include <limits.h>
#include <setjmp.h>
config_t set;static jmp_buf rejected;
void die(const char *format,...){(void)format;longjmp(rejected,1);}
'''+hostlist+'''
int main(void){const char *bad[]={"1) OR 1=1","1,,2","-1","2147483648","1,"};size_t i;parse_host_list(" 1 , 2 ");assert(strcmp(set.host_id_list,"1,2")==0);for(i=0;i<sizeof(bad)/sizeof(bad[0]);i++){if(setjmp(rejected)==0){parse_host_list(bad[i]);assert(0);}}return 0;}
''')
s=(root/'error.c').read_text();a=s.index('\nstatic void signal_write(')+1;b=s.index('\nstatic int spine_fatal_signals',a)
run('maintenance-fatal-signal-contract','''#include "common.h"
#include "spine.h"
config_t set;
'''+s[a:b]+'''
int main(void){pid_t child=fork();int status;assert(child>=0);if(child==0){signal(SIGINT,spine_signal_handler);raise(SIGINT);_exit(0);}assert(waitpid(child,&status,0)==child);assert(WIFSIGNALED(status)&&WTERMSIG(status)==SIGINT);return 0;}
''')


s = (root / 'poller.c').read_text()
run('maintenance-uptime-contract', '#include "common.h"\n#include "spine.h"\n#include <limits.h>\n' + function(s, 'static bool parse_uptime(') + '''
int main(void) {
 unsigned long long value=0;
 assert(parse_uptime("18446744073709551615",&value) && value==ULLONG_MAX);
 assert(!parse_uptime("18446744073709551616",&value));
 assert(!parse_uptime("1.5",&value)); assert(!parse_uptime("-1",&value));
 assert(!parse_uptime("1e9",&value)); assert(!parse_uptime("",&value));
 assert(!parse_uptime(NULL,&value)); assert(!parse_uptime("1",NULL));
 assert(parse_uptime("  42 \\n",&value)&&value==42);
 assert(parse_uptime("184467440737095516",&value)&&value<=ULLONG_MAX/100);
 assert(parse_uptime("184467440737095517",&value)&&value>ULLONG_MAX/100);
 return 0;
}
''')

declarations = '\n'.join(re.findall(r'^\s*(?:int|char)\s+last_snmp[^\n]*;', s, re.M))
a = s.index('last_snmp_port = poller_items[i].snmp_port;')
b = s.index(';', s.index('STRNCOPY(last_snmp_engine_id', a)) + 1
snapshot = s[a:b]
a = s.index('if (', s.index('/* some snmp data changed')) + 3
b = s.index(' {', a)
condition = s[a:b]
copy = function((root / 'util.c').read_text(), 'char *strncopy(')
run('maintenance-session-key-contract', '#include "common.h"\n#include "spine.h"\n' + copy + '\nint main(void) {\n' + declarations + '''
 target_t poller_items[2]={0};int i=0;
 strcpy(poller_items[0].hostname,"127.0.0.1");
 strcpy(poller_items[1].hostname,"127.0.0.1");
 poller_items[0].snmp_timeout=500;poller_items[1].snmp_timeout=1000;
''' + snapshot + '\ni=1;assert(' + condition + ''');
 poller_items[1].snmp_timeout=500;strcpy(poller_items[1].hostname,"127.0.0.2");
 assert(''' + condition + ''');
 /* a community the target holds must compare equal, or every item flushes
  * the batch and max_oids never applies */
 strcpy(poller_items[1].hostname,"127.0.0.1");poller_items[0].snmp_version=poller_items[1].snmp_version=2;
 memset(poller_items[0].snmp_community,'c',sizeof(poller_items[0].snmp_community)-1);
 memcpy(poller_items[1].snmp_community,poller_items[0].snmp_community,sizeof(poller_items[1].snmp_community));
 i=0;
''' + snapshot + '\ni=1;assert(!(' + condition + '''));return 0;}
''')

util = (root / 'util.c').read_text()
poller = (root / 'poller.c').read_text()
run('maintenance-result-contract', '#include "common.h"\n#include "spine.h"\nconfig_t set;\n' + function(util, 'char *strncopy(') + '\n' + function(util, 'char *strip_alpha(') + '\n' + util[util.index("/* Cacti's prepare_validate_result"): ] + '\n' + function(poller, 'static void normalize_poll_result(') + '''
int main(void){classified_result_t out;char stored[RESULTS_BUFFER];
 /* 1.2.31 values are stored unless Strict_Mode is set */
 set.strict_mode=0;strcpy(stored,"FF");normalize_poll_result(stored,sizeof(stored));assert(strcmp(stored,"FF")==0);
 set.strict_mode=1;normalize_poll_result(stored,sizeof(stored));assert(strcmp(stored,"255")==0);
 assert(classify_result("ff ff ff ff ff ff ff ff",&out)==RESULT_HEX_COUNTER);
 assert(strcmp(out.text,"18446744073709551615")==0);
 assert(classify_result("ff ff ff ff ff ff ff ff ff",&out)==RESULT_UNKNOWN);
 assert(strcmp(out.text,"U")==0);
 assert(classify_result("  '42'  ",&out)==RESULT_COUNTER&&strcmp(out.text,"42")==0);
 assert(classify_result("4096 Bytes",&out)==RESULT_COUNTER&&strcmp(out.text,"4096")==0);
 assert(classify_result("r15s:42 r1m:43",&out)==RESULT_MULTIPART);
 assert(classify_result("12 abc",&out)==RESULT_COUNTER&&strcmp(out.text,"12")==0);
 assert(classify_result("FF",&out)==RESULT_HEX_COUNTER&&strcmp(out.text,"255")==0);
 assert(classify_result("0x10",&out)==RESULT_UNKNOWN&&strcmp(out.text,"U")==0);
 assert(classify_result("-1.5e2",&out)==RESULT_FLOAT);return 0;}
''')

run('maintenance-script-log-contract', '#include "common.h"\n#include "spine.h"\n' + function(s, 'static const char *script_log_name(') + '''
int main(void){char label[64];assert(strcmp(script_log_name("/path/script --password=fixture",label,sizeof(label)),"/path/script")==0);return 0;}
''')

# Compile session construction itself with only the network-open/response calls
# replaced. All key derivation and protocol selection uses the native library.
source = r'''#include "common.h"
#include "spine.h"
static int level,opens;
static size_t auth_length,priv_length;
static unsigned char auth_key[USM_AUTH_KU_LEN];
static int replies,reply_phase;
static struct snmp_session active_request_session;
static struct snmp_session *capture_session(void *session){(void)session;active_request_session.version=SNMP_VERSION_3;return &active_request_session;}
static int capture_response(void *session,struct snmp_pdu *request,struct snmp_pdu **response){oid name[]={1,3,6,1,2,1,1,3,0};long value=42;(void)session;replies++;snmp_free_pdu(request);
 if(reply_phase==2){oid row[]={1,3,6,1,2,1,2,2,1,1,1};*response=snmp_pdu_create(SNMP_MSG_RESPONSE);assert(*response);(*response)->errstat=SNMP_ERR_NOERROR;(*response)->errindex=0;
  /* one row, then the agent reports endOfMibView for the next OID */
  if(replies==1)snmp_pdu_add_variable(*response,row,11,ASN_INTEGER,(const unsigned char*)&value,sizeof(value));
  else snmp_pdu_add_variable(*response,row,11,SNMP_ENDOFMIBVIEW,NULL,0);
  return STAT_SUCCESS;}
*response=snmp_pdu_create(SNMP_MSG_RESPONSE);assert(*response);(*response)->errstat=SNMP_ERR_GENERR;(*response)->errindex=reply_phase;snmp_pdu_add_variable(*response,name,9,ASN_INTEGER,(const unsigned char*)&value,sizeof(value));snmp_pdu_add_variable(*response,name,9,ASN_INTEGER,(const unsigned char*)&value,sizeof(value));return STAT_SUCCESS;}
static void *capture_open(struct snmp_session *session){level=session->securityLevel;auth_length=session->securityAuthKeyLen;priv_length=session->securityPrivKeyLen;memcpy(auth_key,session->securityAuthKey,sizeof(auth_key));opens++;return (void*)1;}
#define snmp_sess_session capture_session
#define snmp_sess_synch_response capture_response
#define snmp_sess_open capture_open
#include "snmp.c"
#undef snmp_sess_open
int fixture_sem_trywait(sem_t *value){(void)value;return 0;}
int fixture_sem_post(sem_t *value){(void)value;return 0;}
extern int *debug_devices;
static void *open_case(char *auth,char *password,char *priv,char *private_password,int timeout){return snmp_host_init(1,"127.0.0.1",3,"","fixture",password,auth,private_password,priv,"","",161,timeout);}
int main(void){static int devices[100];char password[]="authpass123";int count;debug_devices=devices;init_mutexes();set.stdout_notty=set.stderr_notty=TRUE;
 assert(open_case("[None]","","[None]","",500)!=NULL&&level==SNMP_SEC_LEVEL_NOAUTH);
 assert(open_case("SHA",password,"[None]","",500)!=NULL&&level==SNMP_SEC_LEVEL_AUTHNOPRIV&&auth_length>0);assert(strcmp(password,"authpass123")==0);
 assert(open_case("SHA",password,"AES","privpass123",500)!=NULL&&level==SNMP_SEC_LEVEL_AUTHPRIV&&auth_length>0&&priv_length>0);
 count=opens;assert(open_case("[None]","","AES","privpass123",500)==NULL&&opens==count);
 assert(open_case("bogus","","[None]","",500)==NULL&&opens==count);
 assert(open_case("",password,"[None]","",500)==NULL&&opens==count);
 assert(open_case("SHA",password,"","privpass123",500)==NULL&&opens==count);
 assert(open_case("SHA",password,"[None]","",0)==NULL&&opens==count);
 assert(open_case("[None]",password,"[None]","",500)!=NULL&&level==SNMP_SEC_LEVEL_NOAUTH);
 {host_t host={0};target_t items[2]={0};snmp_oids_t oids[2]={0};host.snmp_session=(void*)1;strcpy(oids[0].oid,".1.3.6.1.2.1.1.3.0");strcpy(oids[1].oid,".1.3.6.1.2.1.1.3.0");
 snmp_get_multi(&host,items,oids,2);assert(host.snmp_status==STAT_ERROR&&strcmp(oids[0].result,"U")==0&&strcmp(oids[1].result,"U")==0);
 reply_phase=1;replies=0;memset(oids[0].result,0,sizeof(oids[0].result));memset(oids[1].result,0,sizeof(oids[1].result));snmp_get_multi(&host,items,oids,2);assert(replies<=2&&strcmp(oids[0].result,"U")==0&&strcmp(oids[1].result,"U")==0);
 reply_phase=2;replies=0;assert(snmp_count(&host,".1.3.6.1.2.1.2.2.1.1")==1&&replies==2);
 }return 0;}
'''
path = out / "snmp-security-contract.c"
path.write_text(source)
spine_object = out / "spine-fixture.o"
subprocess.run([*compiler, *flags, "-Dmain=fixture_spine_main", "-c", str(root / "spine.c"), "-o", str(spine_object)], check=True)
objects = [str(root / (name + ".o")) for name in ["sql", "util", "locks", "nft_popen", "php", "ping", "keywords", "error", "poller"]]
executable = out / "snmp-security-contract"
subprocess.run([*compiler, *flags, str(path), str(spine_object), *objects,
                *make_variable("LDFLAGS"), *make_variable("LIBS"), "-o", str(executable)], check=True)
subprocess.run([str(executable)], check=True, timeout=20)
print("maintenance-snmp-security-and-error-contracts: passed")

sql = (root / 'sql.c').read_text()
run('maintenance-required-tls-contract', '#include "common.h"\n#include "spine.h"\n#include <setjmp.h>\n' + '''
config_t set;static int options,fail_option;static jmp_buf failed;
int mysql_options(MYSQL *mysql,enum mysql_option option,const void *value){(void)mysql;(void)option;assert(value);options++;return fail_option;}
void die(const char *format,...){(void)format;longjmp(failed,1);}
''' + function(sql, 'static int db_tls_fallback_first(') + '\n' + function(sql, 'static int db_tls_requested(') + '\n' + function(sql, 'static int db_tls_required(') + '\n' + function(sql, 'static void db_require_tls(') + '''
int main(void){MYSQL mysql;set.db_ssl=0;set.db_ssl_required=1;db_require_tls(&mysql,LOCAL,"db.example","");assert(options==0);
 /* DB_UseSSL alone keeps the 1.2.31 plaintext fallback */
 set.db_ssl=1;set.db_ssl_required=0;db_require_tls(&mysql,LOCAL,"db.example","");assert(options==0&&!db_tls_required(LOCAL,"db.example"));
 set.rdb_ssl=1;db_require_tls(&mysql,REMOTE,"db.example","");assert(options==0);
 set.db_ssl_required=set.rdb_ssl_required=1;set.rdb_ssl=0;
 set.db_ssl=1;db_require_tls(&mysql,LOCAL,"db.example","");assert(options==1);
 set.db_ssl=1;db_require_tls(&mysql,LOCAL,"db.example","/etc/ca.pem");assert(options==2);
 set.rdb_ssl=1;db_require_tls(&mysql,REMOTE,"db.example","");assert(options==3);
 db_require_tls(&mysql,LOCAL,NULL,"");db_require_tls(&mysql,LOCAL,"localhost","");assert(options==3);
 assert(!db_tls_required(LOCAL,NULL)&&!db_tls_required(LOCAL,"localhost")&&db_tls_required(LOCAL,"127.0.0.1"));
 fail_option=1;if(setjmp(failed)==0){db_require_tls(&mysql,LOCAL,"db.example","");assert(0);}return 0;}
''')

# Every connection attempt must start from a fresh handle with the TLS policy
# applied, and a plaintext session must never be accepted when TLS is required.
connect_stubs = '''
#define mysql_init fixture_mysql_init
#define mysql_options fixture_mysql_options
#define mysql_real_connect fixture_mysql_real_connect
#define mysql_close fixture_mysql_close
#define mysql_errno fixture_mysql_errno
#define mysql_error fixture_mysql_error
#define mysql_get_ssl_cipher fixture_mysql_get_ssl_cipher
'''
run('maintenance-connect-retry-tls-contract', '#include "common.h"\n#include "spine.h"\n#include <setjmp.h>\n#include <sys/wait.h>\n' + connect_stubs + '''
config_t set;static jmp_buf failed;
static int inits,tls_options,connects,closes,first_error,have_cipher;
MYSQL *mysql_init(MYSQL *mysql){inits++;return mysql;}
int mysql_options(MYSQL *mysql,enum mysql_option option,const void *value){(void)mysql;(void)value;
#ifdef HAS_MYSQL_OPT_SSL_MODE
 if(option==MYSQL_OPT_SSL_MODE)tls_options++;
#else
 if(option==MYSQL_OPT_SSL_ENFORCE)tls_options++;
#endif
 return 0;}
MYSQL *mysql_real_connect(MYSQL *mysql,const char *host,const char *user,const char *pass,const char *db,unsigned int port,const char *sock,unsigned long flags){
 (void)host;(void)user;(void)pass;(void)db;(void)port;(void)sock;(void)flags;errno=0;return ++connects==1?NULL:mysql;}
void mysql_close(MYSQL *mysql){(void)mysql;closes++;}
unsigned int mysql_errno(MYSQL *mysql){(void)mysql;return first_error;}
const char *mysql_error(MYSQL *mysql){(void)mysql;return "fixture";}
const char *mysql_get_ssl_cipher(MYSQL *mysql){(void)mysql;return have_cipher?"AES":NULL;}
/* die() ends the process, as in production; the exit status carries the
 * retry checks out of the child that runs the refused connection. */
void die(const char *format,...){(void)format;exit(inits==2&&tls_options==2&&closes>=2?3:4);}
int usleep(useconds_t usec){(void)usec;return 0;}
unsigned int sleep(unsigned int seconds){(void)seconds;return 0;}
static int warnings;
int spine_log(const char *format,...){if(strstr(format,"fell back to plaintext"))warnings++;return TRUE;}
static void fixture_exit(int status){(void)status;longjmp(failed,1);}
#define exit fixture_exit
''' + function(sql, 'static int db_tls_fallback_first(') + '\n' + function(sql, 'static int db_tls_requested(') + '\n' + function(sql, 'static int db_tls_required(') + '\n' + function(sql, 'static void db_require_tls(') + '\n' + function(sql, 'static void db_prepare_handle(') + '\n' + function(sql, 'void db_connect(') + '''
static void reset(int error){inits=tls_options=connects=closes=warnings=0;first_error=error;have_cipher=0;}
int main(void){MYSQL mysql;pid_t child;int status;
 snprintf(set.db_host,sizeof(set.db_host),"%s","db.example");set.poller_id=1;set.db_ssl=1;
 /* without DB_SSL_Required a plaintext session is accepted, as in 1.2.31,
  * and a handshake failure is retried */
 reset(2013);db_connect(LOCAL,&mysql);assert(connects==2&&inits==2&&tls_options==0);
 /* the plaintext fallback is logged once per process and connection type,
  * not for every pooled connection of every cycle */
 assert(warnings==1);
 reset(2026);db_connect(LOCAL,&mysql);assert(connects==2&&warnings==0);
 snprintf(set.rdb_host,sizeof(set.rdb_host),"%s","db.example");set.rdb_ssl=1;
 reset(2013);db_connect(REMOTE,&mysql);assert(connects==2&&warnings==1);
 reset(2013);have_cipher=1;db_connect(LOCAL,&mysql);assert(warnings==0);
 set.db_ssl_required=1;
 /* a transient failure, then a plaintext session: the retry must have the TLS
  * policy applied again and the session must be refused.  Unwinding out of
  * die() with longjmp would abandon db_connect()'s allocations, so the
  * refusal runs in a child that exits there instead. */
 reset(2013);fflush(stdout);child=fork();assert(child>=0);
 if(child==0){db_connect(LOCAL,&mysql);_exit(5);}
 assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==3);
 /* a TLS handshake failure is final */
 reset(2026);if(setjmp(failed)==0){db_connect(LOCAL,&mysql);}
 assert(connects==1&&inits==1);
 return 0;}
''')

# A DB_Host that names a socket file connects through it, and the copy of
# the setting is freed whether it ends up as the host or the socket.
run('maintenance-connect-socket-contract', '#include "common.h"\n#include "spine.h"\n#include <sys/socket.h>\n#include <sys/un.h>\n' + connect_stubs + '''
config_t set;static int outstanding;static char used_socket[256];static const char *used_host;
static char *fixture_strdup(const char *value){char *copy=strdup(value);if(copy)outstanding++;return copy;}
static void fixture_free(void *pointer){if(pointer)outstanding--;free(pointer);}
MYSQL *mysql_init(MYSQL *mysql){return mysql;}
int mysql_options(MYSQL *mysql,enum mysql_option option,const void *value){(void)mysql;(void)option;(void)value;return 0;}
MYSQL *mysql_real_connect(MYSQL *mysql,const char *host,const char *user,const char *pass,const char *db,unsigned int port,const char *sock,unsigned long flags){
 (void)user;(void)pass;(void)db;(void)port;(void)flags;used_host=host;snprintf(used_socket,sizeof(used_socket),"%s",sock?sock:"");return mysql;}
void mysql_close(MYSQL *mysql){(void)mysql;}
unsigned int mysql_errno(MYSQL *mysql){(void)mysql;return 0;}
const char *mysql_error(MYSQL *mysql){(void)mysql;return "fixture";}
const char *mysql_get_ssl_cipher(MYSQL *mysql){(void)mysql;return NULL;}
void die(const char *format,...){(void)format;abort();}
int spine_log(const char *format,...){(void)format;return TRUE;}
#define strdup fixture_strdup
#define free fixture_free
''' + function(sql, 'static int db_tls_requested(') + '\n' + function(sql, 'static int db_tls_required(') + '\n' + function(sql, 'static int db_tls_expected(') + '\n' + function(sql, 'static void db_require_tls(') + '\n' + function(sql, 'static void db_prepare_handle(') + '\n' + function(sql, 'static int db_tls_fallback_first(') + '\n' + function(sql, 'void db_connect(') + '''
int main(void){MYSQL mysql;struct sockaddr_un address;int listener;int poller;
 memset(&address,0,sizeof(address));address.sun_family=AF_UNIX;
 snprintf(address.sun_path,sizeof(address.sun_path),"%s","''' + str(out / 'db.sock') + '''");
 listener=socket(AF_UNIX,SOCK_STREAM,0);assert(listener>=0&&bind(listener,(struct sockaddr *)&address,sizeof(address))==0);
 for(poller=1;poller<=2;poller++){
  set.poller_id=poller;snprintf(set.db_host,sizeof(set.db_host),"%s",address.sun_path);
  db_connect(LOCAL,&mysql);assert(used_host==NULL&&strcmp(used_socket,address.sun_path)==0&&outstanding==0);
  snprintf(set.db_host,sizeof(set.db_host),"%s","db.example:/run/mysqld.sock");
  db_connect(LOCAL,&mysql);assert(strcmp(used_socket,"/run/mysqld.sock")==0&&outstanding==0);}
 /* a regular file at the DB_Host path is a host name, not a socket, and
  * does not exempt the connection from DB_SSL_Required */
 {const char *regular="''' + str(out / 'db.file') + '''";FILE *f=fopen(regular,"w");assert(f);fclose(f);
  set.poller_id=1;snprintf(set.db_host,sizeof(set.db_host),"%s",regular);
  db_connect(LOCAL,&mysql);assert(used_host!=NULL&&used_socket[0]=='\\0'&&outstanding==0);
  set.db_ssl=1;set.db_ssl_required=1;assert(db_tls_expected(LOCAL));
  snprintf(set.db_host,sizeof(set.db_host),"%s",address.sun_path);assert(!db_tls_expected(LOCAL));
  set.db_ssl=0;set.db_ssl_required=0;unlink(regular);}
 close(listener);unlink(address.sun_path);return 0;}
''')

util = (root / 'util.c').read_text()
a = util.index('static struct {')
b = util.index('} opttable[256];', a) + len('} opttable[256];')
run('maintenance-option-capacity-contract', '#include "common.h"\n#include "spine.h"\n#include <setjmp.h>\n' + '''
static jmp_buf rejected;static int nopts;
void die(const char *format,...){(void)format;longjmp(rejected,1);}
''' + util[a:b] + '\n' + function(util, 'void set_option(') + '''
int main(void){int i;for(i=0;i<256;i++)set_option("fixture","value");if(setjmp(rejected)==0){set_option("fixture","value");assert(0);}return 0;}
''')

sql = (root / 'sql.c').read_text()
run('maintenance-sql-log-contract', '#include "common.h"\n#include "spine.h"\n#include <setjmp.h>\n' + '''
config_t set;static char logs[LRG_BUFSIZE];static jmp_buf stopped;
int spine_log(const char *format,...){va_list args;size_t used=strlen(logs);va_start(args,format);vsnprintf(logs+used,sizeof(logs)-used,format,args);va_end(args);return TRUE;}
int mysql_query(MYSQL *mysql,const char *query){(void)mysql;(void)query;return 1;}
unsigned int mysql_errno(MYSQL *mysql){(void)mysql;return 1064;}
const char *mysql_error(MYSQL *mysql){(void)mysql;return "fixture_sql_secret";}
const char *mysql_sqlstate(MYSQL *mysql){(void)mysql;return "42000";}
MYSQL_RES *mysql_store_result(MYSQL *mysql){(void)mysql;return NULL;}
int db_reconnect(MYSQL *mysql,int type,int error,char *location){(void)mysql;(void)type;(void)error;(void)location;return FALSE;}
int usleep(useconds_t usec){(void)usec;return 0;}
void die(const char *format,...){(void)format;longjmp(stopped,1);}
static void fixture_exit(int status){assert(status==1);longjmp(stopped,1);}
#define exit fixture_exit
''' + function(sql, 'static const char *sql_skip_space(') + '\n' + function(sql, 'static int sql_word_is(') + '\n' + function(sql, 'static const char *sql_target_table(') + '\n' + function(sql, 'static void sql_statement_label(') + '\n' + function(sql, 'static void log_sql_statement(') + '\n' + function(sql, 'static void db_retry_disconnected(') + '\n' + function(sql, 'int db_insert(') + '\n' + function(sql, 'MYSQL_RES *db_query(') + '''
int main(void){MYSQL mysql;set.log_level=POLLER_VERBOSITY_DEVDBG;
 assert(!db_insert(&mysql,LOCAL,"INSERT INTO settings(name,value) VALUES('password','fixture_sql_secret')"));
 if(setjmp(stopped)==0){db_query(&mysql,LOCAL,"SELECT fixture_sql_secret");assert(0);}
 assert(strstr(logs,"1064")!=NULL);assert(strstr(logs,"42000")!=NULL);assert(strstr(logs,"Statement:'INSERT settings'")!=NULL);assert(strstr(logs,"fixture_sql_secret")==NULL);return 0;}
''')


# Transport-qualified device names must resolve to the address family of the
# address itself, not fail the lookup because of the prefix or the port.
ping_source = (root / "ping.c").read_text()
util_source = (root / "util.c").read_text()
run('maintenance-address-type-contract', '#include "common.h"\n#include "spine.h"\n#include "ping.h"\n' + '''
config_t set;
int spine_log(const char *format,...){(void)format;return TRUE;}
''' + function(util_source, 'int char_count(') + '\n' + function(ping_source, 'static int split_host_spec(') + '\n' + function(ping_source, 'static const char *ping_address(') + '\n' + function(ping_source, 'int get_address_type(') + '''
int main(void){host_t host;const char *ipv4[]={"127.0.0.2","tcp:127.0.0.2","tcp:127.0.0.2:8080","UDP:127.0.0.2:161"};size_t i;
 memset(&host,0,sizeof(host));
 for(i=0;i<sizeof(ipv4)/sizeof(ipv4[0]);i++){snprintf(host.hostname,sizeof(host.hostname),"%s",ipv4[i]);assert(get_address_type(&host)==SPINE_IPV4);}
 snprintf(host.hostname,sizeof(host.hostname),"%s","[::1]");assert(get_address_type(&host)!=SPINE_IPV4);return 0;}
''')

util = (root / 'util.c').read_text()
trims = '\n'.join(function(util, name) for name in ('char *rtrim(', 'char *ltrim(', 'char *trim('))
run('maintenance-numeric-contract', '#include "common.h"\n#include "spine.h"\n' + trims + '\n' + function(util, 'int is_numeric(') + '''
static char buffer[64];
static int numeric(const char *text){snprintf(buffer,sizeof(buffer),"%s",text);return is_numeric(buffer);}
int main(void){
 /* padding is trimmed in place, so the stored value matches cmd.php's trim() */
 assert(numeric(" 12")&&strcmp(buffer,"12")==0);assert(numeric("\\t 12 \\n")&&strcmp(buffer,"12")==0);
 assert(numeric(" -1.5")&&strcmp(buffer,"-1.5")==0);assert(numeric("12 ")&&numeric("1e3")&&numeric(".5"));
 /* a counter above the long range is still a value */
 assert(numeric("18446744073709551615"));
 /* a leading quote keeps the strip_alpha() path that stores 12 */
 assert(!numeric("\\"12\\"")&&!numeric(" ")&&!numeric("")&&!numeric(" 12 abc")&&!numeric("00 1A"));return 0;}
''')

# Every caller stores hex through hex_result(), which prints unsigned; "%lld"
# printed an all-FF counter as -1.
assert 'hex2dec(' not in (root / 'poller.c').read_text()
util = (root / 'util.c').read_text()
hexes = 'static int hex_digit(int c);\n' + function(util, 'static bool hex_value(') + '\n' + function(util, 'int is_hexadecimal(') + '\n' + function(util, 'void hex_result(') + '\n' + function(util, 'static int hex_digit(int c) {')
run('maintenance-hex-contract', '#include "common.h"\n#include "spine.h"\n' + hexes + '''
static char out[32];
static const char *convert(const char *text){hex_result(out,sizeof(out),text);return out;}
int main(void){
 assert(strcmp(convert("ff ff ff ff ff ff ff ff"),"18446744073709551615")==0);
 /* above 2^53 a double cannot hold the exact value */
 assert(strcmp(convert("20 00 00 00 00 00 00 01"),"2305843009213693953")==0);
 assert(strcmp(convert("\\"00 1A\\""),"26")==0);
 /* wider than 64 bits: U, not a numeric prefix from the non-hex path */
 assert(strcmp(convert("01 ff ff ff ff ff ff ff ff"),"U")==0);
 assert(is_hexadecimal("00 1A 2B",TRUE)&&is_hexadecimal("\\"00 1A\\"",TRUE)&&is_hexadecimal("ff ff ff ff ff ff ff ff",TRUE));
 /* hex2dec() would turn these into 0, so they take the non-hex path */
 assert(!is_hexadecimal("2024-01-05",TRUE)&&!is_hexadecimal("00-1A-2B",TRUE)&&!is_hexadecimal("00:1A 2B",TRUE));
 assert(is_hexadecimal("ff ff ff ff ff ff ff ff ff",TRUE)&&!is_hexadecimal("ab",TRUE)&&!is_hexadecimal(NULL,TRUE));return 0;}
''')

# Every SNMP batch flush, including the one forced by a change of SNMP
# settings, must store U for a counter after an agent restart.
poller = (root / 'poller.c').read_text()
util = (root / 'util.c').read_text()
loops = []
cursor = 0
while True:
    cursor = poller.find('for (j = 0; j < num_oids; j++) {', cursor)
    if cursor < 0:
        break
    loops.append(braced(poller, cursor))
    cursor += 1
assert len(loops) == 3
flushes = ''.join('static void flush%d(host_t *host,target_t *poller_items,snmp_oids_t *snmp_oids,int num_oids,int spike_kill){int j,errors=0,host_id=1,host_thread=1;int *buf_size=NULL,*buf_errors=NULL;char *error_string=NULL;char temp_result[RESULTS_BUFFER];double thread_start=0,thread_end=0;\n%s\n(void)errors;(void)thread_end;}\n' % (n, loop) for n, loop in enumerate(loops))
run('maintenance-snmp-flush-contract', '#include "common.h"\n#include "spine.h"\nconfig_t set;\n' + '''
int spine_log(const char *format,...){(void)format;return TRUE;}
int is_debug_device(int id){(void)id;return FALSE;}
double get_time_as_double(void){return 0;}
void buffer_output_errors(char *e,int *s,int *b,int d,int t,int l,bool f){(void)e;(void)s;(void)b;(void)d;(void)t;(void)l;(void)f;}
static void normalize_poll_result(char *text,size_t capacity){(void)text;(void)capacity;}
''' + '\n'.join(function(util, name) for name in ('char *rtrim(', 'char *ltrim(', 'char *trim(', 'int is_numeric(', 'char *strip_alpha(', 'static int hex_digit(int c) {')) + '\nstatic int hex_digit(int c);\n' + function(util, 'static bool hex_value(') + '\n' + function(util, 'int is_hexadecimal(') + '\n' + function(util, 'void hex_result(') + '\n' + function(poller, 'static void spike_kill_result(') + '\n' + function(poller, 'int is_multipart_output(') + '\n' + function(poller, 'int validate_result(') + '\n' + flushes + '''
typedef void (*flush_t)(host_t*,target_t*,snmp_oids_t*,int,int);
int main(void){flush_t flush[]={flush0,flush1,flush2};size_t n;
 for(n=0;n<3;n++){host_t host={0};target_t items[3]={0};snmp_oids_t oids[3]={0};int i;
  const char *values[]={"42","a:1 b:2"};
  for(i=0;i<2;i++){oids[i].array_position=i;strcpy(oids[i].result,values[i]);}
  flush[n](&host,items,oids,2,TRUE);
  assert(strcmp(items[0].result,"U")==0);assert(strcmp(items[1].result,"a:1 b:2")==0);
  /* a date is not hex: it is stored as U, never as 0. Without the spike
   * kill, so the U can only come from the hex check. */
  strcpy(oids[0].result,"2024-01-05");flush[n](&host,items,oids,1,FALSE);assert(strcmp(items[0].result,"U")==0);
  strcpy(oids[0].result,"42");flush[n](&host,items,oids,1,FALSE);assert(strcmp(items[0].result,"42")==0);}
 return 0;}
''')

# The script and Script Server actions apply the same restart check as SNMP.
a = poller.index('\t\t\tcase POLLER_ACTION_SCRIPT: /* execute script file */')
b = poller.index('\t\t\tdefault: /* unknown action, generate error */', a)
actions = poller[a:b]
run('maintenance-script-spike-contract', '#include "common.h"\n#include "spine.h"\nconfig_t set;\nstatic const char *reply;\n' + '''
int spine_log(const char *format,...){(void)format;return TRUE;}
void die(const char *format,...){(void)format;abort();}
int is_debug_device(int id){(void)id;return FALSE;}
double get_time_as_double(void){return 0;}
void buffer_output_errors(char *e,int *s,int *b,int d,int t,int l,bool f){(void)e;(void)s;(void)b;(void)d;(void)t;(void)l;(void)f;}
static void normalize_poll_result(char *text,size_t capacity){(void)text;(void)capacity;}
int php_get_process(void){return 0;}
char *php_cmd(const char *command,int process){(void)command;(void)process;return strdup(reply);}
char *exec_poll(host_t *host,char *command,int id,char *type){(void)host;(void)command;(void)id;(void)type;return strdup(reply);}
''' + '\n'.join(function(util, name) for name in ('char *rtrim(', 'char *ltrim(', 'char *trim(', 'int is_numeric(', 'char *strip_alpha(', 'static int hex_digit(int c) {')) + '\nstatic int hex_digit(int c);\n' + function(util, 'static bool hex_value(') + '\n' + function(util, 'int is_hexadecimal(') + '\n' + function(util, 'void hex_result(') + '\n' + function(poller, 'static const char *script_log_name(') + '\n' + function(poller, 'static void spike_kill_result(') + '\n' + function(poller, 'int is_multipart_output(') + '\n' + function(poller, 'int validate_result(') + '''
static const char *poll(int action,const char *output,int spike_kill){static target_t poller_items[1];host_t h={0};host_t *host=&h;
 int i=0,host_id=1,host_thread=1,errors=0,php_process;int *buf_size=NULL,*buf_errors=NULL;char *error_string=NULL;
 char temp_result[RESULTS_BUFFER];char script[SMALL_BUFSIZE];char *poll_result;double thread_start=0,thread_end=0;
 reply=output;memset(poller_items,0,sizeof(poller_items));strcpy(poller_items[0].arg1,"/bin/true");
 switch(action){
''' + actions + '''
 }
 (void)host;(void)errors;(void)php_process;(void)thread_end;return poller_items[0].result;}
int main(void){int actions[]={POLLER_ACTION_SCRIPT,POLLER_ACTION_PHP_SCRIPT_SERVER};size_t n;
 for(n=0;n<2;n++){
  assert(strcmp(poll(actions[n],"42\\n",TRUE),"U")==0);
  assert(strcmp(poll(actions[n],"a:1 b:2",TRUE),"a:1 b:2")==0);
  assert(strcmp(poll(actions[n],"42",FALSE),"42")==0);}
 return 0;}
''')

# Device 0 belongs only to the process whose host range or list includes 0.
spine = (root / 'spine.c').read_text()
run('maintenance-device-zero-contract', '#include "common.h"\n#include "spine.h"\nconfig_t set;\n' + function(spine, 'static bool device_0_selected(') + '''
static int selected(int first,const char *list){set.start_host_id=first;snprintf(set.host_id_list,sizeof(set.host_id_list),"%s",list);return device_0_selected();}
int main(void){
 assert(selected(-1,"")&&selected(0,"")&&!selected(1,"")&&!selected(25,""));
 assert(selected(-1,"0")&&selected(-1,"5,0")&&selected(-1,"0,5")&&selected(-1,"1,0,2"));
 assert(!selected(-1,"10")&&!selected(-1,"5,10,20")&&!selected(0,"1,2"));return 0;}
''')

# The worker launch sequence of main(), with only the semaphore, thread,
# clock and lock primitives substituted.
spine = (root / 'spine.c').read_text()
a = spine.index('\t\t/* Launching stops one second before')
b = spine.index('\n\t}\n\n\t/* wait for all threads to', a)
launch = spine[a:b]
run('maintenance-thread-launch-contract', '#include "common.h"\n#include "spine.h"\n' + '''
config_t set;sem_t available_threads;double start_time,total_time;static poller_thread_t *slots[1];poller_thread_t **details=slots;static int counter_result;
static double now;static int held,creates,eagain,create_error,available_posts,init_posts,available_ok,init_ok,errored;
static int sleeps,released_after;
/* released_after counts the waits a permit takes to be posted; a blocking
 * wait returns on the post, a try-acquire only sees it on a later poll. */
__attribute__((unused)) static int fixture_trywait(sem_t *s){if(s==&available_threads?available_ok:init_ok)return 0;if(s==&available_threads&&released_after&&--released_after==0)return 0;errno=EAGAIN;return -1;}
__attribute__((unused)) static int fixture_timedwait(sem_t *s,const struct timespec *until){if(s==&available_threads?available_ok:init_ok)return 0;if(s==&available_threads&&released_after){released_after=0;return 0;}
 now=until->tv_sec+until->tv_nsec/1e9;errno=ETIMEDOUT;return -1;}
static int fixture_post(sem_t *s){if(s==&available_threads)available_posts++;else init_posts++;return 0;}
static int fixture_getvalue(sem_t *s,int *v){(void)s;*v=0;return 0;}
static int fixture_create(pthread_t *t,const pthread_attr_t *a,void *(*f)(void *),void *arg){(void)t;(void)a;(void)f;(void)arg;creates++;if(eagain){eagain--;return EAGAIN;}return create_error;}
static int fixture_usleep(useconds_t usec){now+=usec/1000000.0;sleeps++;return 0;}
double get_time_as_double(void){return now;}
/* a non-recursive mutex: locking it twice from one thread deadlocks */
void thread_mutex_lock(int id){(void)id;assert(!held);held=1;}
void thread_mutex_unlock(int id){(void)id;assert(held);held=0;}
int spine_log(const char *format,...){if(strstr(format,"errored with"))errored++;return TRUE;}
void *child(void *arg){return arg;}
#define sem_trywait fixture_trywait
#define sem_timedwait fixture_timedwait
#define sem_post fixture_post
#define sem_getvalue fixture_getvalue
#define pthread_create fixture_create
#define usleep fixture_usleep
''' + function(spine, 'static int spine_sem_wait(') + '''
static int canexit_result;
static int launch(int current_thread){int host_id=1,canexit=FALSE,change_host=TRUE,device_counter=0,thread_status=0,a_threads_value=0;
 pthread_t threads[1];pthread_attr_t attr;sem_t thread_init_sem;poller_thread_t *poller_details=calloc(1,sizeof(*poller_details));assert(poller_details);memset(&attr,0,sizeof(attr));
 if(current_thread==1)details[0]=poller_details;
''' + launch + '''
 (void)a_threads_value;counter_result=device_counter;canexit_result=canexit;
 /* a first partition skipped at the deadline is dropped from details[] and freed by the launch code */
 if(current_thread==1&&details[0]!=NULL){assert(details[0]==poller_details);free(poller_details);details[0]=NULL;}
 return thread_status;}
static void reset(void){now=start_time=total_time=0;held=creates=eagain=create_error=available_posts=init_posts=errored=sleeps=released_after=0;available_ok=init_ok=1;set.poller_interval=10;set.threads=4;set.exit_code=0;details[0]=NULL;}
int main(void){
 /* EAGAIN retries the create without taking a lock again */
 reset();eagain=1;assert(launch(1)==0&&creates==2&&!held&&init_posts==1&&available_posts==0&&set.exit_code==0);
 /* EAGAIN retries end at the launch deadline, returning the permits */
 reset();eagain=100000;assert(launch(1)==EAGAIN&&canexit_result&&now>=set.poller_interval-1&&creates<100000&&init_posts==1&&available_posts==1&&set.exit_code==EXIT_FAILURE);
 /* a failed create releases the init slot and the worker permit */
 reset();create_error=EPERM;assert(launch(2)==EPERM&&creates==1&&!held&&init_posts==1&&available_posts==1&&set.exit_code==EXIT_FAILURE);
 /* the failed device still consumes its row, so the next device gets a record of its own */
 assert(counter_result==1);
 reset();assert(launch(1)==0&&counter_result==1);
 /* the soft deadline, one second early, stops launching like the hard one */
 reset();available_ok=0;launch(1);assert(canexit_result&&!creates&&now<set.poller_interval&&available_posts==0);
 /* the skipped device is not polled: Strict_Mode exits non-zero, and the
  * device is reported as a thread that did not run */
 assert(set.exit_code==EXIT_FAILURE&&details[0]==NULL);
 /* the init wait counts its polls, so the soft deadline fires there too,
  * the taken worker permit is returned, and EAGAIN is not an error */
 reset();init_ok=0;launch(1);assert(canexit_result&&!creates&&now<set.poller_interval&&available_posts==1&&!errored&&set.exit_code==EXIT_FAILURE);
 /* a permit released during the wait starts the launch without a sleep */
 reset();available_ok=0;released_after=3;assert(launch(1)==0&&creates==1&&!canexit_result);
#if defined(_POSIX_TIMEOUTS) && _POSIX_TIMEOUTS > 0
 assert(sleeps==0);
#endif
 return 0;}
''')

# The completion wait of main() ends when the last worker posts its permit
# and signals LOCK_THDET, not on the next half-second poll; the polling
# interval still bounds it.
a = spine.index('\tthread_mutex_lock(LOCK_THDET);\n\tsem_getvalue(&available_threads, &a_threads_value);\n\twhile')
b = spine.index('\tthread_mutex_unlock(LOCK_THDET);\n', spine.index('\n\t}\n', a)) + len('\tthread_mutex_unlock(LOCK_THDET);\n')
wait = spine[a:b]
run('maintenance-completion-wait-contract', '#include "common.h"\n#include "spine.h"\n' + """
config_t set;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static pthread_mutex_t count_lock=PTHREAD_MUTEX_INITIALIZER;static int permits;
static int fixture_getvalue(sem_t *s,int *v){(void)s;pthread_mutex_lock(&count_lock);*v=permits;pthread_mutex_unlock(&count_lock);return 0;}
static int fixture_post(sem_t *s){(void)s;pthread_mutex_lock(&count_lock);permits++;pthread_mutex_unlock(&count_lock);return 0;}
#define sem_getvalue fixture_getvalue
#define sem_post fixture_post
double get_time_as_double(void){struct timeval now;gettimeofday(&now,NULL);return now.tv_sec+now.tv_usec/1e6;}
void thread_mutex_lock(int id){(void)id;pthread_mutex_lock(&lock);}
void thread_mutex_unlock(int id){(void)id;pthread_mutex_unlock(&lock);}
pthread_mutex_t *get_lock(int id){(void)id;return &lock;}
pthread_cond_t *get_cond(int id){(void)id;return &cond;}
int spine_log(const char *format,...){(void)format;return TRUE;}
sem_t available_threads;
""" + function((root / 'poller.c').read_text(), 'void child_cleanup_thread(') + """
static void *worker(void *arg){usleep(*(int *)arg);child_cleanup_thread(NULL);return NULL;}
static double wait_for(int workers,int finish_us){int a_threads_value,i;double begin_time=get_time_as_double(),cur_time;pthread_t t[8];
 set.threads=workers;permits=0;set.exit_code=0;
 for(i=0;i<workers;i++)assert(pthread_create(&t[i],NULL,worker,&finish_us)==0);
""" + wait + """
 for(i=0;i<workers;i++)pthread_join(t[i],NULL);(void)cur_time;return get_time_as_double()-begin_time;}
int main(void){double took;
 set.poller_interval=60;
 /* the wait ends with the workers, inside the former 500 ms step even on a slow runner */
 took=wait_for(4,50000);assert(took<0.45&&set.exit_code==0);
 /* nothing to wait for */
 took=wait_for(0,0);assert(took<0.1);
 /* the polling interval still ends the wait for a worker that does not finish */
 set.poller_interval=0;took=wait_for(1,1200000);assert(set.exit_code==EXIT_FAILURE);
 return 0;}
""")

# A reconnected session gets the same sql_mode adjustments as a pooled one.
sql = (root / 'sql.c').read_text()
run('maintenance-session-mode-contract', '#include "common.h"\n#include "spine.h"\n' + '''
config_t set;pool_t *db_pool_local,*db_pool_remote;
static char pooled[LRG_BUFSIZE],reconnected[LRG_BUFSIZE];static unsigned long thread_id=1;static int insert_types;
int spine_log(const char *format,...){(void)format;return TRUE;}
void die(const char *format,...){(void)format;abort();}
unsigned int sleep(unsigned int seconds){(void)seconds;return 0;}
unsigned long mysql_thread_id(MYSQL *mysql){(void)mysql;return thread_id;}
int mysql_ping(MYSQL *mysql){(void)mysql;thread_id++;return 0;}
static int db_tls_expected(int type){(void)type;return FALSE;}
/* db_reconnect() calls these only when TLS is expected; an unoptimized build still links them */
const char *mysql_get_ssl_cipher(MYSQL *mysql){(void)mysql;return NULL;}
void mysql_close(MYSQL *mysql){(void)mysql;}
int mysql_query(MYSQL *mysql,const char *query){(void)mysql;if(strstr(query,"sql_mode")){strcat(reconnected,query);strcat(reconnected,"\\n");}return 0;}
int db_insert(MYSQL *mysql,int type,const char *query){(void)mysql;insert_types|=1<<type;strcat(pooled,query);strcat(pooled,"\\n");return TRUE;}
void db_connect(int type,MYSQL *mysql){(void)type;(void)mysql;}
''' + function(sql, 'static void db_session_mode(') + '\n' + function(sql, 'int db_reconnect(') + '\n' + function(sql, 'void db_create_connection_pool(') + '''
int main(void){MYSQL mysql;static pool_t pool[1],remote[1];db_pool_local=pool;db_pool_remote=remote;set.threads=1;
 db_create_connection_pool(LOCAL);assert(insert_types==1<<LOCAL);assert(db_reconnect(&mysql,LOCAL,2013,"fixture")==TRUE);
 assert(strstr(reconnected,"'STRICT_TRANS_TABLES'")!=NULL);assert(strcmp(pooled,reconnected)==0);
 /* the remote pool's session is set up on the remote server's connection type */
 insert_types=0;pooled[0]='\\0';db_create_connection_pool(REMOTE);assert(insert_types==1<<REMOTE);
 assert(strcmp(pooled,reconnected)==0);return 0;}
''')

util = (root / 'util.c').read_text()
run('maintenance-date-format-contract', '#include "common.h"\n#include "spine.h"\nconfig_t set;\nvoid die(const char *format,...){(void)format;abort();}\n' + function(util, 'char * get_date_format(') + '''
static int formats(int format,int separator,const char *expected){char *text;int same;set.log_datetime_format=format;set.log_datetime_separator=separator;text=get_date_format();same=strcmp(text,expected)==0;free(text);return same;}
int main(void){
 assert(formats(GD_MO_D_Y,GDC_SLASH,"%m/%d/%Y %H:%M:%S - ")&&formats(GD_MN_D_Y,GDC_DOT,"%b.%d.%Y %H:%M:%S - "));
 assert(formats(GD_D_MO_Y,GDC_HYPHEN,"%d-%m-%Y %H:%M:%S - ")&&formats(GD_D_MN_Y,GDC_SLASH,"%d/%b/%Y %H:%M:%S - "));
 assert(formats(GD_Y_MO_D,GDC_SLASH,"%Y/%m/%d %H:%M:%S - ")&&formats(GD_Y_MN_D,GDC_SLASH,"%Y/%b/%d %H:%M:%S - "));
 /* the default timestamp is the one every 1.2.31 format produced */
 assert(formats(GD_DEFAULT,GDC_DEFAULT,"%Y/%m/%d %H:%M:%S - ")&&formats(99,GDC_DEFAULT,"%Y/%m/%d %H:%M:%S - "));return 0;}
''')

# read_config_options() reads the configured log date format, not the separator twice.
settings = braced(util, util.index('\tif ((res = getsetting(&mysql, LOCAL, "default_date_format")) != 0)'))
run('maintenance-date-setting-contract', '#include "common.h"\n#include "spine.h"\nconfig_t set;\nstatic const char *stored;\n'
    'static char *getsetting(MYSQL *mysql,int type,const char *name){(void)mysql;(void)type;assert(strcmp(name,"default_date_format")==0);return stored?strdup(stored):NULL;}\n'
    'static void apply(MYSQL mysql){char *res;\n' + settings + '\n}\n' + '''
int main(void){MYSQL mysql;memset(&mysql,0,sizeof(mysql));
 set.log_datetime_format=GD_DEFAULT;stored="2";apply(mysql);assert(set.log_datetime_format==GD_D_MO_Y);
 stored="9";apply(mysql);assert(set.log_datetime_format==GD_DEFAULT);
 set.log_datetime_format=GD_MO_D_Y;stored=NULL;apply(mysql);assert(set.log_datetime_format==GD_MO_D_Y);return 0;}
''')

# Command-line options and the selective debug list, as main() parses them.
spine = (root / 'spine.c').read_text()
options = braced(spine, spine.index('\tfor (argv++; *argv; argv++) {'))
debug_list = braced(spine, spine.index('\tif (strlen(set.selective_device_debug)) {'))
run('maintenance-options-contract', '#include "common.h"\n#include "spine.h"\n#include <limits.h>\n#include <setjmp.h>\n' + '''
config_t set;int *debug_devices;static jmp_buf rejected;static char option_name[64],option_value[64];
void die(const char *format,...){(void)format;longjmp(rejected,1);}
int spine_log(const char *format,...){(void)format;return TRUE;}
void set_option(const char *name,const char *value){snprintf(option_name,sizeof(option_name),"%s",name);snprintf(option_value,sizeof(option_value),"%s",value);}
int all_digits(const char *text){(void)text;return FALSE;}
static void display_help(int only_version){(void)only_version;}
static char *getarg(char *opt, char ***pargv);
''' + function(spine, 'static bool parse_cli_int(') + '\n' + function(spine, 'static void parse_host_list(') + '\n' + function(spine, 'static char *getarg(char *opt, char ***pargv) {') + '''
static int parse(const char *first,const char *second){char a[64],b[64];char *args[]={"spine",a,b,NULL};char **argv=args;char *conf_file=NULL;
 snprintf(a,sizeof(a),"%s",first);snprintf(b,sizeof(b),"%s",second?second:"");if(!second)args[2]=NULL;
 if(setjmp(rejected)!=0)return FALSE;
''' + options + '''
 free(conf_file);return TRUE;}
static void debug_ids(void){
''' + debug_list + '''
}
int main(void){int storage[110];int i;char *cursor;
 set.mode=REMOTE_ONLINE;assert(parse("--mode","offline")&&set.mode==REMOTE_OFFLINE);
 assert(parse("-N=recovery",NULL)&&set.mode==REMOTE_RECOVERY);assert(!parse("--mode","bogus"));
 assert(parse("-O","log_verbosity:5")&&strcmp(option_name,"log_verbosity")==0&&strcmp(option_value,"5")==0);
 /* a setting without a value is rejected instead of dereferencing NULL */
 assert(!parse("-O","log_verbosity"));
 for(i=0;i<110;i++)storage[i]=-7;debug_devices=storage;
 cursor=set.selective_device_debug;for(i=1;i<=150;i++)cursor+=sprintf(cursor,"%s%d",i>1?",":"",i);
 debug_ids();assert(storage[0]==1&&storage[98]==99&&storage[99]==0);
 for(i=100;i<110;i++)assert(storage[i]==-7);return 0;}
''')

# A line a script printed before its result must not become the next
# command's result. php.c runs unchanged against a pipe-backed server.
source = r'''#include "php.c"
static int request[2],response[2];
static void *responder(void *unused){char c;(void)unused;
 while(read(request[0],&c,1)==1)if(c=='\n'&&write(response[1],"42\n",3)!=3)break;return NULL;}
int main(void){pthread_t thread;char *result;init_mutexes();set.stdout_notty=set.stderr_notty=TRUE;
 set.php_servers=1;set.script_timeout=5;php_processes=calloc(MAX_PHP_SERVERS,sizeof(php_t));assert(php_processes);
 assert(pipe(request)==0&&pipe(response)==0);
 php_processes[0].php_write_fd=request[1];php_processes[0].php_read_fd=response[0];php_processes[0].php_pid=-1;php_processes[0].php_state=PHP_BUSY;
 assert(pthread_create(&thread,NULL,responder,NULL)==0);
 /* the previous script wrote a stray line after its result was read */
 assert(write(response[1],"stray output\n",13)==13);
 result=php_cmd("fixture.php fixture 1",0);assert(strncmp(result,"42",2)==0);free(result);
 result=php_cmd("fixture.php fixture 2",0);assert(strncmp(result,"42",2)==0);free(result);return 0;}
'''
path = out / "php-stale-output-contract.c"
path.write_text(source)
executable = out / "php-stale-output-contract"
spine_object = out / "spine-fixture.o"
objects = [str(root / (name + ".o")) for name in ["sql", "util", "locks", "nft_popen", "snmp", "ping", "keywords", "error", "poller"]]
subprocess.run([*compiler, *flags, str(path), str(spine_object), *objects,
                *make_variable("LDFLAGS"), *make_variable("LIBS"), "-o", str(executable)], check=True)
subprocess.run([str(executable)], check=True, timeout=20)
print("maintenance-php-stale-output-contract: passed")

# The bulk poller_output statements: every row once, in order, split at the
# buffer limit, with the same rows in the boost statements.
poller = (root / 'poller.c').read_text()
a = poller.index('\t\tbuf_length = MAX_MYSQL_BUF_SIZE + sizeof(result_string) + sizeof(posuffix);')
b = poller.index('\t\tpoll_items_cleanup:', a)
writes = poller[a:b]
run('maintenance-output-batch-contract', '#include "common.h"\n#include "spine.h"\n' + '''
config_t set;static int statements[2],rows_seen[2],next_row[2];static size_t longest;
static const char suffix[]=" AS rs ON DUPLICATE KEY UPDATE output=rs.output";
int spine_log(const char *format,...){(void)format;return TRUE;}
void die(const char *format,...){(void)format;abort();}
bool db_row_alias(MYSQL *mysql){(void)mysql;return TRUE;}
void db_escape(MYSQL *mysql,char *output,int max_size,const char *input){(void)mysql;snprintf(output,max_size,"%s",input);}
int db_insert(MYSQL *mysql,int mode,const char *query){const char *cursor;size_t length=strlen(query);int kind=strstr(query,"poller_output_boost")!=NULL;
 (void)mysql;(void)mode;statements[kind]++;if(length>longest)longest=length;
 assert(length>strlen(suffix)&&strcmp(query+length-strlen(suffix),suffix)==0);
 for(cursor=strstr(query,"VALUES");(cursor=strchr(cursor,'('))!=NULL;cursor++){int id;if(cursor[-1]!=' '&&cursor[-1]!=',')continue;id=atoi(cursor+1);assert(id==next_row[kind]+1);next_row[kind]=id;rows_seen[kind]++;}
 return TRUE;}
''' + function(poller, 'static size_t query_append(') + '\n' + function(poller, 'int format_poller_output_row(') + '''
static void write_rows(target_t *poller_items,int rows_processed){
 char *query3=NULL,*query12=NULL,query8[BUFSIZE],query11[BUFSIZE],posuffix[BUFSIZE],result_string[RESULTS_BUFFER * 2 + DBL_BUFSIZE + SMALL_BUFSIZE],host_time[]="1731100000";
 int query8_len,query11_len,posuffix_len,result_length,i,new_buffer=TRUE,buf_length=0,host_id=1,host_thread=1;size_t out_buffer,boost_buffer=0;bool output_failed=FALSE;
 MYSQL fixture;MYSQL *mysql=&fixture,*mysqlr=&fixture,*mysqlt;
 snprintf(query8,sizeof(query8),"INSERT INTO poller_output (local_data_id, rrd_name, time, output) VALUES");
 snprintf(query11,sizeof(query11),"INSERT INTO poller_output_boost (local_data_id, rrd_name, time, output) VALUES");
 query8_len=strlen(query8);query11_len=strlen(query11);
''' + writes + '''
 assert(!output_failed);free(query3);free(query12);(void)mysqlr;(void)boost_buffer;(void)mysqlt;}
int main(void){static target_t items[5000];int i;
 for(i=0;i<5000;i++){items[i].local_data_id=i+1;strcpy(items[i].rrd_name,"traffic_in");strcpy(items[i].result,"1234567890");}
 set.boost_redirect=set.boost_enabled=TRUE;write_rows(items,5000);
 assert(statements[0]>1&&statements[0]==statements[1]&&rows_seen[0]==5000&&rows_seen[1]==5000);
 assert(longest<MAX_MYSQL_BUF_SIZE+RESULTS_BUFFER);return 0;}
''')

# A log another process creates between the existence check and the open is
# appended to, never truncated, and a missing log is still created.
util = (root / 'util.c').read_text()
block = braced(util, util.index('\t\tif (set.logfile_processed) {'))
log_path = str(out / 'shared.log')
run('maintenance-log-append-contract', '#include "common.h"\n#include "spine.h"\n#include <fcntl.h>\nconfig_t set;\n' + '''
int file_exists(const char *filename){(void)filename;return FALSE;}
static void write_log(const char *flogmessage){FILE *log_file=NULL;static int log_error;
''' + block + '''
 (void)log_file;}
static void expect(const char *first,const char *second){FILE *f=fopen(set.path_logfile,"r");char line[64];assert(f);
 assert(fgets(line,sizeof(line),f)&&strcmp(line,first)==0);
 if(second){assert(fgets(line,sizeof(line),f)&&strcmp(line,second)==0);}
 assert(!fgets(line,sizeof(line),f));fclose(f);}
int main(void){FILE *f;snprintf(set.path_logfile,sizeof(set.path_logfile),"%s","''' + log_path + '''");set.logfile_processed=TRUE;
 f=fopen(set.path_logfile,"w");assert(f&&fputs("other process\\n",f)>=0);fclose(f);
 write_log("spine\\n");expect("other process\\n","spine\\n");
 unlink(set.path_logfile);umask(0);write_log("first\\n");expect("first\\n",NULL);
 /* a created log is readable by its group and by no other account */
 {struct stat st;assert(stat(set.path_logfile,&st)==0&&(st.st_mode&0777)==0640);}
 unlink(set.path_logfile);return 0;}
''')

# Legacy 32 bit sysUpTime wraps after about 497 days; that wrap is not an
# agent restart.  The seconds based engine OID keeps the plain comparison.
poller = (root / 'poller.c').read_text()
block = braced(poller, poller.index("/* if uptime is set to '0' don't fail out */"))
run('maintenance-uptime-wrap-contract', '#include "common.h"\n#include "spine.h"\n#include <limits.h>\nconfig_t set;\n' + '''
static int queued;
int spine_log(const char *format,...){(void)format;return TRUE;}
int is_debug_device(int device_id){(void)device_id;return FALSE;}
int db_insert(MYSQL *mysql,int mode,const char *query){(void)mysql;(void)mode;assert(strstr(query,"poller_command"));queued++;return TRUE;}
''' + function(poller, 'static bool parse_uptime(') + function(poller, 'static bool uptime_wrapped(') + '''
static int restarted(const char *assert_value,unsigned long long curr_uptime,int uptime_use_engine_oid){
 reindex_t r={0},*reindex=&r;host_t h={0},*host=&h;char poll_result[32],query3[LRG_BUFSIZE];
 MYSQL *mysql=NULL,*mysqlr=NULL;int host_thread=1,errors=0,assert_fail=FALSE,previous_assert_failure=FALSE,queue_succeeded=TRUE;
 unsigned long long previous_uptime=0;
 snprintf(r.op,sizeof(r.op),"<");snprintf(r.assert_value,sizeof(r.assert_value),"%s",assert_value);
 snprintf(poll_result,sizeof(poll_result),"%llu",curr_uptime);parse_uptime(assert_value,&previous_uptime);
''' + block + '''
 (void)mysql;(void)mysqlr;(void)errors;(void)previous_assert_failure;(void)queue_succeeded;(void)host_thread;
 return assert_fail;}
int main(void){set.poller_interval=300;
 /* 2^32 - 296 ticks to 100 ticks: four seconds across the wrap */
 assert(!restarted("4294967000",100,FALSE)&&!queued);
 assert(!restarted("4294967295",0,FALSE)&&!queued);
 /* the same values from the engine OID are a restart */
 assert(restarted("4294967000",100,TRUE)&&queued==1);
 /* a small uptime after a counter far from 2^32, or past two intervals, is a restart */
 assert(restarted("1000000",100,FALSE)&&queued==2);
 assert(restarted("4294967000",59705,FALSE)&&queued==3);
 assert(!restarted("4294967000",59704,FALSE)&&queued==3);
 assert(!restarted("100",200,FALSE)&&queued==3);
 return 0;}
''')

# ICMP tries an unprivileged datagram socket before raising the effective
# UID for a raw one, and matches datagram replies without an IP header.
ping = (root / 'ping.c').read_text()
run('maintenance-icmp-datagram-contract', '#include "common.h"\n#include "spine.h"\n#include "ping.h"\n#include <fcntl.h>\n' + '''
config_t set;
static int dgram_ok,raw_ok,raw_requests,elevations,datagram_reply,wrong_seq,replies;static double now;
static unsigned short sent_seq;
int spine_log(const char *format,...){(void)format;return TRUE;}
int is_debug_device(int device_id){(void)device_id;return FALSE;}
void die(const char *format,...){(void)format;abort();}
void thread_mutex_lock(int id){(void)id;}
void thread_mutex_unlock(int id){(void)id;}
int hasCaps(){return FALSE;}
unsigned short int get_checksum(void *buf,int len){(void)buf;(void)len;return 0;}
int init_sockaddr(struct sockaddr_in *name,const char *hostname,unsigned short int port){(void)hostname;memset(name,0,sizeof(*name));name->sin_family=AF_INET;name->sin_port=htons(port);name->sin_addr.s_addr=htonl(INADDR_LOOPBACK);return TRUE;}
double get_time_as_double(void){return now;}
static double ping_monotonic_time(void){return now;}
static void ping_wait_left(double deadline,struct timeval *t){double left=deadline-now;if(left<0)left=0;t->tv_sec=(time_t)left;t->tv_usec=(suseconds_t)((left-t->tv_sec)*1e6);}
static int fixture_socket(int family,int type,int protocol){assert(family==AF_INET&&protocol==IPPROTO_ICMP);
 if((type&SOCK_DGRAM)==SOCK_DGRAM&&(type&SOCK_RAW)!=SOCK_RAW){if(dgram_ok)return 100;errno=EACCES;return -1;}
 raw_requests++;if(raw_ok)return 100;errno=EPERM;return -1;}
static int fixture_seteuid(uid_t uid){if(uid==0)elevations++;return 0;}
static uid_t fixture_getuid(void){return 1000;}
static int fixture_close(int fd){assert(fd==100);return 0;}
static int fixture_fcntl(int fd,int cmd,...){(void)fd;(void)cmd;return 0;}
static int fixture_usleep(useconds_t usec){(void)usec;return 0;}
static int fixture_setsockopt(int fd,int level,int name,const void *value,socklen_t len){(void)fd;(void)level;(void)name;(void)value;(void)len;return 0;}
static ssize_t fixture_sendto(int fd,const void *buf,size_t len,int flags,const struct sockaddr *to,socklen_t tolen){(void)fd;(void)len;(void)flags;(void)to;(void)tolen;sent_seq=((const struct icmp *)buf)->icmp_seq;return (ssize_t)len;}
int wait_fd_readable(int fd,const struct timeval *t){(void)fd;(void)t;if(replies>=3){now+=1;return 0;}return 1;}
static ssize_t fixture_recvfrom(int fd,void *buf,size_t len,int flags,struct sockaddr *from,socklen_t *fromlen){
 struct sockaddr_in *source=(struct sockaddr_in *)from;size_t ihl=datagram_reply?0:sizeof(struct ip);struct icmp *reply=(struct icmp *)((char *)buf+ihl);
 (void)fd;(void)flags;(void)fromlen;assert(len>=ihl+ICMP_HDR_SIZE);replies++;memset(buf,0,ihl+ICMP_HDR_SIZE);
 if(!datagram_reply)((struct ip *)buf)->ip_hl=sizeof(struct ip)>>2;
 memset(source,0,sizeof(*source));source->sin_family=AF_INET;source->sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 reply->icmp_type=ICMP_ECHOREPLY;reply->icmp_id=datagram_reply?0x4242:(getpid()&0xFFFF);reply->icmp_seq=wrong_seq?sent_seq+1:sent_seq;
 return (ssize_t)(ihl+ICMP_HDR_SIZE);}
#define socket fixture_socket
#define seteuid fixture_seteuid
#define getuid fixture_getuid
#define close fixture_close
#define fcntl fixture_fcntl
#define usleep fixture_usleep
#define setsockopt fixture_setsockopt
#define sendto fixture_sendto
#define recvfrom fixture_recvfrom
#define ICMP_DISCARD_PEEKED(sock, buf) ((void)0)
''' + function(ping, 'int ping_icmp(') + '''
static int probe(void){host_t host={0};ping_t result={{0}};host.ping_timeout=500;host.ping_retries=0;snprintf(host.hostname,sizeof(host.hostname),"127.0.0.1");
 raw_requests=elevations=replies=0;now=0;return ping_icmp(&host,&result);}
int main(void){
#if defined(__linux__) && HAVE_DECL_SOCK_CLOEXEC
 /* a datagram socket needs no raw socket or root, and its reply has no IP header and a kernel identifier */
 dgram_ok=1;raw_ok=0;datagram_reply=1;assert(probe()==HOST_UP&&!raw_requests&&!elevations);
 /* the sequence still has to match */
 wrong_seq=1;assert(probe()==HOST_DOWN&&!raw_requests);wrong_seq=0;
#endif
 /* without a datagram socket the raw socket is opened as before */
 dgram_ok=0;raw_ok=1;datagram_reply=0;assert(probe()==HOST_UP&&raw_requests==1&&elevations==1);
 wrong_seq=1;assert(probe()==HOST_DOWN);return 0;}
''')

# Exercise the rolling reindex reader with production SNMP handling. Only
# stored-result iteration, allocation failure, and the transport are controlled.
poller = (root / 'poller.c').read_text()
batch_type = poller[poller.index('typedef struct {\n\tsnmp_oids_t *oids;'):
                    poller.index('static char *poll_reindex_assert(')]
source = r'''#include "common.h"
#include "spine.h"
static int requests, response_mode;
static struct snmp_session session;
static struct snmp_session *fixture_session(void *handle) {
 (void)handle; session.version = SNMP_VERSION_2c; return &session;
}
static int fixture_response(void *handle, struct snmp_pdu *request, struct snmp_pdu **response) {
 netsnmp_variable_list *var;
 long value = 42;
 int count = 0;
 (void)handle;
 requests++;
 *response = NULL;
 if (response_mode == 1) { snmp_free_pdu(request); return STAT_TIMEOUT; }
 *response = snmp_pdu_create(SNMP_MSG_RESPONSE);
 assert(*response);
 (*response)->errstat = SNMP_ERR_NOERROR;
 (*response)->errindex = 0;
 for (var = request->variables; var != NULL; var = var->next_variable) count++;
 if (response_mode == 3 && count > 1) {
  /* an agent that drops a multi-OID request but answers single gets */
  snmp_free_pdu(*response); *response = NULL; snmp_free_pdu(request); return STAT_TIMEOUT;
 }
 if (response_mode == 2 && count > 1) {
  (*response)->errstat = SNMP_ERR_TOOBIG;
 } else {
  for (var = request->variables; var != NULL; var = var->next_variable) {
   value = var->name[var->name_length - 1] == 2 ? 43 : 42;
   assert(snmp_pdu_add_variable(*response, var->name, var->name_length,
                               ASN_INTEGER, (const u_char *)&value, sizeof(value)));
  }
 }
 snmp_free_pdu(request);
 return STAT_SUCCESS;
}
#define snmp_sess_session fixture_session
#define snmp_sess_synch_response fixture_response
#include "snmp.c"
#undef snmp_sess_synch_response
#undef snmp_sess_session
static int row_count, cursor, barrier = -1, allocation_failure;
static size_t largest_allocation;
static int allocation_attempts;
static char *normal_rows[2][5] = {
 {"1", "0", "=", "42", ".1.3.6.1.2.1.2.2.1.1.1"},
 {"1", "0", "=", "43", ".1.3.6.1.2.1.2.2.1.1.2"}
};
static char *barrier_row[] = {"1", "1", "=", "42", "fixture-script"};
static void fixture_seek(MYSQL_RES *result, my_ulonglong offset) {
 assert(result == (MYSQL_RES *)1 && offset <= (my_ulonglong)row_count);
 cursor = (int)offset;
}
static MYSQL_ROW fixture_row(MYSQL_RES *result) {
 assert(result == (MYSQL_RES *)1);
 if (cursor == row_count) return NULL;
 cursor++;
 return cursor - 1 == barrier ? barrier_row : normal_rows[(cursor - 1) % 2];
}
static void *fixture_calloc(size_t count, size_t size) {
 allocation_attempts++;
 if (count * size > largest_allocation) largest_allocation = count * size;
 return allocation_failure ? NULL : calloc(count, size);
}
#define mysql_data_seek fixture_seek
#define mysql_fetch_row fixture_row
#define calloc fixture_calloc
''' + batch_type + function(poller, 'static char *poll_reindex_assert(') + r'''
#undef calloc
static void probe(int rows, int limit, int expected_requests) {
 host_t host = {0};
 reindex_batch_t batch = {0};
 int position;
 host.snmp_session = (void *)1;
 host.max_oids = limit;
 row_count = rows;
 cursor = requests = 0;
 largest_allocation = 0;
 allocation_attempts = 0;
 for (position = 0; position < rows; position++) {
  char *value;
  MYSQL_ROW row = fixture_row((MYSQL_RES *)1);
  assert(row != NULL);
  if (position == barrier) continue;
  value = poll_reindex_assert(&host, (MYSQL_RES *)1, position, row[4], &batch);
  assert(strcmp(value, response_mode == 1 ? "U" : (position % 2 ? "43" : "42")) == 0);
  assert(cursor == position + 1);
  free(value);
 }
 assert(requests == expected_requests);
 if (!allocation_failure) assert(allocation_attempts == (limit > 1 ? 1 : 0));
 assert(largest_allocation <= 100 * sizeof(snmp_oids_t));
 assert(host.ignore_host == (response_mode == 1));
 free(batch.oids);
}
int main(void) {
 init_mutexes();
 set.stdout_notty = set.stderr_notty = TRUE;
 snmp_spine_init();
 response_mode = 1;
 /* A batch timeout leaves its OIDs to single gets; the first of those
  * times out too and gives the host up, so the other 99 batches and the
  * remaining single gets are never sent. */
 probe(1000, 10, 2);
 response_mode = 0;
 probe(100000, 100, 1000); /* One reusable allocation, bounded by max_oids. */
 probe(1000, 1000, 10); /* The state array also bounds oversized limits. */
 probe(21, 10, 3); /* The final lone row uses a single GET. */
 probe(3, 1, 3);
 assert(largest_allocation == 0);
 barrier = 4;
 probe(10, 10, 2); /* A script separates two independent SNMP batches. */
 barrier_row[1] = "0";
 barrier_row[4] = ".1.3.6.1.2.1.1.3.0";
 probe(10, 10, 2); /* Uptime retains its separate handling. */
 barrier = -1;
 allocation_failure = 1;
 probe(10, 10, 10); /* Allocation failure retains the single-GET path. */
 allocation_failure = 0;
 response_mode = 2;
 probe(10, 10, 11); /* An oversized batch retries each row individually. */
 response_mode = 3;
 /* A dropped batch is not retried: one multi-OID request, then single
  * gets for all 30 rows instead of a timed out batch per 10 rows. */
 probe(30, 10, 31);
 return 0;
}
'''
path = out / 'reindex-batch-contract.c'
path.write_text(source)
executable = out / 'reindex-batch-contract'
objects = [str(root / (name + '.o')) for name in
           ['sql', 'util', 'locks', 'nft_popen', 'php', 'ping', 'keywords',
            'error', 'poller']]
subprocess.run([*compiler, *flags, str(path), str(spine_object), *objects,
                *make_variable('LDFLAGS'), *make_variable('LIBS'),
                '-o', str(executable)], check=True)
subprocess.run([str(executable)], check=True, timeout=20)
print('maintenance-reindex-batch-contract: passed')

ping = (root / 'ping.c').read_text()
run('maintenance-resolver-failure-contract', r'''#include "common.h"
#include "spine.h"
config_t set;
static int result_code, calls, releases, sleeps, recover, empty;
static struct addrinfo answer;
static struct sockaddr_in address;
int spine_log(const char *format, ...) { (void)format; return 0; }
static int fixture_getaddrinfo(const char *node, const char *service,
                              const struct addrinfo *hints, struct addrinfo **result) {
 (void)node; (void)service;
 assert(hints->ai_family == AF_INET);
 calls++;
 if (recover && calls == 3) result_code = 0;
 if (result_code != 0) {
  /* The result is not owned or usable on failure. */
  *result = (struct addrinfo *)1;
  return result_code;
 }
 answer.ai_family = AF_INET;
 answer.ai_addr = (struct sockaddr *)&address;
 address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
 *result = empty ? NULL : &answer;
 return 0;
}
static void fixture_freeaddrinfo(struct addrinfo *result) {
 assert(result == &answer);
 releases++;
}
static int fixture_usleep(useconds_t duration) { assert(duration == 50000); sleeps++; return 0; }
#define getaddrinfo fixture_getaddrinfo
#define freeaddrinfo fixture_freeaddrinfo
#define usleep fixture_usleep
''' + function((root / 'util.c').read_text(), 'int char_count(') + '\n' + function(ping, 'static int split_host_spec(') + '\n' + function(ping, 'static const char *ping_address(') + '\n' + function(ping, 'int init_sockaddr(') + r'''
int main(void) {
 struct sockaddr_in output;
 int codes[] = {EAI_FAIL, EAI_MEMORY, EAI_NONAME, EAI_AGAIN};
 size_t index;
 for (index = 0; index < sizeof(codes) / sizeof(codes[0]); index++) {
  calls = releases = sleeps = 0;
  result_code = codes[index];
  assert(init_sockaddr(&output, "fixture.invalid", 161) == FALSE);
  assert(calls == (result_code == EAI_AGAIN ? 4 : 1));
  assert(sleeps == (result_code == EAI_AGAIN ? 3 : 0));
  assert(releases == 0);
 }
 calls = sleeps = 0;
 recover = 1;
 assert(init_sockaddr(&output, "fixture.invalid", 161) == TRUE);
 assert(calls == 3 && releases == 1 && sleeps == 2);
 assert(output.sin_family == AF_INET && ntohs(output.sin_port) == 161);
 assert(output.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
 recover = 0;
 empty = 1;
 assert(init_sockaddr(&output, "fixture.invalid", 161) == FALSE);
 assert(releases == 1);
 return 0;
}
''')
