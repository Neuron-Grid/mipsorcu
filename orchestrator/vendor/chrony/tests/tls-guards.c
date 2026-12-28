/* SPDX-License-Identifier: GPL-2.0-only */
#include "config.h"
#include "sysincl.h"
#include "tls.h"
#include "logging.h"
static int system_trust_disabled=1;
int CNF_GetNoSystemCert(void) { return system_trust_disabled; }
void LOG_Message(LOG_Severity severity,const char *format,...) {(void)severity;(void)format;}
void *Malloc(size_t n) { void *p=malloc(n); if(!p)abort();return p; }
char *Strdup(const char *s) { char *p=strdup(s);if(!p)abort();return p; }
int UTI_IsStringIP(const char *s) { struct in6_addr a;struct in_addr b;return inet_pton(AF_INET,s,&b)==1||inet_pton(AF_INET6,s,&a)==1; }
static time_t now(time_t *out) { if(out)*out=1798428393;return 1798428393; }
static int test(int cond,const char *label) { printf("%s %s\n",label,cond?"PASS":"FAIL");return !cond; }
int main(void) {
 int failed=0;
 const char *paths[]={"fixtures/cert1.pem","fixtures/cert2.pem","fixtures/cert3.pem"};
 uint32_t ids[]={1,2,3}, dup[]={1,1,3};
 if(!TLS_Initialise(now))return 1;
 TLS_Credentials c=TLS_CreateCredentials(NULL,NULL,0,paths,ids,3,1);
 failed+=test(c!=NULL,"selected set1");
 if(!c)return 1;
 TLS_Credentials c2=TLS_CreateCredentials(NULL,NULL,0,paths,ids,3,2);
 TLS_Credentials c3=TLS_CreateCredentials(NULL,NULL,0,paths,ids,3,3);
 failed+=test(c2!=NULL,"selected set2");failed+=test(c3!=NULL,"selected set3");
 failed+=test(TLS_CreateCredentials(NULL,NULL,0,paths,ids,3,0)==NULL,"default trust rejected");
 failed+=test(TLS_CreateCredentials(NULL,NULL,0,paths,dup,3,1)==NULL,"duplicates rejected");
 failed+=test(TLS_CreateCredentials(NULL,NULL,0,paths,ids,2,1)==NULL,"missing set rejected");
 failed+=test(TLS_CreateCredentials(paths,paths,1,NULL,NULL,0,0)==NULL,"server credentials rejected");
 const char *dirs[]={"nts-independent-ca",paths[1],paths[2]};
 failed+=test(TLS_CreateCredentials(NULL,NULL,0,dirs,ids,3,1)==NULL,"directory certset rejected");
 system_trust_disabled=0;
 failed+=test(TLS_CreateCredentials(NULL,NULL,0,paths,ids,3,1)==NULL,"system trust rejected");
 system_trust_disabled=1;
 TLS_Instance t=TLS_CreateInstance(0,-1,"ke.a.example","synthetic","ntske/1",c,0);
 failed+=test(t!=NULL,"fixed host TLS construction");
 if(t)TLS_DestroyInstance(t);
 failed+=test(TLS_CreateInstance(0,-1,"wrong.example","synthetic","ntske/1",c,0)==NULL,"unknown host rejected");
 failed+=test(TLS_CreateInstance(0,-1,"ke.a.example","synthetic","ntske/1",c,1)==NULL,"time bypass rejected");
 failed+=test(TLS_CreateInstance(1,-1,"ke.a.example","synthetic","ntske/1",c,0)==NULL,"server TLS rejected");
 if(c2)TLS_DestroyCredentials(c2);
 if(c3)TLS_DestroyCredentials(c3);
 TLS_DestroyCredentials(c);TLS_Finalise();return failed?1:0;
}
