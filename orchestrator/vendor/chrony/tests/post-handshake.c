/* SPDX-License-Identifier: GPL-2.0-only */
#include "config.h"
#include "sysincl.h"
#include "tls.h"
#include "logging.h"
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
int CNF_GetNoSystemCert(void){return 1;}
void LOG_Message(LOG_Severity severity,const char *format,...){(void)severity;(void)format;}
void *Malloc(size_t n){void *p=malloc(n);if(!p)abort();return p;}
char *Strdup(const char *s){char *p=strdup(s);if(!p)abort();return p;}
int UTI_IsStringIP(const char *s){struct in6_addr a;struct in_addr b;return inet_pton(AF_INET,s,&b)==1||inet_pton(AF_INET6,s,&a)==1;}
static time_t now(time_t *out){if(out)*out=1798428393;return 1798428393;}
static unsigned int cert_status=0,peer_count=1;
static int resumed=0;
static gnutls_certificate_type_t peer_type=GNUTLS_CRT_X509;
static gnutls_protocol_t version=GNUTLS_TLS1_3;
static gnutls_datum_t leaf;
static char *alpn="ntske/1";
/* No TLS I/O is invoked; represent the inputs to the real post-handshake
   gate. GnuTLS imports/exports and hashes disposable synthetic DER. */
int __wrap_gnutls_handshake(gnutls_session_t session){(void)session;return 0;}
int __wrap_gnutls_alpn_get_selected_protocol(gnutls_session_t session,gnutls_datum_t *out){(void)session;out->data=(unsigned char*)alpn;out->size=strlen(alpn);return 0;}
unsigned int __wrap_gnutls_session_get_verify_cert_status(gnutls_session_t session){(void)session;return cert_status;}
int __wrap_gnutls_session_is_resumed(gnutls_session_t session){(void)session;return resumed;}
gnutls_certificate_type_t __wrap_gnutls_certificate_type_get2(gnutls_session_t session,gnutls_ctype_target_t target){(void)session;return target==GNUTLS_CTYPE_PEERS?peer_type:GNUTLS_CRT_UNKNOWN;}
gnutls_protocol_t __wrap_gnutls_protocol_get_version(gnutls_session_t session){(void)session;return version;}
const gnutls_datum_t *__wrap_gnutls_certificate_get_peers(gnutls_session_t session,unsigned int *count){(void)session;*count=peer_count;return peer_count?&leaf:NULL;}
static int test(TLS_Instance t,TLS_Status expected,const char *label){
 TLS_Status result=TLS_DoHandshake(t);
 printf("%s got=%d expected=%d %s\n",label,result,expected,result==expected?"PASS":"FAIL");return result!=expected;
}
int main(void){
 int failed=0;
 const char *paths[]={"fixtures/cert1.pem","fixtures/cert2.pem","fixtures/cert3.pem"};
 uint32_t ids[]={1,2,3};
 if(!TLS_Initialise(now))return 1;
 TLS_Credentials c=TLS_CreateCredentials(NULL,NULL,0,paths,ids,3,1);if(!c)return 2;
 TLS_Instance t=TLS_CreateInstance(0,-1,"ke.a.example","synthetic","ntske/1",c,0);if(!t)return 3;
 if(gnutls_load_file("fixtures/a-leaf.der",&leaf)<0)return 4;
 failed+=test(t,TLS_SUCCESS,"verified TLS+pin");
 resumed=1;failed+=test(t,TLS_FAILED,"resumed session with valid pin denied");resumed=0;
 peer_type=GNUTLS_CRT_RAWPK;failed+=test(t,TLS_FAILED,"non-X.509 with valid pin denied");peer_type=GNUTLS_CRT_X509;
 cert_status=GNUTLS_CERT_EXPIRED;failed+=test(t,TLS_FAILED,"pin cannot override expired certificate");
 cert_status=0;version=GNUTLS_TLS1_2;failed+=test(t,TLS_FAILED,"TLS1.2 denied");
 version=GNUTLS_TLS1_3;alpn="http/1.1";failed+=test(t,TLS_FAILED,"wrong ALPN denied");
 alpn="ntske/1";peer_count=0;failed+=test(t,TLS_FAILED,"missing peer denied");
 peer_count=1;gnutls_free(leaf.data);
 if(gnutls_load_file("fixtures/b-leaf.der",&leaf)<0)return 5;
 failed+=test(t,TLS_FAILED,"different leaf from same CA denied");
 gnutls_free(leaf.data);
 if(gnutls_load_file("fixtures/a-wrong-host.der",&leaf)<0)return 6;
 failed+=test(t,TLS_FAILED,"wrong hostname with identical SPKI denied");
 gnutls_free(leaf.data);
 leaf.data=(unsigned char*)"bad DER";leaf.size=7;failed+=test(t,TLS_FAILED,"invalid DER denied");
 TLS_DestroyInstance(t);TLS_DestroyCredentials(c);TLS_Finalise();
 return failed?1:0;
}
