/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <gnutls/gnutls.h>
#include "mipsorcu_nts_spki.h"
int main(int argc,char **argv) {
  if(argc!=4||gnutls_global_init()<0)return 2;
  gnutls_datum_t cert;
  if(gnutls_load_file(argv[2],&cert)<0)return 3;
  int expect=strcmp(argv[3],"yes")==0;
  int got=mipsorcu_nts_spki_matches(argv[1],&cert);
  printf("%s %s expected=%d got=%d %s\n",argv[1],argv[2],expect,got,got==expect?"PASS":"FAIL");
  gnutls_free(cert.data);gnutls_global_deinit();return got==expect?0:1;
}
