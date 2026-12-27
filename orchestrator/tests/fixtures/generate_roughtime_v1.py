# Reproduce the synthetic RFC 10049 v1 test vectors with Python cryptography.
# No network access. All deterministic keys below are TEST-ONLY and must
# never be used for a real time source or in production.
# Usage: python3 generate_roughtime_v1.py > roughtime-v1-synthetic.json
import hashlib,json,struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
u32=lambda n:struct.pack('<I',n)
u64=lambda n:struct.pack('<Q',n)
H=lambda payload:hashlib.sha512(payload).digest()[:32]
def message(fields):
 items=sorted(fields.items(),key=lambda kv:int.from_bytes(kv[0],'little'))
 values=[v for _,v in items]; off=[]; n=0
 for v in values[:-1]: n+=len(v); off.append(n)
 return u32(len(items))+b''.join(map(u32,off))+b''.join(k for k,_ in items)+b''.join(values)
def frame(fields):
 m=message(fields);return b'ROUGHTIM'+u32(len(m))+m

def case(i,variant='good',nonce_override=None,midpoint_override=None,radius_override=None):
 long=Ed25519PrivateKey.from_private_bytes(bytes([20+i])*32); key=long.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
 short=Ed25519PrivateKey.from_private_bytes(bytes([40+i])*32); pub=short.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
 nonce=bytes([60+i])*32 if nonce_override is None else nonce_override
 req={b'VER\0':u32(1),b'NONC':nonce,b'TYPE':u32(0),b'SRV\0':H(b'\xff'+key),b'ZZZZ':bytes(992)}
 if variant=='bad_request_type':req[b'TYPE']=u32(1)
 if variant=='bad_srv':req[b'SRV\0']=bytes(32)
 if variant=='bad_padding':req[b'ZZZZ']=b'\1'+bytes(991)
 if variant=='bad_request_version':req[b'VER\0']=u32(2)
 if variant=='missing_srv':del req[b'SRV\0']
 request=frame(req)
 mid=1800000000+(20 if i==2 else 0) if midpoint_override is None else midpoint_override; rad=1 if radius_override is None else radius_override; mint=mid-100; maxt=mid+100
 if variant=='zero_radius':rad=0
 if variant=='midpoint_outside_delegation':mint=mid+1
 if variant=='midpoint_overflow':mid=2**64-1; mint=mid-1; maxt=mid
 if variant=='radius_underflow':mid=1; rad=2; mint=0; maxt=10
 # Use a multi-level Merkle tree for sources 1 and 2, incl left/right branches.
 siblings=[] if i==0 else [H(b'sibling a'),H(b'sibling b')]; idx=0 if i==0 else (1 if i==1 else 2)
 root=H(b'\0'+request); pos=idx
 for sibling in siblings:
  root=H(b'\1'+(sibling+root if pos&1 else root+sibling));pos>>=1
 if variant=='bad_merkle_root':root=bytes([99])*32
 dele=message({b'PUBK':pub,b'MINT':u64(mint),b'MAXT':u64(maxt)})
 ctx=b'Roughtime v1 delegation signature\0'
 if variant=='wrong_delegation_context': ctx=ctx[:-1]
 cert=message({b'SIG\0':long.sign(ctx+dele),b'DELE':dele})
 srep_fields={b'VER\0':u32(1),b'RADI':u32(rad),b'MIDP':u64(mid),b'VERS':u32(1)+u32(2),b'ROOT':root}
 if variant=='bad_response_version':srep_fields[b'VER\0']=u32(2)
 if variant=='versions_duplicate':srep_fields[b'VERS']=u32(1)*2
 if variant=='versions_missing':srep_fields[b'VERS']=u32(2)
 if variant=='signed_unknown_tag':srep_fields[b'XXXX']=b'\0'*4
 srep=message(srep_fields);ctx=b'Roughtime v1 response signature\0'
 if variant=='wrong_response_context':ctx=ctx[:-1]
 sig=short.sign(ctx+srep)
 if variant=='bad_signature':sig=bytes([sig[0]^1])+sig[1:]
 if variant=='index_unused_bits':idx|=4
 if variant=='path_wrong_size':siblings=[b'\0'*4]
 response=frame({b'SIG\0':sig,b'NONC':nonce if variant!='nonce_mismatch' else bytes([99])*32,b'TYPE':u32(1 if variant!='bad_response_type' else 0),b'PATH':b''.join(siblings),b'SREP':srep,b'CERT':cert,b'INDX':u32(idx)})
 return dict(label=f'{variant}-{i}', key=key.hex(),nonce=nonce.hex(),request=request.hex(),response=response.hex(),midpoint=mid if variant=='good' else 0,radius=rad if variant=='good' else 0,valid=variant=='good')
if __name__ == '__main__':
 a=[case(i) for i in range(3)]
 for v in ['bad_request_type','bad_srv','bad_padding','bad_request_version','missing_srv','zero_radius','midpoint_outside_delegation','midpoint_overflow','radius_underflow','bad_merkle_root','wrong_delegation_context','wrong_response_context','bad_signature','index_unused_bits','path_wrong_size','bad_response_version','versions_duplicate','versions_missing','signed_unknown_tag','nonce_mismatch','bad_response_type']:
  a.append(case(1,v))
 print(json.dumps(a,indent=2))
