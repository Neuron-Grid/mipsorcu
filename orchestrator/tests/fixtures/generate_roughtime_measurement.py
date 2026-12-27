# Synthetic six-probe RFC 10049 section 8.2 vectors. All keys and nonces
# are deterministic TEST-ONLY values. No network or real UTC.
import json
from generate_roughtime_v1 import H, case

def measurement(label, shifts, radius=1):
    random = [bytes([90+i])*32 for i in range(6)]
    probes = []
    for i, r in enumerate(random):
        # No domain byte here (unlike the Merkle hashes).
        nonce = r if i == 0 else H(bytes.fromhex(probes[-1]["response"])+r)
        probes.append(case(i % 3, nonce_override=nonce, midpoint_override=1800000000+shifts[i],radius_override=radius))
    return dict(label=label, random=[r.hex() for r in random], probes=probes)

print(json.dumps([
    measurement("consistent", [0,0,0,0,0,0]),
    # Adjacent intervals overlap, but first lower > third upper.
    measurement("nonadjacent_inconsistent", [2,1,-1,0,0,0]),
    measurement("radius_three", [0,0,0,0,0,0], radius=3),
], indent=2))
