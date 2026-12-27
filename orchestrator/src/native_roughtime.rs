//! Offline verification of a deliberately narrow RFC 10049 v1 profile.
//! A valid signature authenticates a server's assertion, not true UTC. The
//! long-term key and nonce must be independently selected by the caller;
//! trusted collection, key provenance, clock rate and quorum remain separate.
//! https://www.rfc-editor.org/rfc/rfc10049.html, sections 4, 5 and 9.

use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha512};

const MAX_PACKET: usize = 8192;
const NANO: u64 = 1_000_000_000;
const RESPONSE_CONTEXT: &[u8] = b"Roughtime v1 response signature\0";
const DELEGATION_CONTEXT: &[u8] = b"Roughtime v1 delegation signature\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SignedTimeClaim {
    pub midpoint_unix_ns: u64,
    pub radius_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InvalidRoughtime;

type Result<T> = std::result::Result<T, InvalidRoughtime>;

fn read_u32(bytes: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| InvalidRoughtime)?,
    ))
}
fn read_u64(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_| InvalidRoughtime)?,
    ))
}

struct Message<'a> {
    fields: Vec<([u8; 4], &'a [u8])>,
}
impl<'a> Message<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_PACKET || !bytes.len().is_multiple_of(4) {
            return Err(InvalidRoughtime);
        }
        let count = usize::try_from(read_u32(bytes.get(..4).ok_or(InvalidRoughtime)?)?)
            .map_err(|_| InvalidRoughtime)?;
        if !(1..=32).contains(&count) {
            return Err(InvalidRoughtime);
        }
        let (header, values) = bytes.split_at_checked(count * 8).ok_or(InvalidRoughtime)?;
        let mut offsets = vec![0];
        for offset in header[4..4 * count].chunks_exact(4) {
            let value = usize::try_from(read_u32(offset)?).map_err(|_| InvalidRoughtime)?;
            if !value.is_multiple_of(4)
                || value > values.len()
                || value < *offsets.last().ok_or(InvalidRoughtime)?
            {
                return Err(InvalidRoughtime);
            }
            offsets.push(value);
        }
        offsets.push(values.len());
        let mut fields = Vec::with_capacity(count);
        let mut previous = None;
        for (i, tag) in header[4 * count..].chunks_exact(4).enumerate() {
            let tag: [u8; 4] = tag.try_into().map_err(|_| InvalidRoughtime)?;
            let id = u32::from_le_bytes(tag);
            if previous.is_some_and(|p| p >= id) {
                return Err(InvalidRoughtime);
            }
            previous = Some(id);
            fields.push((
                tag,
                values
                    .get(offsets[i]..offsets[i + 1])
                    .ok_or(InvalidRoughtime)?,
            ));
        }
        Ok(Self { fields })
    }
    fn get(&self, tag: &[u8; 4]) -> Result<&'a [u8]> {
        self.fields
            .iter()
            .find(|(key, _)| key == tag)
            .map(|(_, value)| *value)
            .ok_or(InvalidRoughtime)
    }
    // Deliberately reject extensions and alternate versions in this pinned
    // profile. It is not a general-purpose interoperable Roughtime client.
    fn exact(&self, required: &[&[u8; 4]], optional: &[&[u8; 4]]) -> Result<()> {
        if required.iter().any(|tag| self.get(tag).is_err())
            || self
                .fields
                .iter()
                .any(|(key, _)| !required.contains(&key) && !optional.contains(&key))
        {
            return Err(InvalidRoughtime);
        }
        Ok(())
    }
}

fn frame(packet: &[u8]) -> Result<Message<'_>> {
    if packet.len() > MAX_PACKET || packet.get(..8) != Some(b"ROUGHTIM") {
        return Err(InvalidRoughtime);
    }
    let len = usize::try_from(read_u32(packet.get(8..12).ok_or(InvalidRoughtime)?)?)
        .map_err(|_| InvalidRoughtime)?;
    let message = packet.get(12..).ok_or(InvalidRoughtime)?;
    if message.len() != len {
        return Err(InvalidRoughtime);
    }
    Message::parse(message)
}

/// RFC 10049 section 8.2 uses an unprefixed hash of the entire previous
/// response frame and fresh 32-byte randomness, not the Merkle domains.
pub(crate) fn chained_nonce(previous_response: &[u8], random: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha512::new();
    hash.update(previous_response);
    hash.update(random);
    let digest = hash.finalize();
    let mut truncated = [0; 32];
    truncated.copy_from_slice(&digest[..32]);
    truncated
}

fn hash_parts(domain: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha512::new();
    hash.update([domain]);
    for part in parts {
        hash.update(part);
    }
    let digest = hash.finalize();
    let mut truncated = [0; 32];
    truncated.copy_from_slice(&digest[..32]);
    truncated
}

fn signature(key: &[u8; 32], context: &[u8], value: &[u8], sig: &[u8]) -> Result<()> {
    if *key == [0; 32] || sig.len() != 64 {
        return Err(InvalidRoughtime);
    }
    let message = [context, value].concat();
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&message, sig)
        .map_err(|_| InvalidRoughtime)
}

fn versions(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > 128 || !bytes.len().is_multiple_of(4) {
        return Err(InvalidRoughtime);
    }
    let mut last = None;
    let mut v1 = false;
    for raw in bytes.chunks_exact(4) {
        let id = read_u32(raw)?;
        if id == 0 || last.is_some_and(|p| p >= id) {
            return Err(InvalidRoughtime);
        }
        last = Some(id);
        v1 |= id == 1;
    }
    if !v1 {
        return Err(InvalidRoughtime);
    }
    Ok(())
}

/// Authenticate a single assertion against the preselected key and nonce,
/// including the full original framed request in the Merkle leaf hash.
/// No network or clock access occurs. A returned claim is not trusted time.
pub(crate) fn verify_pair(
    key: &[u8; 32],
    nonce: &[u8; 32],
    request: &[u8],
    response: &[u8],
) -> Result<SignedTimeClaim> {
    if *key == [0; 32] || *nonce == [0; 32] || response.len() > request.len() {
        return Err(InvalidRoughtime);
    }
    let req = frame(request)?;
    req.exact(&[b"VER\0", b"NONC", b"TYPE", b"SRV\0"], &[b"ZZZZ"])?;
    if read_u32(req.get(b"VER\0")?)? != 1
        || read_u32(req.get(b"TYPE")?)? != 0
        || req.get(b"NONC")? != nonce
        || req.get(b"SRV\0")? != hash_parts(0xff, &[key])
        || req.get(b"ZZZZ").is_ok_and(|p| p.iter().any(|b| *b != 0))
    {
        return Err(InvalidRoughtime);
    }
    let reply = frame(response)?;
    reply.exact(
        &[
            b"SIG\0", b"NONC", b"TYPE", b"PATH", b"SREP", b"CERT", b"INDX",
        ],
        &[],
    )?;
    if read_u32(reply.get(b"TYPE")?)? != 1 || reply.get(b"NONC")? != nonce {
        return Err(InvalidRoughtime);
    }
    let cert = Message::parse(reply.get(b"CERT")?)?;
    cert.exact(&[b"SIG\0", b"DELE"], &[])?;
    let delegation = cert.get(b"DELE")?;
    signature(key, DELEGATION_CONTEXT, delegation, cert.get(b"SIG\0")?)?;
    let dele = Message::parse(delegation)?;
    dele.exact(&[b"PUBK", b"MINT", b"MAXT"], &[])?;
    let delegated: &[u8; 32] = dele
        .get(b"PUBK")?
        .try_into()
        .map_err(|_| InvalidRoughtime)?;
    let signed = reply.get(b"SREP")?;
    signature(delegated, RESPONSE_CONTEXT, signed, reply.get(b"SIG\0")?)?;
    let srep = Message::parse(signed)?;
    srep.exact(&[b"VER\0", b"RADI", b"MIDP", b"VERS", b"ROOT"], &[])?;
    if read_u32(srep.get(b"VER\0")?)? != 1 {
        return Err(InvalidRoughtime);
    }
    versions(srep.get(b"VERS")?)?;
    let midpoint = read_u64(srep.get(b"MIDP")?)?;
    let radius = u64::from(read_u32(srep.get(b"RADI")?)?);
    let mint = read_u64(dele.get(b"MINT")?)?;
    let maxt = read_u64(dele.get(b"MAXT")?)?;
    if radius == 0 || midpoint == 0 || midpoint < mint || midpoint > maxt {
        return Err(InvalidRoughtime);
    }
    let mut index = read_u32(reply.get(b"INDX")?)?;
    let path = reply.get(b"PATH")?;
    if path.len() > 32 * 32 || !path.len().is_multiple_of(32) {
        return Err(InvalidRoughtime);
    }
    let mut hash = hash_parts(0, &[request]);
    for sibling in path.chunks_exact(32) {
        hash = if index & 1 == 0 {
            hash_parts(1, &[&hash, sibling])
        } else {
            hash_parts(1, &[sibling, &hash])
        };
        index >>= 1;
    }
    if index != 0 || srep.get(b"ROOT")? != hash {
        return Err(InvalidRoughtime);
    }
    // The RFC v1 timestamps and radii are seconds; reject overflow and
    // nonrepresentable bounds before conversion to the existing ns contract.
    midpoint
        .checked_sub(radius)
        .and_then(|n| n.checked_mul(NANO))
        .ok_or(InvalidRoughtime)?;
    midpoint
        .checked_add(radius)
        .and_then(|n| n.checked_mul(NANO))
        .ok_or(InvalidRoughtime)?;
    Ok(SignedTimeClaim {
        midpoint_unix_ns: midpoint.checked_mul(NANO).ok_or(InvalidRoughtime)?,
        radius_ns: radius.checked_mul(NANO).ok_or(InvalidRoughtime)?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde::Deserialize;

    // Independently generated synthetic Ed25519 packets with Python
    // cryptography/OpenSSL and hashlib SHA-512. No real keys or endpoints.
    #[derive(Deserialize)]
    pub(crate) struct Vector {
        pub label: String,
        pub key: String,
        pub nonce: String,
        pub request: String,
        pub response: String,
        pub midpoint: u64,
        pub radius: u64,
        pub valid: bool,
    }
    pub(crate) fn vectors() -> Vec<Vector> {
        serde_json::from_str(include_str!(
            "../tests/fixtures/roughtime-v1-synthetic.json"
        ))
        .unwrap()
    }
    pub(crate) fn bytes(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
            .map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn independently_signed_packets_and_signed_bad_semantics() {
        for v in vectors() {
            let key: [u8; 32] = bytes(&v.key).try_into().unwrap();
            let nonce: [u8; 32] = bytes(&v.nonce).try_into().unwrap();
            let request = bytes(&v.request);
            let response = bytes(&v.response);
            let result = verify_pair(&key, &nonce, &request, &response);
            if v.valid {
                assert_eq!(
                    result,
                    Ok(SignedTimeClaim {
                        midpoint_unix_ns: v.midpoint * NANO,
                        radius_ns: v.radius * NANO
                    }),
                    "{}",
                    v.label
                );
                let mut bad_key = key;
                bad_key[0] ^= 1;
                let mut bad_nonce = nonce;
                bad_nonce[0] ^= 1;
                assert!(verify_pair(&bad_key, &nonce, &request, &response).is_err());
                assert!(verify_pair(&key, &bad_nonce, &request, &response).is_err());
                for end in [0, 4, 12, response.len() - 1] {
                    assert!(verify_pair(&key, &nonce, &request, &response[..end]).is_err());
                }
                // Mutation of all response bytes cannot be accepted except
                // where the value is otherwise redundant. Here every field
                // belongs to the strict v1 contract and is bound or checked.
                for at in 0..response.len() {
                    let mut bad = response.clone();
                    bad[at] ^= 1;
                    assert!(
                        verify_pair(&key, &nonce, &request, &bad).is_err(),
                        "{} offset {at}",
                        v.label
                    );
                }
                let mut bad_request = request.clone();
                *bad_request.last_mut().unwrap() ^= 1;
                assert!(verify_pair(&key, &nonce, &bad_request, &response).is_err());
            } else {
                assert!(result.is_err(), "{}", v.label);
            }
        }
    }

    #[test]
    fn rejects_invalid_message_layout_before_signature_verification() {
        let bad = [0u8; 4];
        assert!(Message::parse(&bad).is_err());
        let mut bad = vec![0u8; 16];
        bad[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Message::parse(&bad).is_err());
        let mut bad = vec![0u8; 24];
        bad[..4].copy_from_slice(&2u32.to_le_bytes());
        bad[4..8].copy_from_slice(&9u32.to_le_bytes());
        assert!(Message::parse(&bad).is_err());
        bad[4..8].copy_from_slice(&4u32.to_le_bytes());
        bad[8..12].copy_from_slice(b"TYPE");
        bad[12..16].copy_from_slice(b"TYPE");
        assert!(Message::parse(&bad).is_err());
    }
}
