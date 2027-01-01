//! Opt-in E2E fixture generator. It never connects to a database or service.
use std::io::{Read, Write};

use mipsorcu::{
    AadV1, Ciphertext, Classification, CreatedAt, CurrentSecretVersionState, DeviceId, EnvVarKek,
    ExistingSecretVersionInput, KekVersion, KeyVersion, MasterKey, NewSecretVersionInput, Nonce,
    OwnerUserId, Plaintext, PreparedSecretVersion, SecretId, WrappedDek, open_v02,
    prepare_existing_secret_version, prepare_new_secret_version,
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureInput {
    owner: String,
    old_key: String,
}

fn row(prepared: &PreparedSecretVersion) -> Result<Value, Box<dyn std::error::Error>> {
    let encrypted = prepared
        .encrypted_data_key()
        .ok_or("legacy fixture missing DEK")?;
    Ok(json!({
        "request_id": mipsorcu::audit::RequestId::generate()?.as_canonical_string(),
        "secret_id": prepared.secret_id().as_canonical_string(),
        "secret_version_id": prepared.secret_version_id().as_canonical_string(),
        "owner": prepared.owner_user_id().as_canonical_string(),
        "version": prepared.version().get(),
        "created_at": prepared.created_at().as_rfc3339_utc()?,
        "ciphertext": hex::encode(prepared.ciphertext().as_bytes()),
        "encrypted_data_key": hex::encode(encrypted.as_bytes()),
        "nonce": hex::encode(prepared.nonce_or_iv().as_bytes()),
        "aad": prepared.aad_context(),
    }))
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin().take(16385).read_to_end(&mut input)?;
    if input.len() > 16384 {
        return Err("oversized fixture input".into());
    }
    let parsed: FixtureInput = serde_json::from_slice(&input)?;
    let key_hex = Zeroizing::new(parsed.old_key);
    let raw = Zeroizing::new(hex::decode(key_hex.as_str())?);
    let key = MasterKey::parse(&raw)?;
    let owner = OwnerUserId::parse(&parsed.owner)?;
    let classification = Classification::new("mixed-rotation-e2e")?;
    let device = DeviceId::new("mixed-rotation-e2e")?;
    let version = KeyVersion::new(1)?;
    let mut prepared = prepare_new_secret_version(
        &key,
        NewSecretVersionInput::new(
            owner.clone(),
            classification.clone(),
            device.clone(),
            CreatedAt::parse("2026-04-08T12:00:01Z")?,
            version,
            Plaintext::new(b"disposable-mixed-legacy-1".to_vec()),
        ),
    )?;
    let mut rows = vec![row(&prepared)?];
    for (at, plaintext) in [
        (
            "2026-04-08T12:00:02Z",
            b"disposable-mixed-legacy-2".as_slice(),
        ),
        (
            "2026-04-08T12:00:03Z",
            b"disposable-mixed-legacy-3".as_slice(),
        ),
    ] {
        let current = CurrentSecretVersionState::new(
            prepared.secret_id().clone(),
            prepared.version(),
            owner.clone(),
            classification.clone(),
            version,
            prepared
                .encrypted_data_key()
                .ok_or("missing fixture DEK")?
                .clone(),
        );
        prepared = prepare_existing_secret_version(
            &key,
            ExistingSecretVersionInput::new(
                current,
                device.clone(),
                CreatedAt::parse(at)?,
                Plaintext::new(plaintext.to_vec()),
            ),
        )?;
        rows.push(row(&prepared)?);
    }
    serde_json::to_writer(std::io::stdout().lock(), &rows)?;
    std::io::stdout().lock().write_all(b"\n")?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyInput {
    key: String,
    owner: String,
    legacy_id: String,
    v02_id: String,
    rows: Vec<VerifyRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRow {
    secret_id: String,
    version: u32,
    ciphertext: String,
    nonce: String,
    wrapped_dek: String,
    aad: Value,
}

fn verify() -> Result<(), Box<dyn std::error::Error>> {
    // Offline qualification of exactly the four known synthetic rows, not
    // an API or production command to decrypt retained historical secrets.
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin().take(16385).read_to_end(&mut input)?;
    if input.len() > 16384 {
        return Err("oversized fixture verification input".into());
    }
    let parsed: VerifyInput = serde_json::from_slice(&input)?;
    let key = Zeroizing::new(parsed.key);
    let decoded = Zeroizing::new(hex::decode(key.as_str())?);
    let version = KekVersion::new(2)?;
    let provider = EnvVarKek::from_key_entries(version, [(version, MasterKey::parse(&decoded)?)])?;
    let legacy = SecretId::parse(&parsed.legacy_id)?;
    let v02 = SecretId::parse(&parsed.v02_id)?;
    let owner = OwnerUserId::parse(&parsed.owner)?;
    if legacy == v02 || parsed.rows.len() != 4 {
        return Err("invalid fixture set".into());
    }
    let mut seen = std::collections::HashSet::new();
    for row in parsed.rows {
        let id = SecretId::parse(&row.secret_id)?;
        if !seen.insert((id.clone(), row.version)) {
            return Err("duplicate fixture row".into());
        }
        let expected: &[u8] = match (&id, row.version) {
            (id, 1) if id == &legacy => b"disposable-mixed-legacy-1",
            (id, 2) if id == &legacy => b"disposable-mixed-legacy-2",
            (id, 3) if id == &legacy => b"disposable-mixed-legacy-3",
            (id, 1) if id == &v02 => b"disposable-mixed-v02",
            _ => return Err("unexpected fixture row".into()),
        };
        let aad = AadV1::from_stored_context(&row.aad)?;
        if aad.owner_user_id() != &owner
            || row.aad["secret_id"].as_str() != Some(row.secret_id.as_str())
            || row.aad["version"].as_u64() != Some(u64::from(row.version))
            || row.aad["classification"].as_str() != Some("mixed-rotation-e2e")
        {
            return Err("unexpected fixture owner".into());
        }
        let plain = open_v02(
            &provider,
            &WrappedDek::new(version, hex::decode(row.wrapped_dek)?)?,
            &Ciphertext::new(hex::decode(row.ciphertext)?)?,
            &Nonce::parse(&hex::decode(row.nonce)?)?,
            &aad,
        )?;
        if plain.as_bytes() != expected {
            return Err("fixture content mismatch".into());
        }
    }
    // Do not return plaintext, keys, or encrypted values in the receipt.
    println!("{{\"verified_synthetic_versions\":4}}");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [] => run(),
        [flag] if flag == "--verify" => verify(),
        _ => Err("unsupported fixture command".into()),
    };
    if result.is_err() {
        eprintln!("disposable legacy fixture generation failed");
        std::process::exit(1);
    }
}
