//! Verify a native nerdctl image metadata observation against a directly
//! pinned platform manifest. This is not a signature, attestation, layer
//! rehash, or proof that the image contents are trustworthy.

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::containerd_preflight::is_digest_image;

const MAX_IMAGE_RESPONSE: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeImageError {
    InvalidConfiguration,
    InvalidResponse,
    Mismatch,
    OutputLimit,
}

/// OCI protocol ChainID and the expected immediate parent, derived solely
/// from the ordered DiffIDs of the pinned manifest's image configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeImageChain {
    pub(crate) leaf: String,
    pub(crate) parent: Option<String>,
}

pub fn verify_direct_platform_manifest(
    expected_reference: &str,
    architecture: &str,
    json: &[u8],
) -> Result<NativeImageChain, NativeImageError> {
    if !is_digest_image(expected_reference)
        || expected_reference.starts_with('-')
        || !matches!(architecture, "amd64" | "arm64")
    {
        return Err(NativeImageError::InvalidConfiguration);
    }
    let (_, digest) = expected_reference
        .rsplit_once('@')
        .ok_or(NativeImageError::InvalidConfiguration)?;
    if json.len() > MAX_IMAGE_RESPONSE {
        return Err(NativeImageError::OutputLimit);
    }
    let [record]: [NativeImage; 1] =
        serde_json::from_slice(json).map_err(|_| NativeImageError::InvalidResponse)?;
    if record.image.name != expected_reference
        || record.image.target.digest != digest
        || !record.image.target.is_image_manifest()
        || record.index_desc.is_some()
        || record.manifest_desc.digest != digest
        || record.manifest_desc.media_type != record.image.target.media_type
        || record.manifest.schema_version != 2
        || record.manifest.config.digest != record.image_config_desc.digest
        || !record.image_config_desc.is_image_config()
        || record.manifest.config.media_type != record.image_config_desc.media_type
        || !valid_digest(&record.image_config_desc.digest)
        || record.image_config.os != "linux"
        || record.image_config.architecture != architecture
        || record
            .image_config
            .config
            .volumes
            .is_some_and(|v| !v.is_empty())
        || !safe_synthetic_image_labels(record.image_config.config.labels.as_ref())
        || record.image_config.rootfs.kind != "layers"
        || record.image_config.rootfs.diff_ids.is_empty()
        || record.manifest.layers.len() != record.image_config.rootfs.diff_ids.len()
        || !record
            .image_config
            .rootfs
            .diff_ids
            .iter()
            .all(|id| valid_digest(id))
        || !record
            .manifest
            .layers
            .iter()
            .all(|layer| valid_digest(&layer.digest))
    {
        return Err(NativeImageError::Mismatch);
    }
    let mut chain = record.image_config.rootfs.diff_ids.into_iter();
    let mut leaf = chain.next().ok_or(NativeImageError::Mismatch)?;
    let mut parent = None;
    for diff in chain {
        let previous = leaf;
        // OCI image-spec v1.1.1: SHA256(ChainID(parent) + " " + DiffID).
        // No application cryptographic policy is changed by this wire format.
        let digest = Sha256::digest(format!("{previous} {diff}"));
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        leaf = format!("sha256:{hex}");
        parent = Some(previous);
    }
    Ok(NativeImageChain { leaf, parent })
}

/// Only a committed snapshot at the derived ChainID with the exact parent
/// may qualify the fixed image as already unpacked. Missing/active/view
/// snapshots, malformed responses, and a different parent fail before create.
pub(crate) fn verify_unpacked_snapshot(
    expected: &NativeImageChain,
    json: &[u8],
) -> Result<(), NativeImageError> {
    verify_snapshot(
        "Committed",
        &expected.leaf,
        expected.parent.as_deref(),
        json,
    )
}

/// nerdctl v2.3.5 uses WithNewSnapshot with the exact container ID.
/// Its active rootfs snapshot must descend directly from the verified chain.
pub(crate) fn verify_created_snapshot(
    expected: &NativeImageChain,
    container_id: &str,
    json: &[u8],
) -> Result<(), NativeImageError> {
    if container_id.len() != 64
        || !container_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(NativeImageError::InvalidConfiguration);
    }
    verify_snapshot("Active", container_id, Some(&expected.leaf), json)
}

fn verify_snapshot(
    kind: &str,
    name: &str,
    parent: Option<&str>,
    json: &[u8],
) -> Result<(), NativeImageError> {
    if json.len() > MAX_IMAGE_RESPONSE {
        return Err(NativeImageError::OutputLimit);
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Snapshot {
        kind: String,
        name: String,
        parent: Option<String>,
    }
    let snapshot: Snapshot =
        serde_json::from_slice(json).map_err(|_| NativeImageError::InvalidResponse)?;
    if snapshot.kind != kind
        || snapshot.name != name
        || snapshot.parent.as_deref().unwrap_or("") != parent.unwrap_or("")
    {
        return Err(NativeImageError::Mismatch);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeImage {
    image: ImageRecord,
    index_desc: Option<Descriptor>,
    manifest_desc: Descriptor,
    manifest: Manifest,
    image_config_desc: Descriptor,
    image_config: ImageConfiguration,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImageRecord {
    name: String,
    target: Descriptor,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
}

impl Descriptor {
    fn is_image_manifest(&self) -> bool {
        matches!(
            self.media_type.as_str(),
            "application/vnd.oci.image.manifest.v1+json"
                | "application/vnd.docker.distribution.manifest.v2+json"
        )
    }
    fn is_image_config(&self) -> bool {
        matches!(
            self.media_type.as_str(),
            "application/vnd.oci.image.config.v1+json"
                | "application/vnd.docker.container.image.v1+json"
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    config: Descriptor,
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct ImageConfiguration {
    architecture: String,
    os: String,
    config: ImageConfigFields,
    rootfs: ImageRootfs,
}

#[derive(Deserialize)]
struct ImageConfigFields {
    #[serde(rename = "Volumes")]
    volumes: Option<std::collections::BTreeMap<String, serde_json::Value>>,
    #[serde(rename = "Labels")]
    labels: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct ImageRootfs {
    #[serde(rename = "type")]
    kind: String,
    diff_ids: Vec<String>,
}

// nerdctl 2.3.5 copies image labels into container metadata without the
// newer reserved-label filtering. Do not permit a qualification image to
// forge nerdctl's internal state, lifecycle or host-path labels. Restrict
// metadata to the OCI informational namespace; never accept arbitrary labels.
fn safe_synthetic_image_labels(
    labels: Option<&std::collections::BTreeMap<String, String>>,
) -> bool {
    labels.is_none_or(|labels| {
        labels.keys().all(|key| {
            key.strip_prefix("org.opencontainers.image.")
                .is_some_and(|suffix| {
                    !suffix.is_empty()
                        && suffix
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                })
        })
    })
}

fn valid_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn native_image_metadata_must_match_direct_platform_manifest() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let config = format!("sha256:{}", "b".repeat(64));
        let layer = format!("sha256:{}", "c".repeat(64));
        let diff = format!("sha256:{}", "d".repeat(64));
        let name = format!("example.invalid/worker@{digest}");
        let manifest =
            json!({"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":digest});
        let config =
            json!({"mediaType":"application/vnd.oci.image.config.v1+json","digest":config});
        let mut data = json!([{
            "Image": {"Name":name, "Target":manifest},
            "ManifestDesc":manifest,
            "Manifest":{"schemaVersion":2,"config":config,"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":layer}]},
            "ImageConfigDesc":config,
            "ImageConfig":{"architecture":"arm64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[diff]}}
        }]);
        let check = |data: &serde_json::Value| {
            verify_direct_platform_manifest(&name, "arm64", &serde_json::to_vec(data).unwrap())
        };
        assert_eq!(
            check(&data),
            Ok(NativeImageChain {
                leaf: diff.clone(),
                parent: None
            })
        );
        let mut two_layers = data.clone();
        two_layers[0]["Manifest"]["layers"]
            .as_array_mut()
            .unwrap()
            .push(
                json!({"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":layer}),
            );
        two_layers[0]["ImageConfig"]["rootfs"]["diff_ids"]
            .as_array_mut()
            .unwrap()
            .push(json!(format!("sha256:{}", "e".repeat(64))));
        assert_eq!(
            check(&two_layers),
            Ok(NativeImageChain {
                leaf: "sha256:5b6f531f9f939e900683efe5e9c4d8ccac9f4ce5183ae618a26fa226c720addd"
                    .to_owned(),
                parent: Some(diff.clone()),
            })
        );
        for (pointer, wrong) in [
            ("/0/Image/Name", json!("example.invalid/worker:latest")),
            ("/0/Image/Target/digest", json!("sha256:bad")),
            ("/0/ManifestDesc/digest", json!("sha256:bad")),
            ("/0/ImageConfig/architecture", json!("amd64")),
            ("/0/ImageConfig/config", json!({"Volumes":{"/data":{}}})),
            (
                "/0/ImageConfig/config",
                json!({"Labels":{"nerdctl/synthetic-test":"/host"}}),
            ),
        ] {
            let original = std::mem::replace(data.pointer_mut(pointer).unwrap(), wrong);
            assert_eq!(check(&data), Err(NativeImageError::Mismatch), "{pointer}");
            *data.pointer_mut(pointer).unwrap() = original;
        }
        data[0]["IndexDesc"] = manifest;
        assert_eq!(check(&data), Err(NativeImageError::Mismatch));
    }
    #[test]
    fn unpacked_chain_rejects_wrong_kind_identity_or_parent() {
        let expected = NativeImageChain {
            leaf: "sha256:5b6f531f9f939e900683efe5e9c4d8ccac9f4ce5183ae618a26fa226c720addd"
                .to_owned(),
            parent: Some(
                "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                    .to_owned(),
            ),
        };
        let mut good = json!({"Kind":"Committed","Name":expected.leaf,"Parent":expected.parent});
        let check = |value: &serde_json::Value| {
            verify_unpacked_snapshot(&expected, &serde_json::to_vec(value).unwrap())
        };
        assert_eq!(check(&good), Ok(()));
        for (field, wrong) in [
            ("Kind", json!("Active")),
            ("Kind", json!("View")),
            ("Name", json!("sha256:wrong")),
            ("Parent", json!("sha256:wrong")),
            ("Parent", json!(null)),
        ] {
            let original = std::mem::replace(&mut good[field], wrong);
            assert_eq!(check(&good), Err(NativeImageError::Mismatch));
            good[field] = original;
        }
    }
    #[test]
    fn created_snapshot_requires_exact_container_id_and_chain_parent() {
        let expected = NativeImageChain {
            leaf: format!("sha256:{}", "a".repeat(64)),
            parent: None,
        };
        let id = "b".repeat(64);
        let good = json!({"Kind":"Active", "Name":id, "Parent":expected.leaf});
        let check = |value: &serde_json::Value| {
            verify_created_snapshot(&expected, &id, &serde_json::to_vec(value).unwrap())
        };
        assert_eq!(check(&good), Ok(()));
        for (field, wrong) in [
            ("Kind", json!("Committed")),
            ("Name", json!("c".repeat(64))),
            ("Parent", json!(format!("sha256:{}", "d".repeat(64)))),
            ("Parent", json!(null)),
        ] {
            let mut value = good.clone();
            value[field] = wrong;
            assert_eq!(check(&value), Err(NativeImageError::Mismatch));
        }
        assert_eq!(
            verify_created_snapshot(&expected, "--help", &serde_json::to_vec(&good).unwrap()),
            Err(NativeImageError::InvalidConfiguration),
        );
    }
}
