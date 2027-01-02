use crate::client::{self, Error};
use reqwest::{StatusCode, header};
use serde::{Deserialize, Serialize};

const MAX_STATUS: usize = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Readiness {
    status: String,
    supabase: String,
    master_key: String,
    // The field must be present even when the server cannot measure disk space.
    disk_free_mb: serde_json::Value,
}

fn decode(body: &[u8], status: StatusCode) -> Result<(Readiness, bool), Error> {
    let report: Readiness = serde_json::from_slice(body).map_err(|_| Error::InvalidResponse)?;
    if !matches!(report.supabase.as_str(), "ok" | "ng")
        || !matches!(report.master_key.as_str(), "loaded" | "not_loaded")
        || !(report.disk_free_mb.is_null() || report.disk_free_mb.as_u64().is_some())
    {
        return Err(Error::InvalidResponse);
    }
    let ready = report.supabase == "ok" && report.master_key == "loaded";
    if (ready && (status != StatusCode::OK || report.status != "ready"))
        || (!ready && (status != StatusCode::SERVICE_UNAVAILABLE || report.status != "not_ready"))
    {
        return Err(Error::InvalidResponse);
    }
    Ok((report, ready))
}

pub(crate) async fn query(endpoint: &str) -> Result<(Readiness, bool), Error> {
    let url = client::endpoint(endpoint)?
        .join("/ready")
        .map_err(|_| Error::Configuration)?;
    // This intentionally uses the existing public readiness endpoint. Do not
    // read the user's JWT or attach an Authorization header.
    let mut response = client::build_http()?
        .get(url)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| Error::Transport)?;
    let status = response.status();
    if !matches!(status, StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE) {
        return Err(Error::Http(status.as_u16()));
    }
    if !response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|text| {
            text.split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
        || response
            .content_length()
            .is_some_and(|n| n > MAX_STATUS as u64)
    {
        return Err(Error::InvalidResponse);
    }
    let mut body = Vec::with_capacity(MAX_STATUS);
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
        if chunk.len() > MAX_STATUS - body.len() {
            return Err(Error::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    decode(&body, status)
}
