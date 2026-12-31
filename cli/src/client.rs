use reqwest::{Client as HttpClient, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt, time::Duration};
use uuid::{Uuid, Version};
use zeroize::Zeroizing;

const MAX_REPLY: usize = 4 * 1024 * 1024;
pub const MAX_INPUT: usize = 512 * 1024;
const MAX_RECEIPT: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Usage,
    Configuration,
    Transport,
    Http(u16),
    InvalidResponse,
    Output,
    Input,
    WriteUnconfirmed,
    ReceiptOutput,
    #[cfg(unix)]
    InvalidEnvironmentValue,
    #[cfg(unix)]
    ChildStart,
    #[cfg(unix)]
    ChildWait,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => write!(f, "invalid command or arguments"),
            Self::Configuration => write!(f, "invalid server URL or user JWT configuration"),
            Self::Transport => write!(f, "request failed; no response accepted"),
            Self::Http(status) => write!(f, "server returned HTTP {status}"),
            Self::InvalidResponse => write!(f, "server response rejected"),
            Self::Output => write!(f, "output failed"),
            Self::Input => write!(f, "read secret from non-terminal stdin, at most 512 KiB"),
            Self::WriteUnconfirmed => {
                write!(f, "write outcome not confirmed; do not retry blindly")
            }
            #[cfg(unix)]
            Self::InvalidEnvironmentValue => write!(
                f,
                "secret cannot be represented in the requested environment"
            ),
            #[cfg(unix)]
            Self::ChildStart => write!(f, "application could not be started"),
            #[cfg(unix)]
            Self::ChildWait => write!(f, "application exit could not be confirmed"),
            Self::ReceiptOutput => write!(
                f,
                "write confirmed, but receipt output failed; do not retry"
            ),
        }
    }
}

pub fn secret_id(value: &str) -> Result<Uuid, Error> {
    let id = Uuid::parse_str(value).map_err(|_| Error::Usage)?;
    if id.get_version() != Some(Version::Random) || id.hyphenated().to_string() != value {
        return Err(Error::Usage);
    }
    Ok(id)
}

fn validate_alias_syntax(value: &str) -> Result<(), Error> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::Usage);
    }
    Ok(())
}

pub fn validate_alias(value: &str) -> Result<(), Error> {
    validate_alias_syntax(value)?;
    if Uuid::parse_str(value).is_ok() {
        return Err(Error::Usage);
    }
    Ok(())
}

pub fn validate_metadata(value: &str) -> Result<(), Error> {
    if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(Error::Usage);
    }
    Ok(())
}

pub(crate) fn endpoint(value: &str) -> Result<Url, Error> {
    let url = Url::parse(value).map_err(|_| Error::Configuration)?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
    // Only the explicit numeric loopback addresses are permitted without TLS.
    let transport = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !transport
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(Error::Configuration);
    }
    Ok(url)
}

pub(crate) fn build_http() -> Result<HttpClient, Error> {
    HttpClient::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(80))
        .build()
        .map_err(|_| Error::Configuration)
}

pub struct Client {
    base: Url,
    http: HttpClient,
    authorization: header::HeaderValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasReply<'a> {
    secret_alias_id: &'a str,
    secret_id: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AliasCreateReceipt {
    secret_alias_id: String,
    secret_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AliasRenameReceipt {
    secret_alias_id: String,
}

#[derive(Serialize)]
struct AliasWriteRequest<'a> {
    alias: &'a str,
}

fn decode_alias_create(body: &[u8], expected: Uuid) -> Result<AliasCreateReceipt, Error> {
    let receipt: AliasCreateReceipt =
        serde_json::from_slice(body).map_err(|_| Error::WriteUnconfirmed)?;
    let id = secret_id(&receipt.secret_alias_id).map_err(|_| Error::WriteUnconfirmed)?;
    let secret = secret_id(&receipt.secret_id).map_err(|_| Error::WriteUnconfirmed)?;
    if secret != expected || id == secret {
        return Err(Error::WriteUnconfirmed);
    }
    Ok(receipt)
}

fn decode_alias_rename(body: &[u8], expected: Uuid) -> Result<AliasRenameReceipt, Error> {
    let receipt: AliasRenameReceipt =
        serde_json::from_slice(body).map_err(|_| Error::WriteUnconfirmed)?;
    if secret_id(&receipt.secret_alias_id).map_err(|_| Error::WriteUnconfirmed)? != expected {
        return Err(Error::WriteUnconfirmed);
    }
    Ok(receipt)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AliasSummary {
    secret_alias_id: String,
    secret_id: String,
    alias: String,
    created_at: String,
    updated_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AliasPage {
    aliases: Vec<AliasSummary>,
    limit: u32,
    offset: u32,
    total_returned: u32,
}

pub fn validate_page(limit: u32, offset: u32) -> Result<(), Error> {
    // The existing PostgreSQL RPC takes signed integer parameters.
    if !(1..=1000).contains(&limit) || offset > i32::MAX as u32 {
        return Err(Error::Usage);
    }
    Ok(())
}

fn decode_alias_page(body: &[u8], limit: u32, offset: u32) -> Result<AliasPage, Error> {
    let page: AliasPage = serde_json::from_slice(body).map_err(|_| Error::InvalidResponse)?;
    if page.limit != limit
        || page.offset != offset
        || page.total_returned > limit
        || page.aliases.len() != page.total_returned as usize
    {
        return Err(Error::InvalidResponse);
    }
    let mut ids = HashSet::new();
    let mut secrets = HashSet::new();
    let mut aliases = HashSet::new();
    for item in &page.aliases {
        let id = secret_id(&item.secret_alias_id).map_err(|_| Error::InvalidResponse)?;
        let secret = secret_id(&item.secret_id).map_err(|_| Error::InvalidResponse)?;
        // Unlike lookup arguments, listing can represent any normalized server alias.
        validate_alias_syntax(&item.alias).map_err(|_| Error::InvalidResponse)?;
        if !ids.insert(id)
            || !secrets.insert(secret)
            || !aliases.insert(item.alias.as_str())
            || [&item.created_at, &item.updated_at].iter().any(|value| {
                value.is_empty() || value.len() > 128 || value.chars().any(char::is_control)
            })
        {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(page)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretReply<'a> {
    secret_id: &'a str,
    version: u32,
    encoding: &'a str,
    plaintext_hex: &'a str,
}

#[derive(Serialize)]
struct CreateRequest<'a> {
    classification: &'a str,
    device_id: &'a str,
    plaintext_hex: &'a str,
}

#[derive(Serialize)]
struct RotateRequest<'a> {
    device_id: &'a str,
    plaintext_hex: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WriteReceipt {
    secret_id: String,
    version: u32,
    secret_version_id: String,
}

fn decode_receipt(body: &[u8], expected: Option<Uuid>) -> Result<WriteReceipt, Error> {
    let receipt: WriteReceipt =
        serde_json::from_slice(body).map_err(|_| Error::WriteUnconfirmed)?;
    let id = secret_id(&receipt.secret_id).map_err(|_| Error::WriteUnconfirmed)?;
    let version_id = secret_id(&receipt.secret_version_id).map_err(|_| Error::WriteUnconfirmed)?;
    if id == version_id
        || match expected {
            None => receipt.version != 1,
            Some(expected_id) => expected_id != id || receipt.version < 2,
        }
    {
        return Err(Error::WriteUnconfirmed);
    }
    Ok(receipt)
}

impl Client {
    pub fn new(endpoint_text: &str, token: &str) -> Result<Self, Error> {
        let base = endpoint(endpoint_text)?;
        // JWT syntax is validated by the SBC. Refuse malformed header material here.
        if token.is_empty()
            || token.len() > 16384
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::Configuration);
        }
        let value = Zeroizing::new(format!("Bearer {token}"));
        let mut authorization =
            header::HeaderValue::from_str(&value).map_err(|_| Error::Configuration)?;
        authorization.set_sensitive(true);
        let http = build_http()?;
        Ok(Self {
            base,
            http,
            authorization,
        })
    }

    async fn post(&self, path: &str, alias: Option<&str>) -> Result<Zeroizing<Vec<u8>>, Error> {
        let url = self.base.join(path).map_err(|_| Error::Configuration)?;
        let mut request = self
            .http
            .post(url)
            .header(header::AUTHORIZATION, self.authorization.clone())
            .header(header::ACCEPT, "application/json");
        if let Some(alias) = alias {
            request = request.json(&serde_json::json!({ "alias": alias }));
        }
        Self::read_json(request).await
    }

    async fn read_json(request: reqwest::RequestBuilder) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut response = request.send().await.map_err(|_| Error::Transport)?;
        if response.status() != StatusCode::OK {
            return Err(Error::Http(response.status().as_u16()));
        }
        let headers = response.headers();
        let json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                s.split(';')
                    .next()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
            });
        let no_store = headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|s| {
                s.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("no-store"))
            });
        if !json
            || !no_store
            || response
                .content_length()
                .is_some_and(|length| length > MAX_REPLY as u64)
        {
            return Err(Error::InvalidResponse);
        }
        // Reserve the bound once, so the accumulated plaintext reply is not
        // copied into abandoned allocations when the buffer grows.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_REPLY));
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
            if chunk.len() > MAX_REPLY - bytes.len() {
                return Err(Error::InvalidResponse);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    async fn write<T: Serialize>(
        &self,
        path: &str,
        request: &T,
        expected: Option<Uuid>,
    ) -> Result<WriteReceipt, Error> {
        let url = self.base.join(path).map_err(|_| Error::Configuration)?;
        let body = self
            .write_json(self.http.post(url).json(request), StatusCode::CREATED)
            .await?;
        decode_receipt(&body, expected)
    }

    async fn write_json(
        &self,
        request: reqwest::RequestBuilder,
        status: StatusCode,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        // No redirect or automatic retry is allowed, even if a committed write
        // loses its response. Metadata-only receipts do not require no-store.
        let mut response = request
            .header(header::AUTHORIZATION, self.authorization.clone())
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| Error::WriteUnconfirmed)?;
        if response.status() != status
            || !response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| {
                    s.split(';')
                        .next()
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
                })
            || response
                .content_length()
                .is_some_and(|n| n > MAX_RECEIPT as u64)
        {
            return Err(Error::WriteUnconfirmed);
        }
        let mut body = Zeroizing::new(Vec::with_capacity(MAX_RECEIPT));
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::WriteUnconfirmed)?
        {
            if chunk.len() > MAX_RECEIPT - body.len() {
                return Err(Error::WriteUnconfirmed);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    pub async fn create(
        &self,
        classification: &str,
        device_id: &str,
        plaintext: &[u8],
    ) -> Result<WriteReceipt, Error> {
        validate_metadata(classification)?;
        validate_metadata(device_id)?;
        if plaintext.len() > MAX_INPUT {
            return Err(Error::Input);
        }
        let encoded = Zeroizing::new(hex::encode(plaintext));
        self.write(
            "/v1/secrets",
            &CreateRequest {
                classification,
                device_id,
                plaintext_hex: &encoded,
            },
            None,
        )
        .await
    }

    pub async fn rotate(
        &self,
        id: Uuid,
        device_id: &str,
        plaintext: &[u8],
    ) -> Result<WriteReceipt, Error> {
        validate_metadata(device_id)?;
        if plaintext.len() > MAX_INPUT {
            return Err(Error::Input);
        }
        let encoded = Zeroizing::new(hex::encode(plaintext));
        self.write(
            &format!("/v1/secrets/{id}/versions"),
            &RotateRequest {
                device_id,
                plaintext_hex: &encoded,
            },
            Some(id),
        )
        .await
    }

    pub async fn create_alias(&self, id: Uuid, alias: &str) -> Result<AliasCreateReceipt, Error> {
        validate_alias(alias)?;
        let url = self
            .base
            .join(&format!("/v1/secrets/{id}/aliases"))
            .map_err(|_| Error::Configuration)?;
        let body = self
            .write_json(
                self.http.post(url).json(&AliasWriteRequest { alias }),
                StatusCode::CREATED,
            )
            .await?;
        decode_alias_create(&body, id)
    }

    pub async fn rename_alias(&self, id: Uuid, alias: &str) -> Result<AliasRenameReceipt, Error> {
        validate_alias(alias)?;
        let url = self
            .base
            .join(&format!("/v1/aliases/{id}"))
            .map_err(|_| Error::Configuration)?;
        let body = self
            .write_json(
                self.http.put(url).json(&AliasWriteRequest { alias }),
                StatusCode::OK,
            )
            .await?;
        decode_alias_rename(&body, id)
    }

    pub async fn delete_alias(&self, id: Uuid) -> Result<(), Error> {
        let url = self
            .base
            .join(&format!("/v1/aliases/{id}"))
            .map_err(|_| Error::Configuration)?;
        let mut response = self
            .http
            .delete(url)
            .header(header::AUTHORIZATION, self.authorization.clone())
            .send()
            .await
            .map_err(|_| Error::WriteUnconfirmed)?;
        // The API confirms only by HTTP 204; no receipt body or returned ID.
        if response.status() != StatusCode::NO_CONTENT
            || response.content_length().is_some_and(|length| length != 0)
            || response
                .chunk()
                .await
                .map_err(|_| Error::WriteUnconfirmed)?
                .is_some()
        {
            return Err(Error::WriteUnconfirmed);
        }
        Ok(())
    }

    pub async fn list_aliases(&self, limit: u32, offset: u32) -> Result<AliasPage, Error> {
        validate_page(limit, offset)?;
        let mut url = self
            .base
            .join("/v1/aliases")
            .map_err(|_| Error::Configuration)?;
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string())
            .append_pair("offset", &offset.to_string());
        let body = Self::read_json(
            self.http
                .get(url)
                .header(header::AUTHORIZATION, self.authorization.clone())
                .header(header::ACCEPT, "application/json"),
        )
        .await?;
        decode_alias_page(&body, limit, offset)
    }

    pub async fn resolve(&self, alias: &str) -> Result<Uuid, Error> {
        validate_alias(alias)?;
        let body = self.post("/v1/aliases/resolve", Some(alias)).await?;
        let reply: AliasReply<'_> =
            serde_json::from_slice(&body).map_err(|_| Error::InvalidResponse)?;
        secret_id(reply.secret_alias_id).map_err(|_| Error::InvalidResponse)?;
        secret_id(reply.secret_id).map_err(|_| Error::InvalidResponse)
    }

    pub async fn get(&self, id: Uuid) -> Result<Zeroizing<Vec<u8>>, Error> {
        let path = format!("/v1/secrets/{id}/decrypt");
        let body = self.post(&path, None).await?;
        decode_secret(&body, id)
    }
}

fn decode_secret(body: &[u8], expected: Uuid) -> Result<Zeroizing<Vec<u8>>, Error> {
    let reply: SecretReply<'_> =
        serde_json::from_slice(body).map_err(|_| Error::InvalidResponse)?;
    if secret_id(reply.secret_id).map_err(|_| Error::InvalidResponse)? != expected
        || reply.version == 0
        || reply.encoding != "hex"
        || !reply.plaintext_hex.len().is_multiple_of(2)
        || !reply
            .plaintext_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(Error::InvalidResponse);
    }
    let mut plaintext = Zeroizing::new(vec![0; reply.plaintext_hex.len() / 2]);
    hex::decode_to_slice(reply.plaintext_hex, plaintext.as_mut_slice())
        .map_err(|_| Error::InvalidResponse)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header as header_matches, method, path},
    };

    const ID: &str = "11111111-1111-4111-8111-111111111111";
    const OTHER: &str = "22222222-2222-4222-8222-222222222222";
    const TOKEN: &str = "synthetic.jwt.value";

    fn valid_reply(id: &str) -> serde_json::Value {
        serde_json::json!({ "secret_id": id, "version": 1, "plaintext_hex": "7465737400", "encoding": "hex" })
    }
    fn response(body: serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .set_body_json(body)
            .insert_header("Cache-Control", "no-store")
    }

    #[test]
    fn endpoint_and_token_validation() {
        for valid in [
            "https://example.test",
            "https://example.test:8443/",
            "http://127.0.0.1:3000",
            "http://[::1]:3000",
        ] {
            assert!(Client::new(valid, TOKEN).is_ok(), "{valid}");
        }
        for invalid in [
            "http://example.test",
            "https://user:pass@example.test",
            "https://example.test/api",
            "https://example.test/?query",
            "https://example.test/#fragment",
            "file:///tmp/test",
        ] {
            assert!(
                matches!(Client::new(invalid, TOKEN), Err(Error::Configuration)),
                "{invalid}"
            );
        }
        assert!(matches!(
            Client::new("https://example.test", "not\nvalid"),
            Err(Error::Configuration)
        ));
        assert!(validate_alias("API_KEY").is_ok());
        for bad in ["", "a/b", "..", "alias%2f", ID, "a b"] {
            assert!(validate_alias(bad).is_err());
        }
    }

    #[test]
    fn response_must_bind_to_id_and_strict_hex() {
        let id = secret_id(ID).unwrap();
        assert_eq!(
            decode_secret(&serde_json::to_vec(&valid_reply(ID)).unwrap(), id)
                .unwrap()
                .as_slice(),
            b"test\0"
        );
        for v in [
            valid_reply(OTHER),
            serde_json::json!({"secret_id": ID, "version":0, "plaintext_hex":"aa", "encoding":"hex"}),
            serde_json::json!({"secret_id": ID, "version":1, "plaintext_hex":"AA", "encoding":"hex"}),
            serde_json::json!({"secret_id": ID, "version":1, "plaintext_hex":"a", "encoding":"hex"}),
            serde_json::json!({"secret_id": ID, "version":1, "plaintext_hex":"aa", "encoding":"text"}),
            serde_json::json!({"secret_id": ID, "version":1, "plaintext_hex":"aa", "encoding":"hex", "unexpected":true}),
        ] {
            assert_eq!(
                decode_secret(&serde_json::to_vec(&v).unwrap(), id),
                Err(Error::InvalidResponse)
            );
        }
        let duplicate = format!(
            r#"{{"secret_id":"{ID}","secret_id":"{OTHER}","version":1,"plaintext_hex":"aa","encoding":"hex"}}"#
        );
        assert_eq!(
            decode_secret(duplicate.as_bytes(), id),
            Err(Error::InvalidResponse)
        );
    }

    #[tokio::test]
    async fn alias_resolve_and_get_use_only_user_api() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/aliases/resolve"))
            .and(header_matches(
                "authorization",
                format!("Bearer {TOKEN}").as_str(),
            ))
            .and(wiremock::matchers::body_json(
                serde_json::json!({"alias":"API_KEY"}),
            ))
            .respond_with(response(
                serde_json::json!({"secret_id":ID,"secret_alias_id":OTHER}),
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/secrets/{ID}/decrypt").as_str()))
            .and(header_matches(
                "authorization",
                format!("Bearer {TOKEN}").as_str(),
            ))
            .respond_with(response(valid_reply(ID)))
            .expect(1)
            .mount(&server)
            .await;
        let api = Client::new(&server.uri(), TOKEN).unwrap();
        let id = api.resolve("API_KEY").await.unwrap();
        assert_eq!(api.get(id).await.unwrap().as_slice(), b"test\0");
    }

    #[tokio::test]
    async fn no_redirect_or_non_success_adoption() {
        let server = MockServer::start().await;
        let other = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/secrets/{ID}/decrypt").as_str()))
            .respond_with(
                ResponseTemplate::new(307).insert_header("Location", other.uri().as_str()),
            )
            .expect(1)
            .mount(&server)
            .await;
        let api = Client::new(&server.uri(), TOKEN).unwrap();
        assert_eq!(api.get(secret_id(ID).unwrap()).await, Err(Error::Http(307)));
        assert!(other.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn reject_cacheable_and_mismatched_replies() {
        for template in [
            ResponseTemplate::new(200).set_body_json(valid_reply(ID)),
            response(valid_reply(OTHER)),
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .set_body_string("not json"),
            response(
                serde_json::json!({"secret_id": ID, "version":1,"plaintext_hex":"a".repeat(MAX_REPLY),"encoding":"hex"}),
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/secrets/{ID}/decrypt").as_str()))
                .respond_with(template)
                .expect(1)
                .mount(&server)
                .await;
            let api = Client::new(&server.uri(), TOKEN).unwrap();
            assert_eq!(
                api.get(secret_id(ID).unwrap()).await,
                Err(Error::InvalidResponse)
            );
        }
    }
}
