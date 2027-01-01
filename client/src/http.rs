//! Agent side of the provider HTTP API (served by `credit-server`).
//!
//! Every request is a fresh connection (`Connection: close`) with only four headers: request
//! line, `Host`, `Content-Type`, `Content-Length`. No cookie, no user agent, no session and no
//! client identifier of any kind. The JSON body is padded with zeros to a multiple of
//! [`PAD_BUCKET`] bytes, so the body length says nothing about the proof size.
//!
//! Routes: `GET /v1/params`, `POST /v1/spend`, `POST /v1/exit`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use credit_stark::provider::Reject;
use serde_json::{json, Value};

use crate::client::ProviderParams;
use crate::error::Error;
use crate::wire::Envelope;

/// Request bodies are padded to a multiple of this many bytes.
pub const PAD_BUCKET: usize = 32768;

/// Stable wire code of a rejection.
pub fn reject_code(r: &Reject) -> &'static str {
    match r {
        Reject::WrongMode => "WrongMode",
        Reject::WrongDomain => "WrongDomain",
        Reject::WrongAudience => "WrongAudience",
        Reject::WrongRateLimit => "WrongRateLimit",
        Reject::WrongEpoch => "WrongEpoch",
        Reject::UnknownRoot => "UnknownRoot",
        Reject::RequestMismatch => "RequestMismatch",
        Reject::CreditSlotUsed => "CreditSlotUsed",
        Reject::RateSlotUsed => "RateSlotUsed",
        Reject::ExitKeyUsed => "ExitKeyUsed",
        Reject::BadProof(_) => "BadProof",
        Reject::Unavailable(_) => "Unavailable",
    }
}

pub fn reject_from_code(code: &str, detail: &str) -> Reject {
    match code {
        "WrongMode" => Reject::WrongMode,
        "WrongDomain" => Reject::WrongDomain,
        "WrongAudience" => Reject::WrongAudience,
        "WrongRateLimit" => Reject::WrongRateLimit,
        "WrongEpoch" => Reject::WrongEpoch,
        "UnknownRoot" => Reject::UnknownRoot,
        "RequestMismatch" => Reject::RequestMismatch,
        "CreditSlotUsed" => Reject::CreditSlotUsed,
        "RateSlotUsed" => Reject::RateSlotUsed,
        "ExitKeyUsed" => Reject::ExitKeyUsed,
        "BadProof" => Reject::BadProof(detail.to_string()),
        _ => Reject::Unavailable(format!("{code}: {detail}")),
    }
}

/// Builds the padded JSON body of a spend or exit request. The API request travels as a JSON
/// string, so it must be valid UTF-8; anything else is refused here instead of being changed
/// (a changed body would no longer match the digest bound in the proof).
pub fn request_body(env: &Envelope, request: &[u8]) -> Result<Vec<u8>, Error> {
    let text = std::str::from_utf8(request)
        .map_err(|_| Error::State("API request body is not valid UTF-8".into()))?;
    let mut v = json!({
        "envelope": env,
        "request": text,
        "pad": "",
    });
    let base = serde_json::to_vec(&v).expect("serializes").len();
    let target = base.div_ceil(PAD_BUCKET) * PAD_BUCKET;
    v["pad"] = Value::String("0".repeat(target - base));
    Ok(serde_json::to_vec(&v).expect("serializes"))
}

/// A provider endpoint `http://host:port`.
#[derive(Clone, Debug)]
pub struct Endpoint {
    host: String,
    port: u16,
}

/// Status and parsed JSON body of one HTTP answer.
#[derive(Clone, Debug)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Endpoint {
    pub fn new(url: &str) -> Result<Self, Error> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| Error::Rpc(format!("only http:// URLs are supported: {url}")))?;
        let rest = rest.trim_end_matches('/');
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or_else(|| Error::Rpc(format!("missing port in {url}")))?;
        Ok(Endpoint {
            host: host.to_string(),
            port: port.parse().map_err(|_| Error::Rpc(format!("bad port in {url}")))?,
        })
    }

    /// Raw HTTP exchange. `body = None` sends a GET.
    pub fn exchange(&self, path: &str, body: Option<&[u8]>) -> Result<Answer, Error> {
        let mut s = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|e| Error::Rpc(format!("connect: {e}")))?;
        s.set_read_timeout(Some(Duration::from_secs(60))).ok();
        s.set_nodelay(true).ok();
        let mut req = match body {
            Some(b) => format!(
                "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                self.host,
                self.port,
                b.len()
            )
            .into_bytes(),
            None => format!(
                "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                self.host, self.port
            )
            .into_bytes(),
        };
        if let Some(b) = body {
            req.extend_from_slice(b);
        }
        s.write_all(&req).map_err(|e| Error::Rpc(format!("write: {e}")))?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).map_err(|e| Error::Rpc(format!("read: {e}")))?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| Error::Rpc("no HTTP header end".into()))?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| Error::Rpc("bad status line".into()))?;
        let body: Value = serde_json::from_slice(&raw[split + 4..])
            .map_err(|e| Error::Rpc(format!("json: {e}")))?;
        Ok(Answer { status, body })
    }

    /// Current provider parameters (audience, rate limit, epoch).
    pub fn params(&self) -> Result<ProviderParams, Error> {
        let a = self.exchange("/v1/params", None)?;
        let b = &a.body;
        let bad = || Error::Rpc(format!("bad params answer: {b}"));
        Ok(ProviderParams {
            audience: b["audience"].as_str().ok_or_else(bad)?.to_string(),
            rate_limit: b["rate_limit"].as_u64().ok_or_else(bad)? as u32,
            epoch: b["epoch"].as_u64().ok_or_else(bad)?,
        })
    }

    fn post(&self, path: &str, env: &Envelope, request: &[u8]) -> Result<Value, Reject> {
        let body = request_body(env, request).map_err(|e| Reject::Unavailable(e.to_string()))?;
        let a = self
            .exchange(path, Some(&body))
            .map_err(|e| Reject::Unavailable(e.to_string()))?;
        if a.status == 200 {
            return Ok(a.body);
        }
        Err(reject_from_code(
            a.body["error"].as_str().unwrap_or("Unknown"),
            a.body["detail"].as_str().unwrap_or(""),
        ))
    }

    /// Submits one spend. On success returns the API answer (`result` field).
    pub fn spend(&self, env: &Envelope, request: &[u8]) -> Result<Value, Reject> {
        self.post("/v1/spend", env, request).map(|b| b["result"].clone())
    }

    /// Submits an exit. On success returns the signed voucher object.
    pub fn exit(&self, env: &Envelope, request: &[u8]) -> Result<Value, Reject> {
        self.post("/v1/exit", env, request).map(|b| b["voucher"].clone())
    }
}
