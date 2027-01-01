//! Minimal blocking JSON-RPC client over plain HTTP/1.1 (no TLS, no proxy). It is meant for a
//! local node such as anvil; the client library never needs a third-party RPC service.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::Error;

#[derive(Clone, Debug)]
pub struct Rpc {
    host: String,
    port: u16,
    path: String,
}

impl Rpc {
    /// Accepts `http://host:port[/path]`.
    pub fn new(url: &str) -> Result<Self, Error> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| Error::Rpc(format!("only http:// URLs are supported: {url}")))?;
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse().map_err(|_| Error::Rpc(format!("bad port in {url}")))?,
            ),
            None => (hostport.to_string(), 80),
        };
        Ok(Rpc { host, port, path })
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let mut s = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|e| Error::Rpc(format!("connect: {e}")))?;
        s.set_read_timeout(Some(Duration::from_secs(60))).ok();
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path,
            self.host,
            self.port,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).map_err(|e| Error::Rpc(format!("write: {e}")))?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).map_err(|e| Error::Rpc(format!("read: {e}")))?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| Error::Rpc("no HTTP header end".into()))?;
        let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
        let mut payload = raw[split + 4..].to_vec();
        if head.contains("transfer-encoding: chunked") {
            payload = dechunk(&payload)?;
        }
        let v: Value = serde_json::from_slice(&payload)
            .map_err(|e| Error::Rpc(format!("json: {e}")))?;
        if let Some(err) = v.get("error") {
            return Err(Error::Rpc(format!("{method}: {err}")));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn block_number(&self) -> Result<u64, Error> {
        parse_u64(&self.call("eth_blockNumber", json!([]))?)
    }

    pub fn chain_id(&self) -> Result<u64, Error> {
        parse_u64(&self.call("eth_chainId", json!([]))?)
    }

    pub fn eth_call(&self, to: &[u8; 20], data: &[u8]) -> Result<Vec<u8>, Error> {
        let r = self.call(
            "eth_call",
            json!([{"to": hx(to), "data": hx(data)}, "latest"]),
        )?;
        unhex(r.as_str().unwrap_or(""))
    }

    /// `eth_call` against the state at block `block`.
    pub fn eth_call_at(&self, to: &[u8; 20], data: &[u8], block: u64) -> Result<Vec<u8>, Error> {
        let r = self.call(
            "eth_call",
            json!([{"to": hx(to), "data": hx(data)}, format!("0x{block:x}")]),
        )?;
        unhex(r.as_str().unwrap_or(""))
    }
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let eol = b
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| Error::Rpc("bad chunk".into()))?;
        let len = usize::from_str_radix(String::from_utf8_lossy(&b[..eol]).trim(), 16)
            .map_err(|_| Error::Rpc("bad chunk size".into()))?;
        b = &b[eol + 2..];
        if len == 0 {
            return Ok(out);
        }
        if b.len() < len + 2 {
            return Err(Error::Rpc("short chunk".into()));
        }
        out.extend_from_slice(&b[..len]);
        b = &b[len + 2..];
    }
}

pub fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

pub fn unhex(s: &str) -> Result<Vec<u8>, Error> {
    let s = s.trim_start_matches("0x");
    if s.len() % 2 == 1 {
        return hex::decode(format!("0{s}")).map_err(|e| Error::Rpc(format!("hex: {e}")));
    }
    hex::decode(s).map_err(|e| Error::Rpc(format!("hex: {e}")))
}

pub fn parse_u64(v: &Value) -> Result<u64, Error> {
    let s = v.as_str().ok_or_else(|| Error::Rpc(format!("expected hex quantity, got {v}")))?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| Error::Rpc(format!("quantity: {e}")))
}

pub fn parse_u128(v: &Value) -> Result<u128, Error> {
    let s = v.as_str().ok_or_else(|| Error::Rpc(format!("expected hex quantity, got {v}")))?;
    u128::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| Error::Rpc(format!("quantity: {e}")))
}

pub fn addr(s: &str) -> Result<[u8; 20], Error> {
    unhex(s)?
        .try_into()
        .map_err(|_| Error::Rpc(format!("not a 20-byte address: {s}")))
}
