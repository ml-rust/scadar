//! Minimal blocking HTTP/1.1 and WebSocket client over `std::net::TcpStream`.

use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Status line code, head, and body of one response.
pub(super) struct Reply {
    pub(super) status: u16,
    pub(super) head: String,
    pub(super) body: String,
}

fn connect(addr: SocketAddr) -> Result<TcpStream, Box<dyn Error>> {
    let stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    Ok(stream)
}

/// Send one request and read the response until the server closes the connection.
pub(super) fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<Reply, Box<dyn Error>> {
    request_typed(addr, method, path, token, body, "application/json")
}

/// [`request`] with a POST body of `content_type`.
pub(super) fn request_typed(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    content_type: &str,
) -> Result<Reply, Box<dyn Error>> {
    let mut stream = connect(addr)?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = token {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    let body = body.unwrap_or_default();
    if method == "POST" {
        req.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or("no response head")?;
    let status = head
        .split(' ')
        .nth(1)
        .ok_or("no status code")?
        .parse::<u16>()?;
    Ok(Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    })
}

fn read_head(stream: &mut TcpStream) -> Result<String, Box<dyn Error>> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.extend_from_slice(&byte);
        if head.len() > 4_096 {
            return Err("response head too long".into());
        }
    }
    Ok(String::from_utf8(head)?)
}

/// Open `/ws` with `token`; fails unless the server switches protocols.
pub(super) fn open_ws(addr: SocketAddr, token: &str) -> Result<TcpStream, Box<dyn Error>> {
    let mut stream = connect(addr)?;
    let req = format!(
        "GET /ws?token={token} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let head = read_head(&mut stream)?;
    if !head.starts_with("HTTP/1.1 101 ") {
        return Err(format!("unexpected upgrade reply: {head}").into());
    }
    Ok(stream)
}

/// Read one unmasked server frame: opcode and payload.
pub(super) fn read_frame(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), Box<dyn Error>> {
    let mut hdr = [0_u8; 2];
    stream.read_exact(&mut hdr)?;
    let [b0, b1] = hdr;
    let len = match b1 & 0x7f {
        126 => {
            let mut ext = [0_u8; 2];
            stream.read_exact(&mut ext)?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0_u8; 8];
            stream.read_exact(&mut ext)?;
            usize::try_from(u64::from_be_bytes(ext))?
        }
        n => usize::from(n),
    };
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload)?;
    Ok((b0 & 0x0f, payload))
}
