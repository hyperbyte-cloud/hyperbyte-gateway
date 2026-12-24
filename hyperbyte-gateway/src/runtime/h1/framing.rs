//! HTTP/1 message framing: how long each request and response body is.
//!
//! Pure functions over byte buffers, no I/O. Limits and status codes follow nginx
//! with ingress-nginx defaults. Heads and chunks are always re-serialized before
//! they are forwarded, so leniency here never reaches an upstream.

use std::mem::MaybeUninit;

/// nginx `large_client_header_buffers 4 8k`: one line must fit in 8 KiB, the block in 32 KiB.
pub const MAX_LINE: usize = 8 * 1024;
pub const MAX_HEADER_BLOCK: usize = 32 * 1024;
pub const MAX_HEADERS: usize = 512;
const MAX_RESPONSE_HEADERS: usize = 128;
const MAX_CHUNK_EXT: usize = 4096;
const MAX_TRAILERS: usize = 32 * 1024;

pub const CHUNK_END: &[u8] = b"0\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    None,
    Length(u64),
    Chunked,
    CloseDelimited,
    Tunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingError {
    BadRequest,
    UriTooLong,
    NotImplemented,
    BadGateway,
}

impl FramingError {
    pub fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::UriTooLong => 414,
            Self::NotImplemented => 501,
            Self::BadGateway => 502,
        }
    }
}

#[derive(Debug)]
pub struct RequestHead<'a> {
    pub method: &'a str,
    /// Origin-form target forwarded upstream (absolute-form is reduced to path and query).
    pub target: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub host: &'a str,
    /// Minor version: 0 or 1.
    pub version: u8,
    pub keep_alive: bool,
    pub body: BodyKind,
    /// The client's `Content-Length`, kept so a declared zero is forwarded (`body` is `None` then).
    pub declared_length: Option<u64>,
    pub upgrade: bool,
    pub expect_continue: bool,
    /// End-to-end headers. Hop-by-hop headers and the ones the proxy sets itself are left out.
    pub headers: Vec<(&'a str, &'a [u8])>,
    /// The client's own `X-Forwarded-For`, `-Host`, `-Port` and `-Proto`: perhaps a proxy's word.
    pub forwarded: Vec<(&'a str, &'a [u8])>,
    pub head_len: usize,
}

#[derive(Debug)]
pub struct ResponseHead<'a> {
    pub status: u16,
    pub reason: &'a str,
    pub version: u8,
    pub keep_alive: bool,
    pub body: BodyKind,
    /// End-to-end headers. `Connection`, `Keep-Alive`, `Transfer-Encoding` and `Content-Length`
    /// are left out; the proxy writes its own.
    pub headers: Vec<(&'a str, &'a [u8])>,
    /// The upstream's `Content-Length`, kept for HEAD and 304 responses that have no body.
    pub content_length: Option<u64>,
    pub head_len: usize,
}

fn eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn trim(v: &[u8]) -> &[u8] {
    let start = v.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(v.len());
    let end = v.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(start, |i| i + 1);
    &v[start..end]
}

/// `Connection` is a comma-separated token list.
fn has_token(v: &[u8], token: &str) -> bool {
    v.split(|b| *b == b',').any(|part| trim(part).eq_ignore_ascii_case(token.as_bytes()))
}

/// nginx `ngx_atoof`: digits only, no sign, no overflow.
fn parse_length(v: &[u8]) -> Option<u64> {
    let v = trim(v);
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse::<i64>().ok().map(|n| n as u64)
}

/// Headers the proxy drops from a request because they are hop-by-hop or because it sets them.
/// By length first: that alone lets most headers through.
fn dropped_request_header(name: &str, upgrade: bool) -> bool {
    let any = |names: &[&str]| names.iter().any(|dropped| eq(name, dropped));
    match name.len() {
        2 => any(&["te"]),
        5 => any(&["proxy"]),
        6 => any(&["expect"]),
        7 => !upgrade && any(&["upgrade"]),
        8 => any(&["x-scheme"]),
        9 => any(&["x-real-ip", "x-hb-port"]),
        10 => any(&["connection", "keep-alive"]),
        11 => any(&["x-hb-canary"]),
        13 => any(&["x-hb-admitted"]),
        14 => any(&["content-length"]),
        15 => any(&["x-forwarded-for"]),
        16 => any(&["x-forwarded-host", "x-forwarded-port", "x-hb-client-addr"]),
        17 => any(&["transfer-encoding", "x-forwarded-proto"]),
        18 => any(&["x-forwarded-scheme"]),
        20 => any(&["x-hb-forwarded-proto"]),
        // What ingress-nginx calls the client's own values of others.
        24 => any(&["x-original-forwarded-for"]),
        25 => any(&["x-original-forwarded-host"]),
        _ => false,
    }
}

pub fn is_forwarded(name: &str) -> bool {
    // Most names are ruled out by their length.
    matches!(name.len(), 15..=17)
        && ["x-forwarded-for", "x-forwarded-host", "x-forwarded-port", "x-forwarded-proto"].iter().any(|f| eq(name, f))
}

/// Line-length limits that httparse does not know about. Only called when the
/// buffered head is longer than one line can be.
fn check_lines(head: &[u8]) -> Result<(), FramingError> {
    let mut lines = head.split(|b| *b == b'\n');
    if let Some(first) = lines.next() {
        if first.len() > MAX_LINE {
            return Err(FramingError::UriTooLong);
        }
    }
    let request_line = head.iter().position(|b| *b == b'\n').map_or(head.len(), |i| i + 1);
    if head.len() - request_line > MAX_HEADER_BLOCK {
        return Err(FramingError::BadRequest);
    }
    if lines.any(|line| line.len() > MAX_LINE) {
        return Err(FramingError::BadRequest);
    }
    Ok(())
}

pub fn parse_request(buf: &[u8]) -> Result<Option<RequestHead<'_>>, FramingError> {
    let mut slots: [MaybeUninit<httparse::Header<'_>>; MAX_HEADERS] = [const { MaybeUninit::uninit() }; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut []);
    let head_len = match req.parse_with_uninit_headers(buf, &mut slots) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            if buf.len() > MAX_LINE {
                check_lines(buf)?;
            }
            return Ok(None);
        }
        Err(_) => {
            if buf.len() > MAX_LINE {
                check_lines(buf)?;
            }
            return Err(FramingError::BadRequest);
        }
    };
    if head_len > MAX_LINE {
        check_lines(&buf[..head_len])?;
    }
    let method = req.method.ok_or(FramingError::BadRequest)?;
    let raw_target = req.path.ok_or(FramingError::BadRequest)?;
    // As in nginx, a fragment is no part of the request. It is not sent on either: what the
    // backend sees must be what the route was chosen for.
    let raw_target = raw_target.split_once('#').map_or(raw_target, |(target, _)| target);
    let version = req.version.ok_or(FramingError::BadRequest)?;

    let mut host_header: Option<&str> = None;
    let mut content_length: Option<&[u8]> = None;
    let mut transfer_encoding: Option<&[u8]> = None;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut connection_upgrade = false;
    let mut has_upgrade = false;
    let mut expect_continue = false;
    for h in req.headers.iter() {
        let name = h.name;
        if eq(name, "host") {
            if host_header.is_some() {
                return Err(FramingError::BadRequest);
            }
            host_header = Some(std::str::from_utf8(trim(h.value)).map_err(|_| FramingError::BadRequest)?);
        } else if eq(name, "content-length") {
            if content_length.is_some() {
                return Err(FramingError::BadRequest);
            }
            content_length = Some(h.value);
        } else if eq(name, "transfer-encoding") {
            if transfer_encoding.is_some() {
                return Err(FramingError::BadRequest);
            }
            transfer_encoding = Some(h.value);
        } else if eq(name, "connection") {
            connection_close |= has_token(h.value, "close");
            connection_keep_alive |= has_token(h.value, "keep-alive");
            connection_upgrade |= has_token(h.value, "upgrade");
        } else if eq(name, "upgrade") {
            has_upgrade = true;
        } else if eq(name, "expect") {
            expect_continue = trim(h.value).eq_ignore_ascii_case(b"100-continue");
        }
    }

    // Absolute-form: the authority in the URI wins over the Host header.
    let (uri_host, target) = split_absolute(raw_target);
    // nginx accepts origin-form and absolute-form only (no `*`, no authority-form).
    if !target.starts_with('/') {
        return Err(FramingError::BadRequest);
    }
    let host = match uri_host {
        Some(h) => h,
        None => match host_header {
            Some(h) => h,
            None if version == 1 => return Err(FramingError::BadRequest),
            None => "",
        },
    };

    // nginx ngx_http_process_request_header order.
    let length = match content_length {
        Some(v) => Some(parse_length(v).ok_or(FramingError::BadRequest)?),
        None => None,
    };
    let body = if let Some(te) = transfer_encoding {
        if version == 0 {
            return Err(FramingError::BadRequest);
        }
        if !trim(te).eq_ignore_ascii_case(b"chunked") {
            return Err(FramingError::NotImplemented);
        }
        if length.is_some() {
            return Err(FramingError::BadRequest);
        }
        BodyKind::Chunked
    } else {
        match length {
            Some(0) | None => BodyKind::None,
            Some(n) => BodyKind::Length(n),
        }
    };
    let upgrade = connection_upgrade && has_upgrade;
    let keep_alive = if version == 1 { !connection_close } else { connection_keep_alive && !connection_close };

    let headers = req.headers.iter().filter(|h| !dropped_request_header(h.name, upgrade)).map(|h| (h.name, h.value)).collect();
    let forwarded = req.headers.iter().filter(|h| is_forwarded(h.name)).map(|h| (h.name, h.value)).collect();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Ok(Some(RequestHead {
        method,
        target,
        path,
        query,
        host,
        version,
        keep_alive,
        body,
        declared_length: length,
        upgrade,
        expect_continue,
        headers,
        forwarded,
        head_len,
    }))
}

/// `http://host/path` → (`Some(host)`, `/path`). Origin-form passes through.
pub fn split_absolute(target: &str) -> (Option<&str>, &str) {
    // Compare bytes: slicing the str at a fixed index could split a multi-byte character.
    // After an ASCII prefix matched, the index is a character boundary.
    let bytes = target.as_bytes();
    let rest = if bytes.len() > 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        &target[7..]
    } else if bytes.len() > 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        &target[8..]
    } else {
        return (None, target);
    };
    match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (Some(&rest[..i]), &rest[i..]),
        // `http://host?q` has an empty path; nginx serves it as `/`.
        Some(i) => (Some(&rest[..i]), "/"),
        None => (Some(rest), "/"),
    }
}

/// `head_limit` is `proxy-buffer-size`: the whole response head must fit in it (nginx answers 502).
pub fn parse_response<'a>(buf: &'a [u8], request_method: &str, head_limit: usize) -> Result<Option<ResponseHead<'a>>, FramingError> {
    let mut slots = [httparse::EMPTY_HEADER; MAX_RESPONSE_HEADERS];
    let mut resp = httparse::Response::new(&mut slots);
    let head_len = match resp.parse(buf) {
        Ok(httparse::Status::Complete(n)) if n <= head_limit => n,
        Ok(httparse::Status::Partial) if buf.len() <= head_limit => return Ok(None),
        _ => return Err(FramingError::BadGateway),
    };
    let status = resp.code.ok_or(FramingError::BadGateway)?;
    let version = resp.version.ok_or(FramingError::BadGateway)?;
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut close = false;
    let mut keep_alive_token = false;
    for h in resp.headers.iter() {
        if eq(h.name, "content-length") {
            if length.is_some() {
                return Err(FramingError::BadGateway);
            }
            length = Some(parse_length(h.value).ok_or(FramingError::BadGateway)?);
        } else if eq(h.name, "transfer-encoding") {
            if chunked || !trim(h.value).eq_ignore_ascii_case(b"chunked") {
                return Err(FramingError::BadGateway);
            }
            chunked = true;
        } else if eq(h.name, "connection") {
            close |= has_token(h.value, "close");
            keep_alive_token |= has_token(h.value, "keep-alive");
        }
    }
    if chunked && length.is_some() {
        return Err(FramingError::BadGateway);
    }
    let body = if status == 101 {
        BodyKind::Tunnel
    } else if eq(request_method, "HEAD") || (100..200).contains(&status) || status == 204 || status == 304 {
        BodyKind::None
    } else if chunked {
        BodyKind::Chunked
    } else if let Some(n) = length {
        BodyKind::Length(n)
    } else {
        BodyKind::CloseDelimited
    };
    let persistent = if version == 1 { !close } else { keep_alive_token && !close };
    let keep_alive = persistent && body != BodyKind::CloseDelimited && body != BodyKind::Tunnel;
    let headers = resp
        .headers
        .iter()
        .filter(|h| {
            !(eq(h.name, "connection") || eq(h.name, "keep-alive") || eq(h.name, "transfer-encoding") || eq(h.name, "content-length"))
        })
        .map(|h| (h.name, h.value))
        .collect();
    Ok(Some(ResponseHead {
        status,
        reason: resp.reason.unwrap_or(""),
        version,
        keep_alive,
        body,
        headers,
        content_length: length,
        head_len,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    /// Reading hex digits; `digits` counts how many.
    Size {
        digits: u32,
    },
    /// After `;`, a space or a tab: skip to the end of the line.
    Ext {
        seen: usize,
    },
    /// Saw CR after the size line; LF must follow.
    SizeLf,
    Data,
    /// After the data: CR LF or bare LF.
    DataEnd,
    DataLf,
    /// Trailer section. `line` is the length of the current line so far.
    Trailer {
        line: usize,
    },
    TrailerLf {
        line: usize,
    },
    Done,
}

/// Incremental `Transfer-Encoding: chunked` decoder with nginx's leniency.
#[derive(Debug, Clone)]
pub struct ChunkedDecoder {
    state: ChunkState,
    size: u64,
    trailers: usize,
}

pub enum Chunk<'a> {
    Data(&'a [u8]),
    End,
    NeedMore,
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedDecoder {
    pub fn new() -> Self {
        Self { state: ChunkState::Size { digits: 0 }, size: 0, trailers: 0 }
    }

    pub fn is_done(&self) -> bool {
        self.state == ChunkState::Done
    }

    /// Consume framing bytes from `input` until a piece of data or the end is reached.
    /// Returns the number of bytes consumed and what they produced. `NeedMore` always
    /// consumes all of `input`.
    pub fn feed<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Chunk<'a>), FramingError> {
        use ChunkState::*;
        let bad = Err(FramingError::BadRequest);
        let mut i = 0;
        while i < input.len() {
            if self.state == Data {
                let take = (input.len() - i).min(self.size.min(usize::MAX as u64) as usize);
                self.size -= take as u64;
                if self.size == 0 {
                    self.state = DataEnd;
                }
                return Ok((i + take, Chunk::Data(&input[i..i + take])));
            }
            let b = input[i];
            i += 1;
            self.state = match self.state {
                Size { digits } => match b {
                    b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                        let value = match b {
                            b'0'..=b'9' => b - b'0',
                            b'a'..=b'f' => b - b'a' + 10,
                            _ => b - b'A' + 10,
                        };
                        if self.size > (i64::MAX as u64) / 16 {
                            return bad;
                        }
                        self.size = self.size * 16 + u64::from(value);
                        Size { digits: digits.saturating_add(1) }
                    }
                    _ if digits == 0 => return bad,
                    b'\r' => SizeLf,
                    b'\n' => self.after_size(),
                    b';' | b' ' | b'\t' => Ext { seen: 0 },
                    _ => return bad,
                },
                Ext { seen } => match b {
                    b'\n' => self.after_size(),
                    _ if seen >= MAX_CHUNK_EXT => return bad,
                    _ => Ext { seen: seen + 1 },
                },
                SizeLf => match b {
                    b'\n' => self.after_size(),
                    _ => return bad,
                },
                DataEnd => match b {
                    b'\r' => DataLf,
                    b'\n' => Size { digits: 0 },
                    _ => return bad,
                },
                DataLf => match b {
                    b'\n' => Size { digits: 0 },
                    _ => return bad,
                },
                Trailer { line } => {
                    self.trailers += 1;
                    if self.trailers > MAX_TRAILERS {
                        return bad;
                    }
                    match b {
                        b'\n' if line == 0 => {
                            self.state = Done;
                            return Ok((i, Chunk::End));
                        }
                        b'\n' => Trailer { line: 0 },
                        b'\r' => TrailerLf { line },
                        _ => Trailer { line: line + 1 },
                    }
                }
                TrailerLf { line } => match b {
                    b'\n' if line == 0 => {
                        self.state = Done;
                        return Ok((i, Chunk::End));
                    }
                    b'\n' => Trailer { line: 0 },
                    _ => return bad,
                },
                // Handled above, before a byte is taken.
                Data => return bad,
                Done => return Ok((i - 1, Chunk::End)),
            };
        }
        if self.state == Done {
            return Ok((i, Chunk::End));
        }
        Ok((i, Chunk::NeedMore))
    }

    fn after_size(&mut self) -> ChunkState {
        if self.size == 0 {
            ChunkState::Trailer { line: 0 }
        } else {
            ChunkState::Data
        }
    }
}

pub fn encode_chunk(out: &mut Vec<u8>, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

fn push_header(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

pub fn write_request_head<'a>(
    out: &mut Vec<u8>,
    method: &str,
    target: &str,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
    extra: &[(&str, &str)],
) {
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    for (name, value) in headers {
        push_header(out, name, value);
    }
    for (name, value) in extra {
        push_header(out, name, value.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
}

/// The path nginx matches locations against: `%XX` decoded, slashes merged
/// (`merge_slashes on`), `.` and `..` resolved. A `..` above the root is `400`.
/// Borrows when the path is already normal.
pub fn normalize_path(raw: &str) -> Result<std::borrow::Cow<'_, str>, FramingError> {
    use std::borrow::Cow;
    let bytes = raw.as_bytes();
    let needs_work = bytes.contains(&b'%') || raw.contains("//") || raw.contains("/.");
    if !needs_work {
        return Ok(Cow::Borrowed(raw));
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = |b: u8| (b as char).to_digit(16);
            let (Some(hi), Some(lo)) = (bytes.get(i + 1).copied().and_then(hex), bytes.get(i + 2).copied().and_then(hex)) else {
                return Err(FramingError::BadRequest);
            };
            // As nginx: no path has a NUL in it, and C programs would stop reading there.
            if (hi, lo) == (0, 0) {
                return Err(FramingError::BadRequest);
            }
            decoded.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let mut out: Vec<&[u8]> = Vec::new();
    let mut trailing = decoded.ends_with(b"/");
    for segment in decoded.split(|b| *b == b'/') {
        match segment {
            b"" => {}
            b"." => trailing = true,
            b".." => {
                if out.pop().is_none() {
                    return Err(FramingError::BadRequest);
                }
                trailing = true;
            }
            seg => {
                out.push(seg);
                trailing = false;
            }
        }
    }
    trailing |= decoded.ends_with(b"/");
    let mut path = Vec::with_capacity(decoded.len());
    for seg in &out {
        path.push(b'/');
        path.extend_from_slice(seg);
    }
    if path.is_empty() || trailing {
        path.push(b'/');
    }
    let path = String::from_utf8_lossy(&path).into_owned();
    if path == raw {
        return Ok(Cow::Borrowed(raw));
    }
    Ok(Cow::Owned(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_of(raw: &[u8]) -> Option<u16> {
        parse_request(raw).err().map(|e| e.status())
    }

    #[test]
    fn smuggling_requests_are_rejected() {
        let cases: &[(&[u8], u16)] = &[
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +4\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 501),
            (b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n", 501),
            (b"POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost : a\r\n\r\n", 400),
            // Found by fuzzing: targets that are neither origin-form nor absolute-form.
            (b"GET http:/b/q HTTP/1.1\r\nHost: a\r\n\r\n", 400),
            (b"GET foo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
            (b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", 400),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        ];
        for (raw, status) in cases {
            assert_eq!(status_of(raw), Some(*status), "{}", String::from_utf8_lossy(raw));
        }
    }

    #[test]
    fn header_block_over_32k_is_400() {
        let mut raw = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        for i in 0..33 {
            raw.extend_from_slice(format!("X-{i:02}: {}\r\n", "v".repeat(1020)).as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        assert_eq!(status_of(&raw), Some(400));
        // Same answer while the head is still arriving.
        assert_eq!(status_of(&raw[..raw.len() - 2]), Some(400));
    }

    #[test]
    fn request_line_over_8k_is_414() {
        let raw = format!("GET /{} HTTP/1.1\r\nHost: a\r\n\r\n", "a".repeat(8200));
        assert_eq!(status_of(raw.as_bytes()), Some(414));
        let partial = format!("GET /{}", "a".repeat(8200));
        assert_eq!(status_of(partial.as_bytes()), Some(414));
    }

    #[test]
    fn header_line_over_8k_is_400() {
        let raw = format!("GET / HTTP/1.1\r\nHost: a\r\nX-Big: {}\r\n\r\n", "v".repeat(8200));
        assert_eq!(status_of(raw.as_bytes()), Some(400));
    }

    #[test]
    fn heads_within_limits_parse() {
        let head = parse_request(b"POST /p?q=1 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello").unwrap().unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(head.target, "/p?q=1");
        assert_eq!(head.path, "/p");
        assert_eq!(head.query, "q=1");
        assert_eq!(head.host, "a");
        assert_eq!(head.version, 1);
        assert!(head.keep_alive);
        assert_eq!(head.body, BodyKind::Length(5));
        assert_eq!(head.head_len, 52);
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: a\r\n").unwrap().is_none());
        let chunked = parse_request(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked \r\n\r\n").unwrap().unwrap();
        assert_eq!(chunked.body, BodyKind::Chunked);
    }

    #[test]
    fn keep_alive_follows_version_and_connection() {
        let close = parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").unwrap().unwrap();
        assert!(!close.keep_alive);
        let old = parse_request(b"GET / HTTP/1.0\r\n\r\n").unwrap().unwrap();
        assert!(!old.keep_alive);
        let old_ka = parse_request(b"GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n").unwrap().unwrap();
        assert!(old_ka.keep_alive);
    }

    #[test]
    fn upgrade_and_expect_are_detected() {
        let ws =
            parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n").unwrap().unwrap();
        assert!(ws.upgrade);
        assert!(ws.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("upgrade")));
        let plain = parse_request(b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n").unwrap().unwrap();
        assert!(!plain.upgrade);
        assert!(!plain.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("upgrade")));
        let exp = parse_request(b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n").unwrap().unwrap();
        assert!(exp.expect_continue);
        assert!(!exp.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("expect")));
    }

    #[test]
    fn non_ascii_target_does_not_panic() {
        // Found by fuzzing: a multi-byte character across byte 7 or 8 of the target.
        for raw in [&b"GET /a/../b\xd1\x93 HTTP/1.1\r\nHost: a\r\n\r\n"[..], b"GET /abcde\xd1\x93 HTTP/1.1\r\nHost: a\r\n\r\n"] {
            let head = parse_request(raw).unwrap().unwrap();
            assert!(head.path.starts_with('/'));
        }
    }

    #[test]
    fn absolute_form_host_wins() {
        let head = parse_request(b"GET http://b/x?y HTTP/1.1\r\nHost: a\r\n\r\n").unwrap().unwrap();
        assert_eq!(head.host, "b");
        assert_eq!(head.path, "/x");
        assert_eq!(head.query, "y");
        assert_eq!(head.target, "/x?y");
        let bare = parse_request(b"GET http://b HTTP/1.1\r\nHost: a\r\n\r\n").unwrap().unwrap();
        assert_eq!(bare.path, "/");
    }

    #[test]
    fn spoofed_forwarding_headers_are_dropped() {
        let head = parse_request(
            b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nX-Hb-Client-Addr: 6.6.6.6\r\nX-Hb-Forwarded-Proto: https\r\nProxy: http://evil\r\nKeep-Alive: 5\r\nTE: trailers\r\nX-Forwarded-Prefix: /p\r\nAccept: */*\r\n\r\n",
        )
        .unwrap()
        .unwrap();
        let names: Vec<String> = head.headers.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
        assert_eq!(names, vec!["host", "x-forwarded-prefix", "accept"]);
    }

    fn decode_all(input: &[u8], step: usize) -> Result<(Vec<u8>, usize), FramingError> {
        let mut dec = ChunkedDecoder::new();
        let mut out = Vec::new();
        let mut pos = 0;
        let mut avail = step.min(input.len());
        loop {
            let (used, chunk) = dec.feed(&input[pos..avail])?;
            pos += used;
            match chunk {
                Chunk::Data(d) => out.extend_from_slice(d),
                Chunk::End => return Ok((out, pos)),
                Chunk::NeedMore => {
                    assert_eq!(pos, avail, "NeedMore must consume its input");
                    assert!(avail < input.len(), "ran out of input");
                    avail = (avail + step).min(input.len());
                }
            }
        }
    }

    #[test]
    fn leading_zeros_in_a_chunk_size_are_accepted() {
        // Leading zeros do not count against the size limit; the digit counter must
        // survive any number of them.
        let input = b"0000000000000000000000000005\r\nhello\r\n0\r\n\r\n";
        assert_eq!(decode_all(input, 64).unwrap(), (b"hello".to_vec(), input.len()));
    }

    #[test]
    fn chunked_decoder_accepts_bare_lf() {
        assert_eq!(decode_all(b"5\nhello\n0\n\n", 64).unwrap(), (b"hello".to_vec(), 11));
    }

    #[test]
    fn chunked_decoder_roundtrip() {
        let input = b"5;ext=1\r\nhello\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        let (data, used) = decode_all(input, 1).unwrap();
        assert_eq!(data, b"hello");
        assert_eq!(&input[used..], b"NEXT");
        let mut enc = Vec::new();
        encode_chunk(&mut enc, &data);
        enc.extend_from_slice(CHUNK_END);
        assert_eq!(enc, b"5\r\nhello\r\n0\r\n\r\n");
    }

    #[test]
    fn chunked_decoder_rejects_garbage() {
        for bad in [&b"g\r\n"[..], b"\r\n", b"5\r\nhelloX\r\n", b"fffffffffffffffff\r\n", b"5\rX"] {
            assert!(matches!(decode_all(bad, 64), Err(FramingError::BadRequest)), "{}", String::from_utf8_lossy(bad));
        }
        let long_ext = format!("1;{}\r\na\r\n0\r\n\r\n", "e".repeat(5000));
        assert!(decode_all(long_ext.as_bytes(), 64).is_err());
    }

    fn resp(raw: &[u8], method: &str) -> Result<ResponseHead<'static>, FramingError> {
        let leaked: &'static [u8] = Box::leak(raw.to_vec().into_boxed_slice());
        parse_response(leaked, method, 4096).map(|r| r.expect("complete head"))
    }

    #[test]
    fn response_kinds() {
        let head = resp(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", "HEAD").unwrap();
        assert_eq!(head.body, BodyKind::None);
        assert_eq!(head.content_length, Some(2));
        assert_eq!(resp(b"HTTP/1.1 200 OK\r\n\r\n", "GET").unwrap().content_length, None);
        assert_eq!(resp(b"HTTP/1.1 204 No Content\r\n\r\n", "GET").unwrap().body, BodyKind::None);
        assert_eq!(resp(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n", "GET").unwrap().body, BodyKind::None);
        assert_eq!(resp(b"HTTP/1.1 100 Continue\r\n\r\n", "GET").unwrap().body, BodyKind::None);
        assert_eq!(resp(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", "GET").unwrap().body, BodyKind::Tunnel);
        let close = resp(b"HTTP/1.1 200 OK\r\n\r\n", "GET").unwrap();
        assert_eq!(close.body, BodyKind::CloseDelimited);
        assert!(!close.keep_alive);
        let len = resp(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", "GET").unwrap();
        assert_eq!(len.body, BodyKind::Length(2));
        assert!(len.keep_alive);
        assert_eq!(resp(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "GET").unwrap().body, BodyKind::Chunked);
        assert!(!resp(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n", "GET").unwrap().keep_alive);
        assert!(!resp(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n", "GET").unwrap().keep_alive);
        for bad in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        ] {
            assert!(matches!(resp(bad, "GET"), Err(FramingError::BadGateway)), "{}", String::from_utf8_lossy(bad));
        }
        let six_k = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 0\r\n\r\n", "v".repeat(6000));
        assert!(matches!(parse_response(six_k.as_bytes(), "GET", 4096), Err(FramingError::BadGateway)));
        assert!(parse_response(six_k.as_bytes(), "GET", 16 * 1024).unwrap().is_some(), "proxy-buffer-size raised");
        let big = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n", "v".repeat(4100));
        assert!(matches!(resp(big.as_bytes(), "GET"), Err(FramingError::BadGateway)));
        let partial_big = format!("HTTP/1.1 200 OK\r\nX-Big: {}", "v".repeat(4100));
        assert!(matches!(parse_response(partial_big.as_bytes(), "GET", 4096), Err(FramingError::BadGateway)));
    }

    #[test]
    fn response_head_keeps_end_to_end_headers_only() {
        let r = resp(
            b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 2\r\nSet-Cookie: a=b\r\n\r\n",
            "GET",
        )
        .unwrap();
        let names: Vec<&str> = r.headers.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, vec!["Set-Cookie"]);
        assert_eq!(r.reason, "OK");
    }

    /// The list goes by length, where a slip would let a header through.
    #[test]
    fn every_header_the_proxy_sets_or_ends_is_dropped() {
        for name in [
            "connection",
            "keep-alive",
            "te",
            "transfer-encoding",
            "content-length",
            "expect",
            "proxy",
            "upgrade",
            "x-hb-client-addr",
            "x-hb-forwarded-proto",
            "x-hb-canary",
            "x-hb-admitted",
            "x-hb-port",
            "x-real-ip",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-proto",
            "x-scheme",
            "x-forwarded-scheme",
            "x-original-forwarded-for",
            "x-original-forwarded-host",
        ] {
            assert!(dropped_request_header(name, false), "{name}");
            assert!(dropped_request_header(&name.to_uppercase(), false), "{name}");
        }
        for name in ["accept", "cookie", "host", "x-request-id", "authorization", "x-forwarded-prefix", "x-user", "origin"] {
            assert!(!dropped_request_header(name, false), "{name}");
        }
        assert!(!dropped_request_header("upgrade", true));
    }

    #[test]
    fn normalize_path_like_nginx() {
        use std::borrow::Cow;
        for (raw, want) in [
            ("/a//b", "/a/b"),
            ("/a/./b", "/a/b"),
            ("/a/b/../c", "/a/c"),
            ("/%61dmin", "/admin"),
            ("/public/..%2Fadmin", "/admin"),
            ("/a/b/..", "/a/"),
            ("/a/.", "/a/"),
            ("//", "/"),
            ("/.well-known/x", "/.well-known/x"),
        ] {
            assert_eq!(normalize_path(raw).unwrap(), want, "{raw}");
        }
        for bad in ["/..", "/a/%2e%2e/%2e%2e/..", "/%zz", "/%4"] {
            assert_eq!(normalize_path(bad), Err(FramingError::BadRequest), "{bad}");
        }
        assert!(matches!(normalize_path("/ok/path"), Ok(Cow::Borrowed(_))));
    }

    #[test]
    fn writes_canonical_request_head() {
        let mut out = Vec::new();
        write_request_head(&mut out, "GET", "/x", [("Host", &b"a"[..])].into_iter(), &[("X-Real-IP", "1.2.3.4")]);
        assert_eq!(out, b"GET /x HTTP/1.1\r\nHost: a\r\nX-Real-IP: 1.2.3.4\r\n\r\n");
    }
}
