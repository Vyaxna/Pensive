use http::{HeaderMap, Method};

pub trait HeaderLookup {
    fn get_header_ci(&self, name: &str) -> Option<&str>;
}

impl HeaderLookup for HeaderMap {
    fn get_header_ci(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|v| v.to_str().ok())
    }
}

impl HeaderLookup for [(String, String)] {
    fn get_header_ci(&self, name: &str) -> Option<&str> {
        self.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XhttpEndpointKind {
    StreamOne,
    SplitDownlink { session_id: String },
    StreamUpUplink { session_id: String },
    PacketUpUplink { session_id: String, seq: u64 },
    MethodNotAllowed { allow: &'static str, detail: String },
    Invalid(String),
}

pub fn is_xhttp_path_str(path_and_query: &str) -> bool {
    let raw_path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p);
    split_xhttp_subpath(raw_path).is_some()
}

fn split_xhttp_subpath(raw_path: &str) -> Option<&str> {
    for base in ["/xhttp-parsa", "/xhttp-pensive"] {
        if raw_path == base {
            return Some("");
        }
        if let Some(rest) = raw_path.strip_prefix(base)
            && rest.starts_with('/')
        {
            return Some(rest);
        }
    }
    None
}

pub fn is_valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_seq_str(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

fn merge_optional<T: Eq>(
    a: Option<T>,
    b: Option<T>,
    err_msg: &str,
) -> Result<Option<T>, XhttpEndpointKind> {
    match (a, b) {
        (Some(x), Some(y)) if x != y => Err(XhttpEndpointKind::Invalid(err_msg.to_string())),
        (Some(x), _) | (None, Some(x)) => Ok(Some(x)),
        (None, None) => Ok(None),
    }
}

fn parse_query_meta(raw_query: &str) -> Result<(Option<&str>, Option<&str>), XhttpEndpointKind> {
    let mut q_sess: Option<&str> = None;
    let mut q_seq: Option<&str> = None;
    if raw_query.is_empty() {
        return Ok((None, None));
    }
    for pair in raw_query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k.eq_ignore_ascii_case("session")
            || k.eq_ignore_ascii_case("session_id")
            || k.eq_ignore_ascii_case("sessionid")
            || k.eq_ignore_ascii_case("sid")
        {
            if let Some(prev) = q_sess
                && prev != v
            {
                return Err(XhttpEndpointKind::Invalid(
                    "Conflicting XHTTP session query parameters".to_string(),
                ));
            }
            q_sess = Some(v);
        } else if k.eq_ignore_ascii_case("seq") {
            if let Some(prev) = q_seq
                && prev != v
            {
                return Err(XhttpEndpointKind::Invalid(
                    "Conflicting XHTTP seq query parameters".to_string(),
                ));
            }
            q_seq = Some(v);
        }
    }
    Ok((q_sess, q_seq))
}

fn parse_path_segments(subpath: &str) -> Result<(Option<&str>, Option<u64>), XhttpEndpointKind> {
    if subpath.is_empty() || subpath == "/" {
        return Ok((None, None));
    }
    let trimmed = subpath.strip_prefix('/').unwrap_or(subpath);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let mut parts = trimmed.split('/');
    let first = parts.next().unwrap_or("");
    let second = parts.next();
    if parts.next().is_some() {
        return Err(XhttpEndpointKind::Invalid(
            "Unexpected path segments in XHTTP request".to_string(),
        ));
    }
    if !is_valid_session_id(first) {
        return Err(XhttpEndpointKind::Invalid(
            "Malformed XHTTP session ID in path".to_string(),
        ));
    }
    match second {
        None => Ok((Some(first), None)),
        Some(raw_seq) => {
            let seq = parse_seq_str(raw_seq).ok_or_else(|| {
                XhttpEndpointKind::Invalid("Malformed XHTTP packet sequence segment".to_string())
            })?;
            Ok((Some(first), Some(seq)))
        }
    }
}

pub fn parse_xhttp_request<H: HeaderLookup + ?Sized>(
    method: &Method,
    path_and_query: &str,
    headers: &H,
) -> XhttpEndpointKind {
    let (raw_path, raw_query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, ""), |(p, q)| (p, q));
    let Some(subpath) = split_xhttp_subpath(raw_path) else {
        return XhttpEndpointKind::Invalid("Not an XHTTP path".to_string());
    };

    let (q_sess, q_seq_raw) = match parse_query_meta(raw_query) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let h_sess = headers
        .get_header_ci("x-session-id")
        .or_else(|| headers.get_header_ci("x-session"))
        .map(str::trim);
    let h_seq_raw = headers.get_header_ci("x-seq").map(str::trim);

    let extra_sess = match merge_optional(
        h_sess,
        q_sess,
        "Conflicting XHTTP session ID in header and query",
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(s) = extra_sess
        && !is_valid_session_id(s)
    {
        return XhttpEndpointKind::Invalid("Malformed XHTTP session ID".to_string());
    }

    let extra_seq_raw = match merge_optional(
        h_seq_raw,
        q_seq_raw,
        "Conflicting XHTTP sequence number in header and query",
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let extra_seq = match extra_seq_raw {
        Some(raw) => match parse_seq_str(raw) {
            Some(n) => Some(n),
            None => {
                return XhttpEndpointKind::Invalid("Malformed XHTTP sequence number".to_string());
            }
        },
        None => None,
    };

    let (path_sess, path_seq) = match parse_path_segments(subpath) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let final_sess = match merge_optional(
        path_sess,
        extra_sess,
        "Conflicting XHTTP session ID between path and metadata",
    ) {
        Ok(v) => v.map(str::to_string),
        Err(e) => return e,
    };
    let final_seq = match merge_optional(
        path_seq,
        extra_seq,
        "Conflicting XHTTP sequence number between path and metadata",
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };

    match (final_sess, final_seq) {
        (None, Some(_)) => {
            XhttpEndpointKind::Invalid("XHTTP sequence number requires a session ID".to_string())
        }
        (None, None) => {
            if *method == Method::POST {
                XhttpEndpointKind::StreamOne
            } else if *method == Method::GET {
                XhttpEndpointKind::Invalid("XHTTP GET downlink requires a session ID".to_string())
            } else {
                XhttpEndpointKind::MethodNotAllowed {
                    allow: "POST",
                    detail: "XHTTP stream-one requires POST".to_string(),
                }
            }
        }
        (Some(session_id), None) => {
            if *method == Method::GET {
                XhttpEndpointKind::SplitDownlink { session_id }
            } else if *method == Method::POST || *method == Method::PUT {
                XhttpEndpointKind::StreamUpUplink { session_id }
            } else {
                XhttpEndpointKind::MethodNotAllowed {
                    allow: "GET, POST, PUT",
                    detail: "XHTTP split endpoint requires GET, POST, or PUT".to_string(),
                }
            }
        }
        (Some(session_id), Some(seq)) => {
            if *method == Method::POST || *method == Method::PUT {
                XhttpEndpointKind::PacketUpUplink { session_id, seq }
            } else {
                XhttpEndpointKind::MethodNotAllowed {
                    allow: "POST, PUT",
                    detail: "XHTTP packet-up uplink requires POST or PUT".to_string(),
                }
            }
        }
    }
}
