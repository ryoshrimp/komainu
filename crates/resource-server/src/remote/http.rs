//! The HTTP client and reading a bounded body.

/// Reading a bounded body failed. It holds no URL; the caller adds it when it maps this to its
/// own error.
#[derive(Debug)]
pub(crate) enum FetchError {
    /// reqwest's timeout.
    Timeout,
    /// Connecting, sending or reading failed.
    Transport { message: String },
    /// The status was not 200 (redirects are not followed).
    Status { status: u16 },
    /// The body is larger than `max_body_bytes`.
    TooLarge { limit: usize },
}

fn transport(e: &reqwest::Error) -> FetchError {
    if e.is_timeout() {
        FetchError::Timeout
    } else {
        FetchError::Transport {
            message: e.to_string(),
        }
    }
}

/// The client shared by the verification methods: no redirects, a timeout and a User-Agent.
pub(crate) fn client(http_timeout: std::time::Duration) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(http_timeout)
        .user_agent(concat!(
            "komainu-resource-server/",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
}

/// Sends `request` (already built with method, headers and body) and returns the body of a 200
/// answer, which is at most `max_body_bytes` long.
pub(crate) async fn read_body(
    request: reqwest::RequestBuilder,
    max_body_bytes: usize,
) -> Result<Vec<u8>, FetchError> {
    let too_large = || FetchError::TooLarge {
        limit: max_body_bytes,
    };
    let mut response = request.send().await.map_err(|e| transport(&e))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(FetchError::Status { status });
    }
    let limit = u64::try_from(max_body_bytes).unwrap_or(u64::MAX);
    if response.content_length().is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| transport(&e))? {
        if body.len().saturating_add(chunk.len()) > max_body_bytes {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
