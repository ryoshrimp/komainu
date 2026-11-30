//! Sending a request and reading a bounded body.

use crate::error::IntrospectionError;

fn transport(url: &str, e: &reqwest::Error) -> IntrospectionError {
    if e.is_timeout() {
        IntrospectionError::Timeout {
            url: url.to_owned(),
        }
    } else {
        IntrospectionError::Transport {
            url: url.to_owned(),
            message: e.to_string(),
        }
    }
}

/// Sends `request` (already built with method, headers and body) and returns the body of a
/// 200 answer. `url` is only used in errors.
pub(crate) async fn send(
    request: reqwest::RequestBuilder,
    url: &str,
    max_body_bytes: usize,
) -> Result<Vec<u8>, IntrospectionError> {
    let too_large = || IntrospectionError::TooLarge {
        url: url.to_owned(),
        limit: max_body_bytes,
    };
    let mut response = request.send().await.map_err(|e| transport(url, &e))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(IntrospectionError::Status {
            url: url.to_owned(),
            status,
        });
    }
    let limit = u64::try_from(max_body_bytes).unwrap_or(u64::MAX);
    if response.content_length().is_some_and(|len| len > limit) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| transport(url, &e))? {
        if body.len().saturating_add(chunk.len()) > max_body_bytes {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
