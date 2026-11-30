//! HTTP response.
//!
//! [`Response`] wraps a received HTTP response. Read the body via
//! [`chunk()`](Response::chunk), [`text()`](Response::text), or
//! [`bytes()`](Response::bytes).

use crate::{
    Body,
    client::Client,
    encoding,
    error::Error,
    url::Url,
    winhttp::{self, RawResponse},
};
use bytes::{Bytes, BytesMut};
use futures_util::future::Either;
use http::{Extensions, HeaderMap, StatusCode, Version};
use std::{pin::pin, time::Instant};

/// An HTTP response.
///
/// Created by [`RequestBuilder::send()`](crate::RequestBuilder::send).
/// The response headers are already received; the body can be read
/// incrementally via [`chunk()`](Self::chunk), or consumed entirely
/// via [`text()`](Self::text) or [`bytes()`](Self::bytes).
pub struct Response {
    status: StatusCode,
    version: Version,
    url: Url,
    headers: HeaderMap,
    extensions: Extensions,
    raw: Option<RawResponse>,
    /// Absolute deadline for the entire request (headers + body), or `None`
    /// if no total timeout was configured.
    deadline: Option<Instant>,
    /// Keeps the WinHTTP session handle alive for the duration of body reads.
    /// Without this, dropping the `Client` (and thus `ClientInner`) while a
    /// `Response` is still streaming would close the session handle, which
    /// invalidates the child request handle and causes `OPERATION_CANCELLED`.
    /// Declared after `raw` so dropping `Response` closes the request handle
    /// before dropping the last `Client` closes the session.
    _client: Client,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("version", &self.version)
            .field("url", &self.url)
            .finish()
    }
}

impl Response {
    /// Construct a `Response` from internal raw response data.
    pub(crate) fn from_raw(raw: RawResponse, deadline: Option<Instant>, client: Client) -> Self {
        debug!(
            status = raw.status.as_u16(),
            version = ?raw.version,
            url = %raw.url,
            "response received",
        );
        Self {
            status: raw.status,
            version: raw.version,
            url: raw.url.clone(),
            headers: raw.headers.clone(),
            extensions: Extensions::default(),
            raw: Some(raw),
            deadline,
            _client: client,
        }
    }

    /// Returns the HTTP status code.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the HTTP version actually negotiated by WinHTTP
    /// (e.g., `HTTP/1.1`, `HTTP/2`).
    ///
    /// This is queried from `WINHTTP_OPTION_HTTP_PROTOCOL_USED` after
    /// headers are received, so it reflects the real protocol used on
    /// the wire.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Returns the final URL of this response.
    ///
    /// If the request was redirected, this returns the URL of the final
    /// destination (matching `reqwest::Response::url()` behavior).
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the response headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns a mutable reference to the response headers.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    /// Returns the response extensions.
    ///
    /// Extensions are a type map of additional data attached to the
    /// response.  Use [`extensions_mut()`](Self::extensions_mut) to insert
    /// custom metadata.
    ///
    /// # Deviation from reqwest
    ///
    /// In reqwest, hyper populates extensions with internal connection
    /// metadata (e.g. `HttpInfo` for `remote_addr()`).
    /// In wrest, extensions start empty because WinHTTP does not expose
    /// equivalent typed data.  User-inserted extensions work identically.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Returns a mutable reference to the response extensions.
    pub fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.extensions
    }

    /// Returns the content length from the `Content-Length` header, if present.
    ///
    /// # Deviation from reqwest
    ///
    /// reqwest returns the **decoded** (decompressed) body size via
    /// `hyper::Body::size_hint()`.  wrest reads the `Content-Length` header
    /// directly, which reports the **compressed** (wire) size when the server
    /// uses `Content-Encoding: gzip` or `deflate`.  WinHTTP decompresses the
    /// body transparently but does not update the header, and there is no API
    /// to query the decompressed size without reading the entire body.
    ///
    /// For uncompressed responses the values are identical.
    pub fn content_length(&self) -> Option<u64> {
        self.headers
            .get(http::header::CONTENT_LENGTH)?
            .to_str()
            .ok()?
            .parse()
            .ok()
    }

    /// Check the status code and return an error if it indicates a
    /// client or server error (4xx or 5xx).
    ///
    /// Consumes and returns `self` on success (2xx/3xx), or returns
    /// an `Error` with `is_status() == true` on failure.
    pub fn error_for_status(self) -> Result<Response, Error> {
        let status = self.status;
        if status.is_client_error() || status.is_server_error() {
            Err(Error::status_error(status, self.url))
        } else {
            Ok(self)
        }
    }

    /// Check the status code without consuming the response.
    ///
    /// Returns a reference to `self` on success (2xx/3xx), or an `Error`
    /// with `is_status() == true` on failure. Unlike
    /// [`error_for_status()`](Self::error_for_status), the response can
    /// still be used after this call.
    pub fn error_for_status_ref(&self) -> Result<&Response, Error> {
        let status = self.status;
        if status.is_client_error() || status.is_server_error() {
            Err(Error::status_error(status, self.url.clone()))
        } else {
            Ok(self)
        }
    }

    /// Read the next chunk of the response body.
    ///
    /// Returns `Ok(Some(bytes))` for each chunk, and `Ok(None)` at EOF.
    /// Each chunk is zero-copy -- WinHTTP writes directly into the returned buffer.
    ///
    /// If a total timeout was configured on the [`Client`](crate::Client),
    /// each chunk read is raced against the remaining deadline.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        // The read result, or `None` if a timeout expired.
        //
        // The borrow of `self.raw` is scoped to this block so that after
        // it ends, `self.raw.take()` can close the WinHTTP handle.  This
        // is critical on timeout: closing the handle cancels any in-flight
        // async operation and prevents late callbacks from misrouting
        // through the shared `CompletionSignal`.
        let outcome: Option<Option<Bytes>> = {
            let raw = self
                .raw
                .as_ref()
                .ok_or_else(|| Error::body("response body already consumed"))?;

            let read_future = winhttp::read_chunk(&raw.request_handle, &raw.url);

            if let Some(deadline) = self.deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    None // timed out
                } else {
                    let delay = crate::timer::Delay::new(remaining);
                    let read_future = pin!(read_future);
                    let delay = pin!(delay);
                    match futures_util::future::select(read_future, delay).await {
                        Either::Left((result, _)) => Some(result?),
                        Either::Right(((), _)) => None, // timed out
                    }
                }
            } else {
                Some(read_future.await?)
            }
        }; // `raw` borrow released here

        match outcome {
            Some(result) => {
                if result.is_none() {
                    // EOF -- proactively release the WinHTTP request handle
                    // rather than waiting for `Response` to be dropped.
                    self.raw.take();
                }
                Ok(result)
            }
            None => {
                // Timeout expired.  Close the WinHTTP handle to cancel any
                // in-flight async I/O.  Without this, a late callback from
                // the cancelled operation could misroute through the shared
                // CompletionSignal if chunk() were called again on this
                // response.
                self.raw.take();
                Err(Error::timeout("total request timeout elapsed during body read")
                    .with_url(self.url.clone()))
            }
        }
    }

    /// Read the entire response body as a string.
    ///
    /// Per the WHATWG decode algorithm, a leading BOM overrides the
    /// `Content-Type` charset, and malformed UTF-8 and UTF-16LE/BE input
    /// yields U+FFFD. Without a BOM or declared charset, UTF-8 is the
    /// fallback encoding. Other charsets use WHATWG label mappings.
    ///
    /// # Memory
    ///
    /// The entire body is buffered in memory. For arbitrarily large
    /// responses, use [`bytes_stream()`](Self::bytes_stream) instead.
    ///
    /// # Deviation from reqwest
    ///
    /// reqwest uses `encoding_rs` for WHATWG decoding. wrest recognizes
    /// all 39 encodings using Rust, system ICU, and Windows NLS, but native
    /// mappings and malformed-input recovery can differ from WHATWG.
    /// Three rare encodings -- ISO-8859-10, ISO-8859-14, and EUC-JP --
    /// require system ICU on Windows 10 1903+; other ICU-provided encodings
    /// fall back to NLS only when ICU is not available.
    pub async fn text(self) -> Result<String, Error> {
        self.text_with_charset("utf-8").await
    }

    /// Read the entire response body, decoding with the given charset.
    ///
    /// Per the WHATWG decode algorithm, a leading BOM overrides the
    /// `Content-Type` charset, and malformed UTF-8 and UTF-16LE/BE input
    /// yields U+FFFD. `default_encoding` is used only when neither a BOM
    /// nor a declared charset is present. Other charsets use WHATWG
    /// label mappings.
    ///
    /// # Memory
    ///
    /// The entire body is buffered in memory. For arbitrarily large
    /// responses, use [`bytes_stream()`](Self::bytes_stream) instead.
    ///
    /// # Deviation from reqwest
    ///
    /// reqwest uses `encoding_rs`; wrest's system converters can differ
    /// from WHATWG on some mappings and malformed input (see
    /// [`text()`](Self::text)).
    pub async fn text_with_charset(mut self, default_encoding: &str) -> Result<String, Error> {
        let charset = encoding::extract_charset_from_content_type(&self.headers)
            .unwrap_or_else(|| default_encoding.to_owned());
        trace!(charset = charset, "decoding response body");
        let data = self.collect_body().await?;
        encoding::decode_body(&data, &charset)
    }

    /// Deserialize the response body as JSON.
    ///
    /// Reads the full body, then deserializes with `serde_json`.
    ///
    /// # Memory
    ///
    /// The entire body is buffered in memory. For arbitrarily large
    /// responses, use [`bytes_stream()`](Self::bytes_stream) instead.
    ///
    /// Requires the `json` feature.
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(mut self) -> Result<T, Error> {
        let data = self.collect_body().await?;
        serde_json::from_slice(&data).map_err(|e| {
            Error::decode(crate::error::ContextError::new("JSON deserialization failed", e))
        })
    }

    /// Read the entire response body as raw bytes.
    ///
    /// # Memory
    ///
    /// The entire body is buffered in memory. For arbitrarily large
    /// responses, use [`bytes_stream()`](Self::bytes_stream) instead.
    pub async fn bytes(mut self) -> Result<Bytes, Error> {
        self.collect_body().await
    }

    /// Convert the response into a `Stream` of `Bytes` chunks.
    ///
    /// Each item in the stream is a chunk from the response body.
    /// This is useful for processing large responses without buffering
    /// the entire body in memory.
    pub fn bytes_stream(self) -> impl futures_core::Stream<Item = Result<Bytes, Error>> {
        futures_util::stream::unfold(Some(self), |state| async move {
            let mut resp = state?;
            match resp.chunk().await {
                Ok(Some(bytes)) => Some((Ok(bytes), Some(resp))),
                Ok(None) => None,
                Err(e) => Some((Err(e), None)), // yield error, then end stream
            }
        })
    }

    /// Decompose the response into metadata parts and a streaming body.
    ///
    /// The body streams chunks from the underlying WinHTTP handle.
    /// Headers and extensions are moved out; only the body-streaming
    /// internals (`raw`, `deadline`, `_client`) remain in the response
    /// that drives the stream.
    fn into_parts(self) -> (ResponseParts, Body) {
        let Response {
            status,
            version,
            url,
            headers,
            extensions,
            raw,
            deadline,
            _client: client,
        } = self;

        let parts = ResponseParts {
            status,
            version,
            headers,
            extensions,
        };

        // Reassemble a minimal Response that only carries the streaming
        // state (raw handle, deadline, client keep-alive).
        let streamer = Response {
            status,
            version,
            url,
            headers: HeaderMap::new(),
            extensions: Extensions::default(),
            raw,
            deadline,
            _client: client,
        };
        let body: Body = streamer.into();

        (parts, body)
    }

    /// Returns the remote socket address of the server.
    ///
    /// # No-op -- reqwest compatibility
    ///
    /// WinHTTP does not expose the remote socket address.  Always
    /// returns `None`.  Requires the `noop-compat` feature.
    #[cfg(feature = "noop-compat")]
    pub fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// Collect all chunks into a single `Bytes`.
    ///
    /// Matches reqwest in collecting the full body in memory; total
    /// length is capped at `usize::MAX` (≈4 GiB on 32-bit, returning
    /// `Error::body`).  Use [`bytes_stream()`](Self::bytes_stream)
    /// for unbounded streaming.
    async fn collect_body(&mut self) -> Result<Bytes, Error> {
        let mut parts: Vec<Bytes> = Vec::new();
        let mut total_len = 0usize;

        while let Some(chunk) = self.chunk().await? {
            total_len = total_len
                .checked_add(chunk.len())
                .ok_or_else(|| Error::body("response body too large").with_url(self.url.clone()))?;
            parts.push(chunk);
        }

        // Drop the raw response (closes the request handle)
        self.raw.take();

        // Destructure via iterator -- control flow encodes the invariant,
        // no .expect() needed.
        let mut iter = parts.into_iter();
        let Some(first) = iter.next() else {
            // No chunks received.
            return Ok(Bytes::new());
        };
        if iter.len() == 0 {
            // Single chunk -- return directly (zero-copy).
            return Ok(first);
        }

        // Multiple chunks -- concatenate into a single Bytes
        let mut buf = BytesMut::with_capacity(total_len);
        buf.extend_from_slice(&first);
        for part in iter {
            buf.extend_from_slice(&part);
        }
        Ok(buf.freeze())
    }

    /// Build a synthetic `Response` for unit tests.
    /// Uses a real `Client` (requiring WinHTTP) but no server I/O.
    #[cfg(test)]
    pub(crate) fn synthetic(status: StatusCode, url: &str) -> Response {
        let client = Client::builder().build().expect("client");
        Response {
            status,
            version: Version::HTTP_11,
            url: url.parse().unwrap(),
            headers: HeaderMap::new(),
            extensions: Extensions::default(),
            raw: None,
            deadline: None,
            _client: client,
        }
    }
}

/// Metadata extracted from a [`Response`] by [`Response::into_parts`].
struct ResponseParts {
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    extensions: Extensions,
}

/// Convert a `Response` into an `http::Response<Body>`.
///
/// The response body is streamed -- it is not buffered into memory.
/// Headers, status, version, and extensions are preserved.
impl From<Response> for http::Response<Body> {
    fn from(resp: Response) -> http::Response<Body> {
        let (parts, body) = resp.into_parts();
        let mut out = http::Response::builder()
            .status(parts.status)
            .version(parts.version)
            .body(body)
            .expect("http::Response::builder should not fail with valid parts");
        *out.headers_mut() = parts.headers;
        *out.extensions_mut() = parts.extensions;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic `Response` for unit tests.
    /// Uses a real `Client` (requiring WinHTTP) but no server I/O.
    fn synthetic(status: StatusCode, headers: HeaderMap) -> Response {
        let client = Client::builder().build().expect("client");
        Response {
            status,
            version: Version::HTTP_11,
            url: "https://test.example.com/path".parse().unwrap(),
            headers,
            extensions: Extensions::default(),
            raw: None,
            deadline: None,
            _client: client,
        }
    }

    // -- content_length (data-driven) --

    #[test]
    fn content_length_table() {
        let cases: &[(Option<&str>, Option<u64>, &str)] = &[
            (Some("42"), Some(42), "valid"),
            (Some("0"), Some(0), "zero"),
            (None, None, "absent"),
            (Some("not-a-number"), None, "non-numeric"),
            (Some(""), None, "empty string"),
            (Some("999999999999"), Some(999999999999), "large value"),
        ];

        for &(header_val, expected, desc) in cases {
            let mut headers = HeaderMap::new();
            if let Some(v) = header_val {
                headers.insert(http::header::CONTENT_LENGTH, v.parse().unwrap());
            }
            let resp = synthetic(StatusCode::OK, headers);
            assert_eq!(resp.content_length(), expected, "{desc}");
        }
    }

    // -- error_for_status (data-driven) --

    #[test]
    fn error_for_status_table() {
        let cases: &[(u16, bool, &str)] = &[
            (200, true, "200 OK"),
            (204, true, "204 No Content"),
            (301, true, "301 redirect"),
            (400, false, "400 client error"),
            (418, false, "418 I'm a teapot"),
            (500, false, "500 server error"),
            (503, false, "503 unavailable"),
        ];

        for &(code, expect_ok, desc) in cases {
            let status = StatusCode::from_u16(code).unwrap();
            let resp = synthetic(status, HeaderMap::new());
            let result = resp.error_for_status();
            if expect_ok {
                assert!(result.is_ok(), "{desc}: should be Ok");
            } else {
                let err = result.unwrap_err();
                assert!(err.is_status(), "{desc}: should be is_status()");
                assert_eq!(err.status(), Some(status), "{desc}: status code");
            }
        }
    }

    // -- error_for_status_ref (data-driven) --

    #[test]
    fn error_for_status_ref_table() {
        let cases: &[(u16, bool, &str)] = &[
            (200, true, "200 OK"),
            (301, true, "301 redirect"),
            (418, false, "418 I'm a teapot"),
            (500, false, "500 server error"),
        ];

        for &(code, expect_ok, desc) in cases {
            let status = StatusCode::from_u16(code).unwrap();
            let resp = synthetic(status, HeaderMap::new());
            let result = resp.error_for_status_ref();
            if expect_ok {
                let r = result.expect("{desc}: should be Ok");
                assert_eq!(r.status(), status, "{desc}: status through ref");
            } else {
                let err = result.unwrap_err();
                assert!(err.is_status(), "{desc}: should be is_status()");
                assert_eq!(err.status(), Some(status), "{desc}: status code");
            }
        }
    }

    // -- error_for_status preserves URL --

    #[test]
    fn error_for_status_preserves_url() {
        let resp = synthetic(StatusCode::IM_A_TEAPOT, HeaderMap::new());
        let err = resp.error_for_status().unwrap_err();
        assert_eq!(err.url().map(|u| u.as_str()), Some("https://test.example.com/path"));
    }

    // -- body-already-consumed error --

    #[tokio::test]
    async fn chunk_after_body_consumed_errors() {
        let mut resp = synthetic(StatusCode::OK, HeaderMap::new());
        // raw is None → body already consumed → should error.
        let result = resp.chunk().await;
        assert!(result.is_err(), "chunk() on consumed body should error");
        let err = result.unwrap_err();
        assert!(err.is_body(), "should be is_body()");
    }

    // -- Debug impl --

    #[test]
    fn debug_includes_status_and_url() {
        let resp = synthetic(StatusCode::NOT_FOUND, HeaderMap::new());
        let dbg = format!("{resp:?}");
        assert!(dbg.contains("404"), "Debug should include status code");
        assert!(dbg.contains("test.example.com"), "Debug should include URL");
    }

    // -- remote_addr (noop-compat) --

    #[test]
    #[cfg(feature = "noop-compat")]
    fn remote_addr_returns_none() {
        let resp = synthetic(StatusCode::OK, HeaderMap::new());
        assert!(resp.remote_addr().is_none());
    }

    // -- accessors --

    #[test]
    fn accessors_return_constructed_values() {
        let mut headers = HeaderMap::new();
        headers.insert("x-custom", "test-value".parse().unwrap());
        let resp = synthetic(StatusCode::OK, headers);
        assert_eq!(resp.version(), Version::HTTP_11);
        assert_eq!(resp.url().as_str(), "https://test.example.com/path");
        assert_eq!(resp.headers().get("x-custom").unwrap(), "test-value");
    }

    // -- From<Response> for Body / http::Response --

    #[test]
    fn response_conversions() {
        // From<Response> for Body produces a stream.
        let resp = synthetic(StatusCode::OK, HeaderMap::new());
        let body: Body = resp.into();
        assert!(body.as_bytes().is_none(), "piped body should be a stream");

        // From<Response> for http::Response preserves metadata.
        let mut headers = HeaderMap::new();
        headers.insert("x-test", "value".parse().unwrap());
        let resp = synthetic(StatusCode::NOT_FOUND, headers);
        let http_resp: http::Response<Body> = resp.into();
        assert_eq!(http_resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(http_resp.version(), Version::HTTP_11);
        assert_eq!(http_resp.headers().get("x-test").unwrap(), "value");
    }
}
