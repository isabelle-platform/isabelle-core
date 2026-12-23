/*
 * Isabelle project
 *
 * Copyright 2023-2026 Maxim Menshikov
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the “Software”),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

//! Bounded reading of `multipart/form-data` request bodies.
//!
//! Every handler that accepts a multipart body used to spell out the same
//! two nested loops:
//!
//! ```ignore
//! while let Ok(Some(mut field)) = payload.try_next().await {
//!     while let Ok(Some(chunk)) = field.try_next().await { … }
//! }
//! ```
//!
//! which has two problems that no amount of care at the call site can fix.
//!
//! It has no deadline. A body whose framing is correct — `Content-Length`
//! matches, boundary matches the header — but whose multipart structure is
//! left unfinished never yields another field and never ends, so the request
//! is never answered and the connection is pinned for as long as the client
//! cares to wait. The same holds for a complete body delivered one byte every
//! few seconds: actix times out incomplete *headers*, but nothing times out a
//! body. Either way an unauthenticated client can park an unbounded number of
//! requests, each costing a socket and a task.
//!
//! It has no size limit. `web::PayloadConfig` is consulted by the `Json` and
//! `Bytes` extractors, but `actix_multipart::Multipart` reads the stream
//! itself and never sees it — so the one family of endpoints that exists to
//! accept uploads was the one family the configured maximum did not cover.
//!
//! [`read_fields`] applies both bounds while it reads, and reports which one
//! it hit so the caller can answer 400 or 413 rather than hang.
//!
//! Counting field data alone is not enough. A preamble, a part header that
//! never ends and any number of empty parts carry no field data at all, and
//! the parser buffers the first two in memory while it looks for their end.
//! [`FormBody`] therefore watches the bytes under the parser too.

use actix_multipart::{Field, Multipart, MultipartError};
use actix_web::error::PayloadError;
use actix_web::http::header::HeaderMap;
use actix_web::rt::time::timeout;
use actix_web::web::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

/// How many bytes of a body may be something other than field data:
/// boundaries, part headers, and what the parser has read ahead.
///
/// Room for thousands of ordinary parts, and small enough that the memory a
/// body can hold without delivering anything does not matter.
const MAX_FRAMING_BYTES: usize = 1024 * 1024;

/// How far the parser may read ahead before it is made to stop and look.
const READ_AHEAD_BYTES: usize = 128 * 1024;

/// The most an endpoint anybody can call before signing in will buffer.
///
/// Those bodies are a name, a password and a captcha answer. The configured
/// maximum is sized for uploads, and letting an anonymous caller have that
/// much memory per request is letting them have the server.
pub const ANONYMOUS_FORM_BYTES: usize = 64 * 1024;

/// A multipart request body whose framing is bounded as well as its fields.
///
/// Used in place of `actix_multipart::Multipart` by every handler. Like that
/// extractor it never fails: a request with no multipart body at all reports
/// so when it is first read.
pub struct FormBody {
    parts: Multipart,
    /// Bytes of field data handed to the reader so far.
    delivered: Rc<Cell<usize>>,
}

impl FormBody {
    pub fn new<S>(headers: &HeaderMap, stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, PayloadError>> + 'static,
    {
        let delivered = Rc::new(Cell::new(0usize));
        let seen = delivered.clone();
        let mut stream = Box::pin(stream);
        let mut raw: usize = 0;
        let mut paused = false;
        let bounded = futures_util::stream::poll_fn(move |cx| {
            let ahead = raw.saturating_sub(seen.get());
            // The parser takes everything the stream has before it looks at
            // any of it. Pausing gives it the chance to turn what it holds
            // into fields before it is judged for not having done so.
            if ahead > READ_AHEAD_BYTES && !paused {
                paused = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            paused = false;
            // Judged before the next chunk is counted, so that a large chunk
            // on its own is not mistaken for framing.
            if ahead > MAX_FRAMING_BYTES {
                return Poll::Ready(Some(Err(PayloadError::Overflow)));
            }
            let next = stream.as_mut().poll_next(cx);
            if let Poll::Ready(Some(Ok(chunk))) = &next {
                raw = raw.saturating_add(chunk.len());
            }
            next
        });
        Self {
            parts: Multipart::new(headers, bounded),
            delivered,
        }
    }

    /// The next part, or `None` at the end of the body.
    pub async fn next_part(&mut self) -> Result<Option<Field>, MultipartError> {
        self.parts.try_next().await
    }

    /// The next piece of a part's data, counted against `max_bytes` summed
    /// over the whole body.
    pub async fn next_chunk(
        &self,
        field: &mut Field,
        max_bytes: usize,
    ) -> Result<Option<Bytes>, ReadError> {
        match field.try_next().await {
            Ok(Some(chunk)) => {
                // Counted before the caller copies it, so an oversized body
                // is refused rather than buffered first and refused after.
                let total = self.delivered.get().saturating_add(chunk.len());
                self.delivered.set(total);
                if total > max_bytes {
                    return Err(ReadError::TooLarge(total));
                }
                Ok(Some(chunk))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(self.error(e)),
        }
    }

    /// What a parser error means to the client.
    pub fn error(&self, e: MultipartError) -> ReadError {
        match e {
            MultipartError::Payload(PayloadError::Overflow) => {
                ReadError::TooLarge(self.delivered.get().saturating_add(MAX_FRAMING_BYTES))
            }
            e => ReadError::Malformed(e.to_string()),
        }
    }
}

impl actix_web::FromRequest for FormBody {
    type Error = actix_web::Error;
    type Future = std::future::Ready<Result<Self, Self::Error>>;

    fn from_request(
        req: &actix_web::HttpRequest,
        payload: &mut actix_web::dev::Payload,
    ) -> Self::Future {
        std::future::ready(Ok(FormBody::new(req.headers(), payload.take())))
    }
}

/// Why a multipart body could not be read in full.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The deadline expired with the body still unfinished. Covers both the
    /// never-closed part and the byte-per-second trickle.
    Timeout,
    /// The body is larger than the configured maximum. Carries how far it had
    /// got when the count was exceeded, for the log.
    TooLarge(usize),
    /// The stream itself is malformed — bad framing, a truncated part header.
    Malformed(String),
    /// The server is preserving its reserved free disk space: accepting this
    /// upload would eat into the headroom the host keeps for itself, so the
    /// file fields are refused. Not the client's fault — a server condition.
    NoSpace,
    /// An upload could not be written to disk. The server's fault, and it has
    /// to be an error: going on with a file that is missing or cut short
    /// would pass it off as what the client sent.
    Storage(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Timeout => write!(f, "timed out while reading the body"),
            ReadError::TooLarge(n) => write!(f, "body exceeds the maximum size ({} bytes read)", n),
            ReadError::Malformed(e) => write!(f, "malformed multipart body: {}", e),
            ReadError::NoSpace => write!(
                f,
                "insufficient free disk space: the server is preserving its reserved headroom"
            ),
            ReadError::Storage(e) => write!(f, "could not store an upload: {}", e),
        }
    }
}

impl ReadError {
    /// The status a client should be told. A body too large is 413 — a
    /// distinct outcome the caller can act on — trouble with our own disk is
    /// a 5xx, and everything else is the client's own framing, so 400. What none of them is, is silence.
    pub fn status(&self) -> actix_web::http::StatusCode {
        match self {
            ReadError::TooLarge(_) => actix_web::http::StatusCode::PAYLOAD_TOO_LARGE,
            ReadError::NoSpace => actix_web::http::StatusCode::INSUFFICIENT_STORAGE,
            ReadError::Storage(_) => actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            _ => actix_web::http::StatusCode::BAD_REQUEST,
        }
    }
}

/// The bounds a single request's body is read under.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Wall-clock deadline for reading the entire body.
    pub deadline: Duration,
    /// Maximum number of body bytes accepted, summed across all fields.
    pub max_bytes: usize,
    /// Set when the server is below its reserved free-disk headroom. While it
    /// is, a request's *file* uploads are refused (an item-only POST that
    /// writes nothing to disk is unaffected), so a filling disk cannot cross
    /// into the reserve the host keeps for itself.
    pub disk_low: bool,
}

impl Limits {
    /// The bounds configured for this deployment (`--max-payload` and
    /// `--body-timeout`).
    pub fn from_data(srv: &crate::state::data::Data) -> Self {
        use std::sync::atomic::Ordering;
        Self {
            deadline: Duration::from_secs(srv.body_timeout_secs.load(Ordering::Relaxed)),
            max_bytes: srv.max_payload_bytes.load(Ordering::Relaxed),
            disk_low: srv.disk_low.load(Ordering::Relaxed),
        }
    }

    /// The bounds for a form anybody can post before signing in.
    pub fn anonymous(srv: &crate::state::data::Data) -> Self {
        let configured = Self::from_data(srv);
        Self {
            max_bytes: configured.max_bytes.min(ANONYMOUS_FORM_BYTES),
            ..configured
        }
    }
}

/// The `item` field of a form, parsed; `None` when the form has none, which
/// is how a write that says everything in its query string arrives.
///
/// An item that cannot be read is an error rather than an empty item. The
/// handlers that use this write what they are given, and writing an empty
/// item over a record, or over the settings, erases it.
pub fn item_field(
    fields: &HashMap<String, Vec<u8>>,
) -> Result<Option<isabelle_dm::data_model::item::Item>, ReadError> {
    let Some(raw) = fields.get("item") else {
        return Ok(None);
    };
    serde_json::from_slice(raw)
        .map(Some)
        .map_err(|e| ReadError::Malformed(format!("the item field is not an item: {}", e)))
}

/// Read a whole multipart body into `field name -> bytes`, under `limits`.
///
/// Later fields of the same name overwrite earlier ones, matching what the
/// hand-rolled loops did. On any error the partially read data is dropped:
/// no handler wants half a body, and acting on one is how a truncated upload
/// becomes a silently truncated record.
pub async fn read_fields(
    payload: &mut FormBody,
    limits: Limits,
) -> Result<HashMap<String, Vec<u8>>, ReadError> {
    with_deadline(limits, read_all(payload, limits.max_bytes)).await
}

/// Run a body-reading future under the configured deadline.
///
/// For readers that cannot use [`read_fields`] because they do something other
/// than buffer every field — streaming an upload to disk, say — but need the
/// same guarantee that the request eventually gets answered.
pub async fn with_deadline<F, T>(limits: Limits, fut: F) -> Result<T, ReadError>
where
    F: std::future::Future<Output = Result<T, ReadError>>,
{
    match timeout(limits.deadline, fut).await {
        Ok(result) => result,
        Err(_elapsed) => Err(ReadError::Timeout),
    }
}

/// Read a whole request body under `limits` and parse it as JSON.
///
/// The `web::Json<T>` extractor honours `PayloadConfig`'s size limit but has
/// no deadline of its own, so a JSON endpoint could be held open by a trickle
/// exactly the way the multipart ones were. This is the same bounded read,
/// spelled for a body that is one document rather than a set of fields.
pub async fn read_json_body<T: serde::de::DeserializeOwned>(
    payload: &mut actix_web::web::Payload,
    limits: Limits,
) -> Result<T, ReadError> {
    let body = read_body(payload, limits).await?;
    serde_json::from_slice(&body).map_err(|e| ReadError::Malformed(e.to_string()))
}

/// Read a whole request body under `limits`, without deciding what it is.
///
/// The bounded read itself is the same for every body shape; only the parse
/// after it differs. Form-encoded bodies — a provider POSTing an OAuth
/// callback back to us — need exactly this and no JSON.
pub async fn read_body(
    payload: &mut actix_web::web::Payload,
    limits: Limits,
) -> Result<actix_web::web::BytesMut, ReadError> {
    with_deadline(limits, async {
        let mut body = actix_web::web::BytesMut::new();
        while let Some(chunk) = payload.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => return Err(ReadError::Malformed(e.to_string())),
            };
            if body.len() + chunk.len() > limits.max_bytes {
                return Err(ReadError::TooLarge(body.len() + chunk.len()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    })
    .await
}

/// Convenience for the common case: one named field, as UTF-8.
pub fn field_str(fields: &HashMap<String, Vec<u8>>, name: &str) -> String {
    fields
        .get(name)
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .unwrap_or_default()
}

async fn read_all(
    payload: &mut FormBody,
    max_bytes: usize,
) -> Result<HashMap<String, Vec<u8>>, ReadError> {
    let mut fields: HashMap<String, Vec<u8>> = HashMap::new();

    loop {
        let mut field = match payload.next_part().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => return Err(payload.error(e)),
        };
        let name = field.name().to_string();
        let mut data: Vec<u8> = Vec::new();

        while let Some(chunk) = payload.next_chunk(&mut field, max_bytes).await? {
            data.extend_from_slice(&chunk);
        }

        fields.insert(name, data);
    }

    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{web, App, HttpResponse};

    const BOUNDARY: &str = "----isabelletestboundary";

    fn body(fields: &[(&str, &str)], terminate: bool) -> String {
        let mut out = String::new();
        for (name, value) in fields {
            out.push_str(&format!("--{}\r\n", BOUNDARY));
            out.push_str(&format!(
                "Content-Disposition: form-data; name=\"{}\"\r\n\r\n",
                name
            ));
            out.push_str(value);
            out.push_str("\r\n");
        }
        if terminate {
            out.push_str(&format!("--{}--\r\n", BOUNDARY));
        }
        out
    }

    /// Drive a real multipart body through the real extractor and report what
    /// `read_fields` made of it.
    async fn probe(payload: String, limits: Limits) -> Result<HashMap<String, Vec<u8>>, String> {
        let outcome: std::sync::Arc<parking_lot::Mutex<Option<Result<_, String>>>> =
            std::sync::Arc::new(parking_lot::Mutex::new(None));
        let sink = outcome.clone();

        let app = actix_web::test::init_service(App::new().route(
            "/probe",
            web::post().to(move |mut mp: FormBody| {
                let sink = sink.clone();
                async move {
                    let r = read_fields(&mut mp, limits)
                        .await
                        .map_err(|e| e.to_string());
                    *sink.lock() = Some(r);
                    HttpResponse::Ok().finish()
                }
            }),
        ))
        .await;

        let req = actix_web::test::TestRequest::post()
            .uri("/probe")
            .insert_header((
                "content-type",
                format!("multipart/form-data; boundary={}", BOUNDARY),
            ))
            .set_payload(payload)
            .to_request();
        let _ = actix_web::test::call_service(&app, req).await;

        let taken = outcome.lock().take();
        taken.expect("handler did not run")
    }

    fn generous() -> Limits {
        Limits {
            deadline: Duration::from_secs(5),
            max_bytes: 1024 * 1024,
            disk_low: false,
        }
    }

    #[actix_web::test]
    async fn a_well_formed_body_yields_its_fields() {
        let got = probe(
            body(&[("username", "alice"), ("password", "s3cr3t")], true),
            generous(),
        )
        .await
        .expect("well-formed body rejected");
        assert_eq!(field_str(&got, "username"), "alice");
        assert_eq!(field_str(&got, "password"), "s3cr3t");
        assert_eq!(field_str(&got, "absent"), "");
    }

    /// The availability bug in one test: a body that opens a part and never
    /// closes it. The stream yields no further field and never ends, so
    /// without the deadline this request is simply never answered.
    #[actix_web::test]
    async fn an_unterminated_body_is_given_up_on() {
        let limits = Limits {
            deadline: Duration::from_millis(200),
            max_bytes: 1024 * 1024,
            disk_low: false,
        };
        let err = probe(body(&[("item", "{")], false), limits)
            .await
            .expect_err("an unfinished body was accepted as complete");
        assert!(err.contains("timed out"), "{}", err);
    }

    /// `web::PayloadConfig` never reaches the multipart extractor, so the
    /// limit has to be counted here or uploads are unbounded.
    #[actix_web::test]
    async fn an_oversized_body_is_refused() {
        let limits = Limits {
            deadline: Duration::from_secs(5),
            max_bytes: 16,
            disk_low: false,
        };
        let big = "x".repeat(1024);
        let err = probe(body(&[("item", &big)], true), limits)
            .await
            .expect_err("the payload limit did not cover multipart");
        assert!(err.contains("exceeds the maximum size"), "{}", err);
    }

    /// The limit is on the body, not on any one field: several small parts
    /// must not add up to more than the maximum either.
    #[actix_web::test]
    async fn the_limit_is_summed_across_fields() {
        let limits = Limits {
            deadline: Duration::from_secs(5),
            max_bytes: 20,
            disk_low: false,
        };
        let part = "x".repeat(15);
        let err = probe(body(&[("a", &part), ("b", &part)], true), limits)
            .await
            .expect_err("per-field accounting let the body through");
        assert!(err.contains("exceeds the maximum size"), "{}", err);
    }

    /// Garbage still gets an answer — the caller turns this into a 400. What
    /// it must not do is look like a successfully read empty body, which is
    /// how the old `while let Ok(Some(_))` loops reported it.
    #[actix_web::test]
    async fn broken_framing_is_reported_rather_than_silently_empty() {
        let err = probe("not a multipart body at all".to_string(), generous())
            .await
            .expect_err("malformed framing was reported as an empty body");
        assert!(err.contains("malformed"), "{}", err);
    }

    /// Feed a body to the reader in network-sized pieces.
    async fn read_in_pieces(body: Vec<u8>, limits: Limits) -> (Result<usize, ReadError>, usize) {
        let taken = Rc::new(Cell::new(0usize));
        let count = taken.clone();
        let pieces: Vec<Bytes> = body.chunks(16 * 1024).map(Bytes::copy_from_slice).collect();
        let stream = futures_util::stream::iter(pieces).map(move |b| {
            count.set(count.get() + b.len());
            Ok(b)
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            actix_web::http::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={}", BOUNDARY)
                .parse()
                .unwrap(),
        );
        let mut form = FormBody::new(&headers, stream);
        let got = read_fields(&mut form, limits).await.map(|f| f.len());
        (got, taken.get())
    }

    /// None of these carries any field data, so a limit on field data alone
    /// never trips and the parser goes on collecting them in memory.
    #[actix_web::test]
    async fn a_body_that_is_all_framing_is_refused() {
        const SENT: usize = 8 * 1024 * 1024;
        let endless_header = format!("--{}\r\nX-Filler: {}", BOUNDARY, "x".repeat(SENT));
        let preamble = "x\r\n".repeat(SENT / 3);
        let empty_part = format!(
            "--{}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n",
            BOUNDARY
        );
        let empty_parts = empty_part.repeat(SENT / empty_part.len());

        for (what, body) in [
            ("an endless part header", endless_header),
            ("a preamble", preamble),
            ("empty parts", empty_parts),
        ] {
            let (got, taken) = read_in_pieces(body.into_bytes(), generous()).await;
            assert!(
                matches!(got, Err(ReadError::TooLarge(_))),
                "{}: {:?}",
                what,
                got
            );
            assert!(taken < SENT / 2, "{}: {} bytes were read", what, taken);
        }
    }

    /// A real upload is far larger than the allowance for framing.
    #[actix_web::test]
    async fn a_large_field_is_not_mistaken_for_framing() {
        let limits = Limits {
            max_bytes: 16 * 1024 * 1024,
            ..generous()
        };
        let data = "x".repeat(8 * 1024 * 1024);
        let (got, _) = read_in_pieces(body(&[("a", &data)], true).into_bytes(), limits).await;
        assert_eq!(got, Ok(1));
    }

    #[test]
    fn an_unreadable_item_is_not_an_empty_one() {
        let with = |v: &[u8]| HashMap::from([("item".to_string(), v.to_vec())]);
        assert!(item_field(&with(b"{\"strs\":")).is_err());
        assert!(item_field(&with(b"\xff\xfe")).is_err());
        assert!(item_field(&with(b"")).is_err());
        assert_eq!(item_field(&HashMap::new()), Ok(None));
        assert_eq!(item_field(&with(b"{\"id\":7}")).unwrap().unwrap().id, 7);
    }
}
