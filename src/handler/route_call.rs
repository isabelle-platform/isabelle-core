/*
 * Isabelle project
 *
 * Copyright 2023-2025 Maxim Menshikov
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

//! Hook dispatchers used by HTTP handlers. Every hook goes through the
//! actor pipeline (`plugin_registry`) — trait-mode (`plugin_pool`) was
//! removed when all in-tree plugins migrated to actor-mode. The signatures
//! here are kept stable so server-side call sites (itm, login, route) did
//! not need to change.

use crate::handler::route_call_actor::*;
use crate::handler::web_response::*;
use crate::server::user_control::*;
use crate::util::multipart::{with_deadline, FormBody, Limits, ReadError};
use actix_identity::Identity;
use actix_multipart::MultipartError;
use actix_web::HttpResponse;
use isabelle_dm::data_model::data_object_action::DataObjectAction;
use isabelle_dm::data_model::item::Item;
use isabelle_dm::data_model::process_result::ProcessResult;
use isabelle_plugin_api::api::WebResponse;
use log::{error, info};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

pub async fn call_item_pre_edit_hook(
    srv: &crate::state::data::Data,
    hndl: &str,
    user: &Option<Item>,
    collection: &str,
    old_itm: Option<Item>,
    itm: &mut Item,
    action: DataObjectAction,
    merge: bool,
) -> ProcessResult {
    call_item_pre_edit_hook_actor(srv, hndl, user, collection, old_itm, itm, action, merge).await
}

pub async fn call_item_post_edit_hook(
    srv: &crate::state::data::Data,
    hndl: &str,
    collection: &str,
    old_itm: Option<Item>,
    id: u64,
    action: DataObjectAction,
) {
    call_item_post_edit_hook_actor(srv, hndl, collection, old_itm, id, action).await;
}

pub async fn call_item_auth_hook(
    srv: &crate::state::data::Data,
    hndl: &str,
    user: &Option<Item>,
    collection: &str,
    id: u64,
    new_item: Option<Item>,
    del: bool,
) -> bool {
    call_item_auth_hook_actor(srv, hndl, user, collection, id, new_item, del).await
}

pub async fn call_item_list_filter_hook(
    srv: &crate::state::data::Data,
    hndl: &str,
    user: &Option<Item>,
    collection: &str,
    context: &str,
    map: &mut HashMap<u64, Item>,
) {
    call_item_list_filter_hook_actor(srv, hndl, user, collection, context, map).await;
}

pub async fn call_item_list_db_filter_hook(
    srv: &crate::state::data::Data,
    hndl: &str,
    user: &Option<Item>,
    collection: &str,
    context: &str,
    filter_type: &str,
) -> Vec<String> {
    call_item_list_db_filter_hook_actor(srv, hndl, user, collection, context, filter_type).await
}

pub async fn call_url_route(
    srv: &crate::state::data::Data,
    user: Option<Identity>,
    hndl: &str,
    query: &str,
) -> HttpResponse {
    let usr: Option<Item> = match &user {
        Some(u) => get_user(srv, principal(u)).await,
        None => None,
    };
    let wr = call_url_route_actor(srv, hndl, &usr, query).await;
    if matches!(wr, WebResponse::NotImplemented) {
        return HttpResponse::NotFound().into();
    }
    conv_response(wr).await
}

/// Read a plugin route's multipart body: an optional `item` JSON field plus
/// any number of uploads, which are streamed to a directory of their own
/// under `./tmp`.
///
/// Bounded the same way core's own handlers are — see `util::multipart`. This
/// one matters more than most: without a deadline an unfinished part parks the
/// request forever, and without a byte cap the uploads land on disk unbounded.
/// Whatever was already written is removed when the returned [`Uploads`] is
/// dropped, and on an error it is dropped here, so a refused request leaves
/// nothing behind.
///
/// `multipart-files` in the item is this function's to write and nobody
/// else's. Plugins open, move and delete the paths they find there, so one
/// that came from the client would be a client choosing which of the server's
/// files a plugin works on.
pub async fn handle_item_files(
    mut payload: FormBody,
    limits: Limits,
) -> Result<(Item, Uploads), ReadError> {
    let mut post_itm = Item::new();
    let mut uploads = Uploads::new();
    let mut seen_any = false;

    with_deadline(limits, async {
        loop {
            let mut field = match payload.next_part().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    // A request carrying no multipart body at all, as opposed
                    // to a broken one. That is normal: plenty of action
                    // endpoints take everything in the query string and post
                    // nothing, and they should get an empty Item.
                    //
                    // It has to be caught HERE, not at extraction. The
                    // extractor never fails - on a missing boundary it stores
                    // the error and yields it on the first poll - so the
                    // first poll is the only place the difference is visible.
                    //
                    // Only on the FIRST field, and only for the errors that
                    // mean "no body": a stream that breaks after a field has
                    // already arrived is a genuinely malformed body and must
                    // still be refused.
                    // Incomplete belongs here too. An empty FormData - what a
                    // browser sends for a POST that carries no fields - is a
                    // body consisting of nothing but the closing delimiter:
                    //   ------WebKitFormBoundaryXXXX--\r\n
                    // The parser reaches the end without ever producing a
                    // field and reports the stream as incomplete. It is a
                    // perfectly ordinary request; only a stream that breaks
                    // AFTER a field has arrived is a truncated upload, and
                    // seen_any is what tells the two apart.
                    if !seen_any
                        && matches!(
                            e,
                            MultipartError::NoContentType
                                | MultipartError::ParseContentType
                                | MultipartError::Boundary
                                | MultipartError::Incomplete
                        )
                    {
                        break;
                    }
                    return Err(payload.error(e));
                }
            };
            seen_any = true;

            if field.name() == "item" {
                let mut field_data: Vec<u8> = Vec::new();
                while let Some(chunk) = payload.next_chunk(&mut field, limits.max_bytes).await? {
                    field_data.extend_from_slice(&chunk);
                }
                let strv = std::str::from_utf8(&field_data).unwrap_or("{}");
                let new_itm: Item = serde_json::from_str(strv).unwrap_or_else(|e| {
                    log::error!("Failed to parse item JSON: {:?}", e);
                    Item::new()
                });
                post_itm.id = new_itm.id;
                post_itm.merge(&new_itm);
            } else {
                // A file field wants to land on disk. If the server is below
                // its reserved free-space headroom, refuse before writing a
                // byte: a filling disk must not cross into the reserve the host
                // keeps for itself. An item-only POST never reaches here, so an
                // ordinary action that writes nothing to disk still goes
                // through while the disk is low.
                if limits.disk_low {
                    return Err(ReadError::NoSpace);
                }

                let name = field
                    .content_disposition()
                    .get_filename()
                    .map(sanitize_filename::sanitize)
                    .unwrap_or_default();
                let mut file = uploads
                    .create(&name)
                    .map_err(|e| ReadError::Storage(e.to_string()))?;
                while let Some(chunk) = payload.next_chunk(&mut field, limits.max_bytes).await? {
                    file.write_all(&chunk)
                        .map_err(|e| ReadError::Storage(e.to_string()))?;
                }
            }
        }
        Ok(())
    })
    .await?;

    post_itm.strstrs.remove(UPLOADS_FIELD);
    if !uploads.files.is_empty() {
        post_itm.set_strstr(UPLOADS_FIELD, &uploads.files);
    }

    Ok((post_itm, uploads))
}

/// The item field plugins read the paths of the uploaded files from.
const UPLOADS_FIELD: &str = "multipart-files";

/// The files one request uploaded, and the directory they are in.
///
/// The per-request directory is what keeps concurrent uploads apart. Files
/// used to be written to `./tmp/{name the client chose}`, so two callers
/// uploading `photo.jpg` at the same time wrote to one path — the second
/// overwrote the first's content, and whichever finished first deleted the
/// file out from under the other during cleanup.
///
/// It is created only once a file field actually turns up. Creating it up
/// front leaked one empty directory per request for every caller that sent no
/// uploads — which is most of them, and `call_url_unprotected_post_route`
/// reaches this without authenticating, so the leak was an anonymous client's
/// to drive until the filesystem ran out of inodes.
///
/// It is removed on drop, whichever way the request ended: answered, refused,
/// or abandoned by a client that went away.
pub struct Uploads {
    dir: std::path::PathBuf,
    /// Position in the request, from "0" → path.
    files: HashMap<String, String>,
}

impl Uploads {
    fn new() -> Self {
        Self {
            dir: Path::new(&upload_root()).join(Uuid::new_v4().to_string()),
            files: HashMap::new(),
        }
    }

    /// Create the file for the next upload under a sanitised `name`.
    ///
    /// The name is kept because plugins read the extension off it. When it is
    /// empty - `..` sanitises to nothing - the file gets one of ours, and when
    /// an earlier upload of this request has it already, the file goes to a
    /// directory of its own rather than over the other one.
    fn create(&mut self, name: &str) -> std::io::Result<fs::File> {
        let index = self.files.len().to_string();
        let name = if name.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            name.to_string()
        };
        fs::create_dir_all(&self.dir)?;

        let mut path = self.dir.join(&name);
        let file = match fs::File::create_new(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let own = self.dir.join(Uuid::new_v4().to_string());
                fs::create_dir(&own)?;
                path = own.join(&name);
                fs::File::create_new(&path)?
            }
            other => other?,
        };
        info!("Created file {}", path.display());
        self.files
            .insert(index, path.to_string_lossy().into_owned());
        Ok(file)
    }
}

impl Drop for Uploads {
    fn drop(&mut self) {
        // The directory is this request's alone: its name was made up here,
        // and it exists only if this request created it.
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => info!("Removed uploads {}", self.dir.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => error!("Could not remove {}: {}", self.dir.display(), e),
        }
    }
}

/// Directory the per-request upload directories are created under.
#[cfg(not(test))]
fn upload_root() -> String {
    "./tmp".to_string()
}

/// Under test the root is redirected into a temporary directory, so that
/// asserting on what was and was not created does not depend on — or litter —
/// the working tree.
#[cfg(test)]
fn upload_root() -> String {
    tests::upload_root()
}

pub async fn call_url_post_route(
    srv: &crate::state::data::Data,
    user: Identity,
    hndl: &str,
    query: &str,
    payload: FormBody,
) -> HttpResponse {
    let usr = get_user(srv, principal(&user)).await;
    let (post_itm, uploads) = match handle_item_files(payload, Limits::from_data(srv)).await {
        Ok(v) => v,
        Err(e) => {
            error!("Could not read the request body: {}", e);
            return HttpResponse::build(e.status()).into();
        }
    };

    let wr = call_url_post_route_actor(srv, hndl, &usr, query, &post_itm).await;
    let response = if matches!(wr, WebResponse::NotImplemented) {
        WebResponse::Ok
    } else {
        wr
    };

    drop(uploads);
    conv_response(response).await
}

pub async fn call_url_unprotected_route(
    srv: &crate::state::data::Data,
    user: Option<Identity>,
    hndl: &str,
    query: &str,
) -> HttpResponse {
    let mut usr: Option<Item> = None;
    if let Some(u) = user {
        usr = get_user(srv, principal(&u)).await;
    }

    let wr = call_url_unprotected_route_actor(srv, hndl, &usr, query).await;
    if matches!(wr, WebResponse::NotImplemented) {
        return HttpResponse::NotFound().into();
    }
    conv_response(wr).await
}

pub async fn call_url_unprotected_post_route(
    srv: &crate::state::data::Data,
    user: Option<Identity>,
    hndl: &str,
    query: &str,
    payload: FormBody,
) -> HttpResponse {
    let mut usr: Option<Item> = None;
    if let Some(u) = user {
        usr = get_user(srv, principal(&u)).await;
    }

    let (post_itm, uploads) = match handle_item_files(payload, Limits::from_data(srv)).await {
        Ok(v) => v,
        Err(e) => {
            error!("Could not read the request body: {}", e);
            return HttpResponse::build(e.status()).into();
        }
    };

    let wr = call_url_unprotected_post_route_actor(srv, hndl, &usr, query, &post_itm).await;
    let response = if matches!(wr, WebResponse::NotImplemented) {
        WebResponse::Ok
    } else {
        wr
    };

    drop(uploads);
    conv_response(response).await
}

pub async fn call_url_rest_route(
    srv: &crate::state::data::Data,
    user: Option<Identity>,
    hndl: &str,
    method: &str,
    query: &str,
    payload: &str,
    headers: HashMap<String, String>,
) -> WebResponse {
    let mut usr: Option<Item> = None;
    if let Some(u) = user {
        usr = get_user(srv, principal(&u)).await;
    }

    let wr = call_url_rest_route_actor(srv, hndl, method, &usr, query, payload, headers).await;
    if matches!(wr, WebResponse::NotImplemented) {
        WebResponse::Ok
    } else {
        wr
    }
}

pub async fn call_collection_read_hook(
    data: &crate::state::data::Data,
    hndl: &str,
    collection: &str,
    itm: &mut Item,
) -> bool {
    call_collection_read_hook_actor(data, hndl, collection, itm).await
}

pub async fn call_otp_hook(srv: &crate::state::data::Data, hndl: &str, itm: Item) {
    call_otp_hook_actor(srv, hndl, itm).await;
}

/// Periodic tick from the `thread::spawn` loop in main.rs. No tokio runtime
/// context — we use `mpsc::Sender::try_send`, which is a sync method. If a
/// plugin's mailbox is full we drop the tick (idempotent — next tick catches up).
pub fn call_periodic_job_hook(srv: &crate::state::data::Data, timing: &str) {
    for sender in srv.plugin_registry().senders() {
        let msg = isabelle_plugin_api::actor::PluginHookMessage::PeriodicJob {
            timing: timing.to_string(),
        };
        if let Err(e) = sender.try_send(msg) {
            log::trace!(target: "core::periodic",
                "actor periodic tick dropped ({}): {}", timing, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{web, App, HttpResponse};
    use parking_lot::Mutex;
    use std::sync::OnceLock;
    use std::time::Duration;

    const BOUNDARY: &str = "----isabelletestboundary";

    /// The redirected upload root. `handle_item_files` writes into whatever
    /// this holds, so a test that wants to look at the directory tree points
    /// it at a `tempdir` first.
    fn root_cell() -> &'static Mutex<String> {
        static ROOT: OnceLock<Mutex<String>> = OnceLock::new();
        ROOT.get_or_init(|| Mutex::new("./tmp".to_string()))
    }

    /// Serialises the tests that redirect the root, since it is global.
    fn root_guard() -> &'static Mutex<()> {
        static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
        GUARD.get_or_init(|| Mutex::new(()))
    }

    pub(super) fn upload_root() -> String {
        root_cell().lock().clone()
    }

    /// A multipart body with an `item` field and zero or more file parts.
    fn body(item: Option<&str>, files: &[(&str, &str)]) -> String {
        let mut out = String::new();
        if let Some(json) = item {
            out.push_str(&format!("--{}\r\n", BOUNDARY));
            out.push_str("Content-Disposition: form-data; name=\"item\"\r\n\r\n");
            out.push_str(json);
            out.push_str("\r\n");
        }
        for (name, content) in files {
            out.push_str(&format!("--{}\r\n", BOUNDARY));
            out.push_str(&format!(
                "Content-Disposition: form-data; name=\"upload\"; filename=\"{}\"\r\n\r\n",
                name
            ));
            out.push_str(content);
            out.push_str("\r\n");
        }
        out.push_str(&format!("--{}--\r\n", BOUNDARY));
        out
    }

    type Outcome = Result<(Item, Uploads), ReadError>;

    /// Drive a real multipart body through the real extractor into
    /// `handle_item_files`, and hand back what it made of it.
    async fn run(payload: String, limits: Limits) -> Outcome {
        let sink: std::sync::Arc<Mutex<Option<Outcome>>> = std::sync::Arc::new(Mutex::new(None));
        let into = sink.clone();

        let app = actix_web::test::init_service(App::new().route(
            "/probe",
            web::post().to(move |mp: FormBody| {
                let into = into.clone();
                async move {
                    *into.lock() = Some(handle_item_files(mp, limits).await);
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

        let taken = sink.lock().take();
        taken.expect("handler did not run")
    }

    fn generous() -> Limits {
        Limits {
            deadline: Duration::from_secs(5),
            max_bytes: 1024 * 1024,
            disk_low: false,
        }
    }

    /// Generous bounds, but the server is below its reserved free space.
    fn low_disk() -> Limits {
        Limits {
            disk_low: true,
            ..generous()
        }
    }

    fn entries(root: &Path) -> Vec<String> {
        match std::fs::read_dir(root) {
            Ok(rd) => rd
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Point the upload root at a fresh temporary directory for the duration
    /// of one test.
    fn with_root<T>(f: impl FnOnce(&Path) -> T) -> T {
        let _serialised = root_guard().lock();
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("tmp");
        std::fs::create_dir_all(&root).unwrap();
        *root_cell().lock() = root.to_string_lossy().into_owned();
        let out = f(dir.path());
        *root_cell().lock() = "./tmp".to_string();
        out
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// Drive a request that carries no multipart body through the real
    /// extractor, the way a POST to an action route arrives. `content_type`
    /// picks which of the "there is no body" errors the first poll produces.
    async fn run_bodyless(content_type: Option<&str>, limits: Limits) -> Outcome {
        let sink: std::sync::Arc<Mutex<Option<Outcome>>> = std::sync::Arc::new(Mutex::new(None));
        let into = sink.clone();

        let app = actix_web::test::init_service(App::new().route(
            "/probe",
            web::post().to(move |mp: FormBody| {
                let into = into.clone();
                async move {
                    *into.lock() = Some(handle_item_files(mp, limits).await);
                    HttpResponse::Ok().finish()
                }
            }),
        ))
        .await;

        let mut req = actix_web::test::TestRequest::post().uri("/probe");
        if let Some(ct) = content_type {
            req = req.insert_header(("content-type", ct));
        }
        let _ = actix_web::test::call_service(&app, req.to_request()).await;

        let taken = sink.lock().take();
        taken.expect("handler did not run")
    }

    /// A POST with no multipart body at all is legitimate: action routes take
    /// their arguments in the query string and send nothing. This used to come
    /// back as `Multipart boundary is not found`, refusing the request before
    /// the endpoint ran — which is how the portal's channel-planning buttons
    /// failed, reporting only a generic error.
    ///
    /// Note the extractor itself cannot catch this: it always yields a
    /// `Multipart` and defers the boundary error to the first poll.
    /// Both spellings of "no body" have to pass, and they reach us as
    /// DIFFERENT errors:
    ///
    ///   no Content-Type at all             -> MultipartError::NoContentType
    ///   Content-Type without a boundary    -> MultipartError::Boundary
    ///
    /// The second is the one that actually happens. A browser POST with an
    /// empty body sends `Content-Type: application/x-www-form-urlencoded`,
    /// which parses as a perfectly valid mime and only then turns out to carry
    /// no boundary — verified against the deployed portal, which produced
    /// exactly this request and got back 400.
    #[test]
    fn a_request_without_a_body_is_accepted() {
        for ct in [None, Some("application/x-www-form-urlencoded")] {
            with_root(|base| {
                let root = base.join("tmp");
                let (itm, files) = rt()
                    .block_on(run_bodyless(ct, generous()))
                    .unwrap_or_else(|_| panic!("body-less POST refused, content-type {:?}", ct));

                assert!(itm.strs.is_empty(), "nothing was posted");
                assert!(files.files.is_empty());
                assert!(
                    entries(&root).is_empty(),
                    "left behind {:?}",
                    entries(&root)
                );
            });
        }
    }

    /// An empty `new FormData()` as a browser serialises it: the closing
    /// delimiter and nothing else. This is what the portal sends for every
    /// action endpoint that takes its arguments in the query string, and the
    /// parser reports it as `Incomplete` because it never yields a field.
    ///
    /// Body captured verbatim from Chrome hitting /network/rf_refresh.
    #[test]
    fn an_empty_formdata_body_is_accepted() {
        with_root(|base| {
            let root = base.join("tmp");
            let (itm, files) = rt()
                .block_on(run(format!("--{}--\r\n", BOUNDARY), generous()))
                .expect("an empty FormData must not be refused");

            assert!(itm.strs.is_empty(), "no fields were posted");
            assert!(files.files.is_empty());
            assert!(
                entries(&root).is_empty(),
                "left behind {:?}",
                entries(&root)
            );
        });
    }

    /// A body that starts delivering a part and then dies is a truncated
    /// upload, and must still be refused. This is the line the `seen_any` guard
    /// draws: accepting "no field ever arrived" as an empty form is what lets
    /// an empty FormData through, but once a field HAS arrived a broken stream
    /// means lost data, and answering 200 to that would be a silent corruption.
    #[test]
    fn a_truncated_upload_is_still_refused() {
        // Header of a file part, some content, then EOF - no closing delimiter.
        let body = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"upload\"; \
             filename=\"a.bin\"\r\n\r\nhalf of the dat",
            b = BOUNDARY
        );
        with_root(|_base| {
            let err = rt()
                .block_on(run(body.clone(), generous()))
                .err()
                .expect("a truncated upload must not be accepted");
            assert!(matches!(err, ReadError::Malformed(_)));
        });
    }

    /// A request that uploads nothing must leave nothing behind. The
    /// directory used to be created before the body was even looked at, so
    /// every plugin POST that carried only an `item` field — and every
    /// anonymous call to an unprotected POST route — leaked one empty
    /// directory that no cleanup path could ever find again.
    #[test]
    fn a_request_without_uploads_creates_no_directory() {
        with_root(|base| {
            let root = base.join("tmp");
            let (itm, files) = rt()
                .block_on(run(body(Some("{\"id\":7}"), &[]), generous()))
                .expect("a well-formed body was rejected");

            assert_eq!(itm.id, 7, "the item field was not read");
            assert!(files.files.is_empty());
            assert!(
                entries(&root).is_empty(),
                "left behind {:?}",
                entries(&root)
            );
        });
    }

    /// A body that is refused before any upload arrives must not leak one
    /// either — this is the same path, reached by the client that costs the
    /// least to be.
    #[test]
    fn a_refused_body_without_uploads_creates_no_directory() {
        with_root(|base| {
            let root = base.join("tmp");
            let limits = Limits {
                deadline: Duration::from_secs(5),
                max_bytes: 8,
                disk_low: false,
            };
            let err = rt()
                .block_on(run(body(Some(&"x".repeat(64)), &[]), limits))
                .err()
                .expect("an oversized body was accepted");

            assert_eq!(err, ReadError::TooLarge(64));
            assert!(
                entries(&root).is_empty(),
                "left behind {:?}",
                entries(&root)
            );
        });
    }

    /// The directory still has to exist when there *is* something to put in
    /// it, and cleanup still has to take it away afterwards.
    #[test]
    fn uploads_get_a_directory_that_cleanup_removes() {
        with_root(|base| {
            let root = base.join("tmp");
            let (_itm, files) = rt()
                .block_on(run(
                    body(Some("{\"id\":1}"), &[("a.txt", "alpha"), ("b.txt", "beta")]),
                    generous(),
                ))
                .expect("an upload was rejected");

            assert_eq!(files.files.len(), 2);
            assert_eq!(entries(&root).len(), 1, "uploads did not get a directory");
            for path in files.files.values() {
                assert!(Path::new(path).is_file(), "{} was not written", path);
            }

            drop(files);
            assert!(
                entries(&root).is_empty(),
                "cleanup left {:?}",
                entries(&root)
            );
        });
    }

    /// Below the reserved headroom, a request's file uploads are refused with
    /// `NoSpace` before a byte is written and no directory is created — but an
    /// item-only POST, which touches no disk, still goes through. The reserve
    /// is protected without breaking actions that do not grow the disk.
    #[test]
    fn a_file_upload_is_refused_when_disk_is_low_but_an_item_only_post_is_not() {
        with_root(|base| {
            let root = base.join("tmp");

            let err = rt()
                .block_on(run(
                    body(Some("{\"id\":1}"), &[("a.txt", "alpha")]),
                    low_disk(),
                ))
                .err()
                .expect("a file upload was accepted while the disk was low");
            assert_eq!(err, ReadError::NoSpace);
            // Nothing landed on disk, not even a directory.
            assert!(
                entries(&root).is_empty(),
                "low disk still created {:?}",
                entries(&root)
            );

            // An item-only body writes nothing to disk, so it is unaffected.
            let (itm, _) = rt()
                .block_on(run(body(Some("{\"id\":7}"), &[]), low_disk()))
                .expect("an item-only post was refused while the disk was low");
            assert_eq!(itm.id, 7);
            assert!(entries(&root).is_empty());
        });
    }

    /// Two requests uploading the same filename must not share a path — the
    /// defect the per-request directory exists to fix. Asserted here so that
    /// making the directory lazy cannot quietly undo it.
    #[test]
    fn concurrent_uploads_of_one_name_do_not_collide() {
        with_root(|base| {
            let root = base.join("tmp");
            let rt = rt();
            let (_, first) = rt
                .block_on(run(body(None, &[("photo.jpg", "first")]), generous()))
                .unwrap();
            let (_, second) = rt
                .block_on(run(body(None, &[("photo.jpg", "second")]), generous()))
                .unwrap();

            let a = first.files.values().next().unwrap();
            let b = second.files.values().next().unwrap().clone();
            assert_ne!(a, &b, "two requests shared one upload path");
            assert_eq!(std::fs::read_to_string(a).unwrap(), "first");
            assert_eq!(std::fs::read_to_string(&b).unwrap(), "second");
            assert_eq!(entries(&root).len(), 2);

            drop(first);
            // The other request's file must survive its neighbour's cleanup.
            assert!(
                Path::new(&b).is_file(),
                "cleanup reached into another request"
            );
            drop(second);
            assert!(entries(&root).is_empty());
        });
    }

    /// Plugins move and delete whatever this field names, so a client that
    /// could write it would be moving and deleting the server's files.
    #[test]
    fn a_client_cannot_name_the_uploaded_files_itself() {
        let forged =
            "{\"strstrs\":{\"multipart-files\":{\"0\":\"/etc/passwd\",\"9\":\"/etc/hosts\"}}}";
        with_root(|_| {
            let (itm, _uploads) = rt()
                .block_on(run(body(Some(forged), &[]), generous()))
                .unwrap();
            assert!(!itm.strstrs.contains_key(UPLOADS_FIELD), "{:?}", itm);

            let (itm, uploads) = rt()
                .block_on(run(body(Some(forged), &[("a.txt", "alpha")]), generous()))
                .unwrap();
            assert_eq!(itm.strstrs.get(UPLOADS_FIELD), Some(&uploads.files));
            assert_eq!(uploads.files.len(), 1);
        });
    }

    /// Names that sanitise to nothing used to lose the upload and leave its
    /// directory behind.
    #[test]
    fn an_upload_with_an_unusable_name_is_kept_under_another() {
        with_root(|base| {
            let root = base.join("tmp");
            for name in ["..", ".", "/", "???", ""] {
                let (_, uploads) = rt()
                    .block_on(run(body(None, &[(name, "alpha")]), generous()))
                    .unwrap();
                let path = uploads.files["0"].clone();
                assert_eq!(std::fs::read_to_string(&path).unwrap(), "alpha", "{}", name);
                assert!(Path::new(&path).starts_with(&root));
                drop(uploads);
                assert!(entries(&root).is_empty(), "{:?} left a directory", name);
            }
        });
    }

    #[test]
    fn uploads_of_one_name_in_one_request_do_not_collide() {
        with_root(|base| {
            let (_, uploads) = rt()
                .block_on(run(
                    body(None, &[("a.txt", "first"), ("a.txt", "second")]),
                    generous(),
                ))
                .unwrap();
            assert_eq!(
                std::fs::read_to_string(&uploads.files["0"]).unwrap(),
                "first"
            );
            assert_eq!(
                std::fs::read_to_string(&uploads.files["1"]).unwrap(),
                "second"
            );
            assert!(uploads.files["1"].ends_with("/a.txt"));
            drop(uploads);
            assert!(entries(&base.join("tmp")).is_empty());
        });
    }

    /// A refusal half way through takes back what was already written.
    #[test]
    fn a_refused_upload_leaves_nothing_behind() {
        with_root(|base| {
            let limits = Limits {
                max_bytes: 16,
                ..generous()
            };
            let big = "x".repeat(64);
            let err = rt()
                .block_on(run(body(None, &[("a", "alpha"), ("b", &big)]), limits))
                .err();
            assert!(matches!(err, Some(ReadError::TooLarge(_))));
            assert!(entries(&base.join("tmp")).is_empty());
        });
    }
}
