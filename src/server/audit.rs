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

//! Audit log: who did what, when, from where, and whether it was allowed.
//!
//! Every event is one record in the `audit_event` collection. A flavour that
//! does not declare the collection has no audit log: the store hands out
//! identifiers only in declared collections, so recording is skipped (with
//! one warning) instead of overwriting a single record forever.
//!
//! The records form a hash chain. Each carries the SHA-256 of its own fields
//! together with the hash of the record before it, so an edit to, or a
//! removal from, the middle of the log breaks the chain at that point and
//! [`verify`] says where. Retention removes the oldest records; before each
//! removal the removed record's hash becomes the chain's *anchor* (kept in
//! the settings), so what remains still verifies from a known start.
//!
//! The log never holds a secret: an edit is recorded by the names of the
//! fields it changed, never their values.
//!
//! A SIEM receives every event over an HTTPS webhook, one POST per event,
//! in order, from a cursor that only moves past an event the SIEM accepted.

use crate::server::user_control::*;
use crate::state::state::*;
use actix_identity::IdentityExt;
use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::middleware::Next;
use actix_web::{web, Error, HttpRequest, HttpResponse};
use isabelle_dm::data_model::item::Item;
use log::{error, info, warn};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// The collection the events are kept in.
pub const COLLECTION: &str = "audit_event";

/// Secret-store entry holding the SIEM webhook credential.
pub const SIEM_SECRET: &str = "global.audit_siem";

/// The field of [`SIEM_SECRET`] holding the header value.
pub const SIEM_SECRET_FIELD: &str = "value";

/// Settings keys.
pub const SET_RETENTION_DAYS: &str = "audit_retention_days";
pub const SET_ANCHOR: &str = "audit_chain_anchor";
pub const SET_SIEM_URL: &str = "audit_siem_url";
pub const SET_SIEM_FORMAT: &str = "audit_siem_format";
pub const SET_SIEM_HEADER: &str = "audit_siem_header";
/// The header value as a client sends it; moved to the secret store on write.
pub const SET_SIEM_SECRET_IN: &str = "audit_siem_secret";
pub const SET_SIEM_CURSOR: &str = "audit_siem_cursor";
pub const SET_SIEM_ERROR: &str = "audit_siem_error";
pub const SET_SIEM_ERROR_AT: &str = "audit_siem_error_at";
pub const SET_SIEM_SENT_AT: &str = "audit_siem_sent_at";

/// Kept a year unless an administrator says otherwise; 0 keeps everything.
pub const DEFAULT_RETENTION_DAYS: u64 = 365;

/// How many events one delivery round sends at most.
const SIEM_BATCH: u64 = 200;

/// How long one POST to the SIEM may take.
const SIEM_TIMEOUT: Duration = Duration::from_secs(10);

/// String fields hashed, in this order.
const STR_FIELDS: [&str; 9] = [
    "action",
    "actor_login",
    "actor_name",
    "actor_kind",
    "ip",
    "target_collection",
    "target_label",
    "outcome",
    "detail",
];

/// Number fields hashed, in this order.
const U64_FIELDS: [&str; 4] = ["at", "actor_id", "target_id", "workspace"];

/// The chain's tail, read from the store once and kept in step after that.
/// Held across the write, so two events never claim the same predecessor.
#[derive(Default)]
pub struct Chain {
    loaded: bool,
    last: String,
    warned_undeclared: bool,
}

/// Whether what was asked for happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Denied,
    Failed,
}

impl Outcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Denied => "denied",
            Outcome::Failed => "failed",
        }
    }
}

/// Who did it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Actor {
    pub id: u64,
    pub login: String,
    pub name: String,
    /// `user`, `token`, `system` or `anonymous`.
    pub kind: String,
}

impl Actor {
    /// The server itself: a timer, a plugin acting on its own.
    pub fn system() -> Self {
        Actor {
            id: 0,
            login: String::new(),
            name: "System".to_string(),
            kind: "system".to_string(),
        }
    }

    /// Someone not signed in; `login` is what they typed, if anything.
    pub fn anonymous(login: &str) -> Self {
        Actor {
            id: 0,
            login: login.to_string(),
            name: String::new(),
            kind: "anonymous".to_string(),
        }
    }

    /// A user record.
    pub fn user(u: &Item) -> Self {
        let login = u.safe_str("login", "");
        Actor {
            id: u.id,
            login: if login.is_empty() {
                u.safe_str("email", "")
            } else {
                login
            },
            name: u.safe_str("name", ""),
            kind: "user".to_string(),
        }
    }

    /// The caller of a request, if any.
    pub fn of(u: &Option<Item>) -> Self {
        match u {
            Some(u) => Actor::user(u),
            None => Actor::anonymous(""),
        }
    }
}

/// One thing that happened.
#[derive(Clone, Debug)]
pub struct Event {
    pub action: String,
    pub actor: Actor,
    pub ip: String,
    pub target_collection: String,
    pub target_id: u64,
    pub target_label: String,
    pub workspace: u64,
    pub outcome: Outcome,
    pub detail: Map<String, Value>,
}

impl Event {
    pub fn new(action: &str, actor: Actor) -> Self {
        Event {
            action: action.to_string(),
            actor,
            ip: String::new(),
            target_collection: String::new(),
            target_id: u64::MAX,
            target_label: String::new(),
            workspace: 0,
            outcome: Outcome::Ok,
            detail: Map::new(),
        }
    }

    pub fn target(mut self, collection: &str, id: u64, label: &str) -> Self {
        self.target_collection = collection.to_string();
        self.target_id = id;
        self.target_label = label.to_string();
        self
    }

    pub fn workspace(mut self, id: u64) -> Self {
        self.workspace = id;
        self
    }

    pub fn outcome(mut self, o: Outcome) -> Self {
        self.outcome = o;
        self
    }

    pub fn ip(mut self, ip: &str) -> Self {
        self.ip = ip.to_string();
        self
    }

    pub fn detail(mut self, key: &str, v: Value) -> Self {
        self.detail.insert(key.to_string(), v);
        self
    }

    /// The record this event is stored as, before the chain is attached.
    fn to_item(&self, at: u64) -> Item {
        let mut itm = Item::new();
        itm.id = u64::MAX;
        itm.set_u64("at", at);
        itm.set_str("action", &self.action);
        itm.set_u64("actor_id", self.actor.id);
        itm.set_str("actor_login", &self.actor.login);
        itm.set_str("actor_name", &self.actor.name);
        itm.set_str("actor_kind", &self.actor.kind);
        itm.set_str("ip", &self.ip);
        itm.set_str("target_collection", &self.target_collection);
        itm.set_u64(
            "target_id",
            if self.target_id == u64::MAX {
                0
            } else {
                self.target_id
            },
        );
        itm.set_str("target_label", &self.target_label);
        itm.set_u64("workspace", self.workspace);
        itm.set_str("outcome", self.outcome.as_str());
        itm.set_str(
            "detail",
            &serde_json::to_string(&Value::Object(self.detail.clone()))
                .unwrap_or_else(|_| "{}".to_string()),
        );
        itm
    }
}

fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

/// The hash a record carries: its own fields and its predecessor's hash.
/// Fields are length-prefixed, so no two different records hash alike by
/// moving text from one field into the next.
pub fn digest(prev: &str, itm: &Item) -> String {
    let mut h = Sha256::new();
    let mut put = |s: &str| {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    };
    put(prev);
    for f in U64_FIELDS {
        put(&itm.safe_u64(f, 0).to_string());
    }
    for f in STR_FIELDS {
        put(&itm.safe_str(f, ""));
    }
    hex::encode(h.finalize())
}

/// The newest stored record, read with pages every store understands.
async fn newest(srv: &crate::state::data::Data) -> Option<Item> {
    let head = srv
        .rw
        .get_items(COLLECTION, u64::MAX, u64::MAX, "id", "", 0, 0)
        .await;
    if head.total_count == 0 {
        return None;
    }
    let page = srv
        .rw
        .get_items(
            COLLECTION,
            u64::MAX,
            u64::MAX,
            "id",
            "",
            head.total_count - 1,
            1,
        )
        .await;
    page.map.into_values().next()
}

/// Record an event. Never fails the caller: an audit log that cannot be
/// written is an operator's problem, reported in the server log.
pub async fn record(srv: &crate::state::data::Data, ev: Event) {
    let itm = ev.to_item(now_ms());
    record_item(srv, itm).await;
}

/// Record an event a plugin laid out (see `isabelle_plugin_api::actor::
/// AuditEvent::to_item`). The time and the chain are the core's to set, so
/// whatever the item claims for them is replaced.
pub async fn record_item(srv: &crate::state::data::Data, mut itm: Item) {
    let mut chain = srv.audit.lock().await;
    if !srv.has_collection(COLLECTION) {
        if !chain.warned_undeclared {
            warn!(
                "audit: this deployment does not declare the {} collection; nothing is recorded",
                COLLECTION
            );
            chain.warned_undeclared = true;
        }
        return;
    }
    if !chain.loaded {
        chain.last = newest(srv)
            .await
            .map(|i| i.safe_str("hash", ""))
            .unwrap_or_default();
        if chain.last.is_empty() {
            // Nothing left of the log: start from the anchor retention left,
            // so a log emptied by retention still verifies.
            chain.last = anchor(srv).await;
        }
        chain.loaded = true;
    }

    itm.id = u64::MAX;
    if itm.safe_u64("at", 0) == 0 || itm.safe_u64("at", 0) > now_ms() {
        itm.set_u64("at", now_ms());
    }
    if itm.safe_u64("target_id", 0) == u64::MAX {
        itm.set_u64("target_id", 0);
    }
    if itm.safe_str("outcome", "").is_empty() {
        itm.set_str("outcome", Outcome::Ok.as_str());
    }
    if itm.safe_str("detail", "").is_empty() {
        itm.set_str("detail", "{}");
    }
    // Only the fields the chain covers are kept: anything else a caller put
    // on the item would be stored unprotected.
    let mut clean = Item::new();
    clean.id = u64::MAX;
    for f in U64_FIELDS {
        clean.set_u64(f, itm.safe_u64(f, 0));
    }
    for f in STR_FIELDS {
        clean.set_str(f, &itm.safe_str(f, ""));
    }
    let action = clean.safe_str("action", "");
    let hash = digest(&chain.last, &clean);
    clean.set_str("prev_hash", &chain.last);
    clean.set_str("hash", &hash);
    let id = srv.rw.set_item(COLLECTION, &clean, false).await;
    if id == u64::MAX {
        error!("audit: could not store {}", action);
        return;
    }
    chain.last = hash;
}

/// Shorthand for a request handler: the caller's address added, then
/// recorded. The actor is the event's own.
pub async fn record_req(srv: &crate::state::data::Data, req: &HttpRequest, ev: Event) {
    let ev = if ev.ip.is_empty() {
        let ip = client_ip(srv, req);
        ev.ip(&ip)
    } else {
        ev
    };
    record(srv, ev).await;
}

/// The caller's address, past the proxies the perimeter trusts.
pub fn client_ip(srv: &crate::state::data::Data, req: &HttpRequest) -> String {
    let forwarded: Vec<&str> = req
        .headers()
        .get_all("x-forwarded-for")
        .filter_map(|v| v.to_str().ok())
        .collect();
    let perimeter = srv.route_cache.lock().perimeter.clone();
    perimeter
        .client(req.peer_addr().map(|a| a.ip()), &forwarded)
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

/// The names of the fields an edit changed, never their values. Fields
/// that only exist on one side count as changed.
pub fn changed_fields(old: Option<&Item>, new: &Item) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let empty = Item::new();
    let old = old.unwrap_or(&empty);
    macro_rules! cmp {
        ($f:ident) => {
            for (k, v) in &new.$f {
                if old.$f.get(k) != Some(v) {
                    out.push(k.clone());
                }
            }
        };
    }
    cmp!(strs);
    cmp!(bools);
    cmp!(u64s);
    cmp!(strstrs);
    cmp!(ids);
    cmp!(strids);
    out.sort();
    out.dedup();
    out
}

/// A readable name for a record: its name, title, login or e-mail.
pub fn label_of(itm: &Item) -> String {
    for f in ["name", "title", "login", "email", "version"] {
        let v = itm.safe_str(f, "");
        if !v.is_empty() {
            return v;
        }
    }
    String::new()
}

/// The hash the remaining log starts from.
async fn anchor(srv: &crate::state::data::Data) -> String {
    srv.rw.get_settings().await.safe_str(SET_ANCHOR, "")
}

/// What a chain check found.
#[derive(Debug, Default, PartialEq, serde::Serialize)]
pub struct Verdict {
    pub ok: bool,
    pub checked: u64,
    /// The first record that does not follow from the one before it.
    pub broken_at: Option<u64>,
    pub reason: String,
}

/// Check records given oldest first against `anchor`.
pub fn verify_items<'a>(anchor: &str, items: impl IntoIterator<Item = &'a Item>) -> Verdict {
    let mut prev = anchor.to_string();
    let mut checked = 0;
    for itm in items {
        let claimed_prev = itm.safe_str("prev_hash", "");
        if claimed_prev != prev {
            return Verdict {
                ok: false,
                checked,
                broken_at: Some(itm.id),
                reason: "a record before this one is missing or was changed".to_string(),
            };
        }
        let hash = itm.safe_str("hash", "");
        if digest(&prev, itm) != hash {
            return Verdict {
                ok: false,
                checked,
                broken_at: Some(itm.id),
                reason: "this record was changed after it was written".to_string(),
            };
        }
        prev = hash;
        checked += 1;
    }
    Verdict {
        ok: true,
        checked,
        broken_at: None,
        reason: String::new(),
    }
}

/// Check the whole stored log.
pub async fn verify(srv: &crate::state::data::Data) -> Verdict {
    // The chain lock keeps a write from landing between the pages.
    let _chain = srv.audit.lock().await;
    let start = anchor(srv).await;
    let mut all: Vec<Item> = Vec::new();
    let page = 1000;
    let mut skip = 0;
    loop {
        let lr = srv
            .rw
            .get_items(COLLECTION, u64::MAX, u64::MAX, "id", "", skip, page)
            .await;
        let n = lr.map.len() as u64;
        let mut items: Vec<Item> = lr.map.into_values().collect();
        items.sort_by_key(|i| i.id);
        all.extend(items);
        if n < page {
            break;
        }
        skip += n;
    }
    all.sort_by_key(|i| i.id);
    verify_items(&start, all.iter())
}

/// Remove what is older than the retention period, oldest first, moving the
/// anchor forward before each removal.
pub async fn prune(srv: &crate::state::data::Data) {
    if !srv.has_collection(COLLECTION) {
        return;
    }
    let days = srv
        .rw
        .get_settings()
        .await
        .safe_u64(SET_RETENTION_DAYS, DEFAULT_RETENTION_DAYS);
    if days == 0 {
        return;
    }
    let cutoff = now_ms().saturating_sub(days * 86_400_000);
    let _chain = srv.audit.lock().await;
    loop {
        let lr = srv
            .rw
            .get_items(COLLECTION, u64::MAX, u64::MAX, "id", "", 0, 100)
            .await;
        let mut items: Vec<Item> = lr.map.into_values().collect();
        items.sort_by_key(|i| i.id);
        let old: Vec<&Item> = items
            .iter()
            .take_while(|i| i.safe_u64("at", u64::MAX) < cutoff)
            .collect();
        if old.is_empty() {
            return;
        }
        for itm in old {
            let mut settings = srv.rw.get_settings().await;
            settings.set_str(SET_ANCHOR, &itm.safe_str("hash", ""));
            if !srv.rw.set_settings(settings).await {
                error!("audit: could not move the chain anchor; retention stops here");
                return;
            }
            srv.rw.del_item(COLLECTION, itm.id).await;
        }
        info!("audit: removed events older than {} days", days);
    }
}

/// An event as JSON, for the list, the export and the SIEM.
pub fn to_json(itm: &Item) -> Value {
    let detail: Value =
        serde_json::from_str(&itm.safe_str("detail", "{}")).unwrap_or_else(|_| json!({}));
    let at = itm.safe_u64("at", 0);
    let time = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(at as i64)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_default();
    let target_id = itm.safe_u64("target_id", 0);
    json!({
        "id": itm.id,
        "at": at,
        "time": time,
        "action": itm.safe_str("action", ""),
        "actor": {
            "id": itm.safe_u64("actor_id", 0),
            "login": itm.safe_str("actor_login", ""),
            "name": itm.safe_str("actor_name", ""),
            "kind": itm.safe_str("actor_kind", ""),
        },
        "ip": itm.safe_str("ip", ""),
        "target": {
            "collection": itm.safe_str("target_collection", ""),
            "id": target_id,
            "label": itm.safe_str("target_label", ""),
        },
        "workspace": itm.safe_u64("workspace", 0),
        "outcome": itm.safe_str("outcome", ""),
        "detail": detail,
        "prev_hash": itm.safe_str("prev_hash", ""),
        "hash": itm.safe_str("hash", ""),
    })
}

/// Escape a CSV cell.
fn csv_cell(s: &str) -> String {
    // A cell a spreadsheet would read as a formula is defused with a quote.
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{}", s)
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Events as CSV, one row each.
pub fn to_csv(items: &[Item]) -> String {
    let mut out = String::from(
        "id,time,action,actor_login,actor_name,actor_kind,ip,target_collection,target_id,target_label,workspace,outcome,detail,hash\n",
    );
    for itm in items {
        let j = to_json(itm);
        let cells = [
            itm.id.to_string(),
            j["time"].as_str().unwrap_or("").to_string(),
            itm.safe_str("action", ""),
            itm.safe_str("actor_login", ""),
            itm.safe_str("actor_name", ""),
            itm.safe_str("actor_kind", ""),
            itm.safe_str("ip", ""),
            itm.safe_str("target_collection", ""),
            itm.safe_u64("target_id", 0).to_string(),
            itm.safe_str("target_label", ""),
            itm.safe_u64("workspace", 0).to_string(),
            itm.safe_str("outcome", ""),
            itm.safe_str("detail", ""),
            itm.safe_str("hash", ""),
        ];
        let row: Vec<String> = cells.iter().map(|c| csv_cell(c)).collect();
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

/// The query the list and the export take.
#[derive(Debug, Default, serde::Deserialize)]
pub struct Query {
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub collection: String,
    #[serde(default)]
    pub workspace: u64,
    #[serde(default)]
    pub outcome: String,
    /// Milliseconds since the epoch, inclusive.
    #[serde(default)]
    pub from: u64,
    /// Milliseconds since the epoch, exclusive; 0 is "now".
    #[serde(default)]
    pub to: u64,
    #[serde(default)]
    pub skip: u64,
    #[serde(default)]
    pub limit: u64,
    #[serde(default)]
    pub format: String,
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The store filter for a query. `action` matches a prefix (`item.` is every
/// item event), `actor` any part of the login or name.
pub fn filter_of(q: &Query) -> String {
    let mut and: Vec<Value> = Vec::new();
    if !q.action.trim().is_empty() {
        and.push(json!({"strs.action": {"$regex": format!("^{}", regex_escape(q.action.trim()))}}));
    }
    if !q.actor.trim().is_empty() {
        let re = regex_escape(q.actor.trim());
        and.push(json!({"$or": [
            {"strs.actor_login": {"$regex": re, "$options": "i"}},
            {"strs.actor_name": {"$regex": re, "$options": "i"}},
        ]}));
    }
    if !q.collection.trim().is_empty() {
        and.push(json!({"strs.target_collection": q.collection.trim()}));
    }
    if q.workspace != 0 {
        and.push(json!({"u64s.workspace": q.workspace}));
    }
    if !q.outcome.trim().is_empty() {
        and.push(json!({"strs.outcome": q.outcome.trim()}));
    }
    if q.from != 0 {
        and.push(json!({"u64s.at": {"$gte": q.from}}));
    }
    if q.to != 0 {
        and.push(json!({"u64s.at": {"$lt": q.to}}));
    }
    match and.len() {
        0 => String::new(),
        1 => and.remove(0).to_string(),
        _ => json!({ "$and": and }).to_string(),
    }
}

/// Whether a stored event passes `q`; the stores that cannot filter rely on
/// this, and it keeps the two readings in agreement.
pub fn passes(itm: &Item, q: &Query) -> bool {
    let a = q.action.trim();
    if !a.is_empty() && !itm.safe_str("action", "").starts_with(a) {
        return false;
    }
    let who = q.actor.trim().to_lowercase();
    if !who.is_empty()
        && !itm
            .safe_str("actor_login", "")
            .to_lowercase()
            .contains(&who)
        && !itm.safe_str("actor_name", "").to_lowercase().contains(&who)
    {
        return false;
    }
    let c = q.collection.trim();
    if !c.is_empty() && itm.safe_str("target_collection", "") != c {
        return false;
    }
    if q.workspace != 0 && itm.safe_u64("workspace", 0) != q.workspace {
        return false;
    }
    let o = q.outcome.trim();
    if !o.is_empty() && itm.safe_str("outcome", "") != o {
        return false;
    }
    let at = itm.safe_u64("at", 0);
    if q.from != 0 && at < q.from {
        return false;
    }
    if q.to != 0 && at >= q.to {
        return false;
    }
    true
}

/// Newest first, a page of what passes `q`, and how many pass in all.
async fn select(srv: &crate::state::data::Data, q: &Query, max: u64) -> (u64, Vec<Item>) {
    let limit = if q.limit == 0 { 50 } else { q.limit.min(max) };
    let lr = srv
        .rw
        .get_items(
            COLLECTION,
            u64::MAX,
            u64::MAX,
            "-id",
            &filter_of(q),
            q.skip,
            limit,
        )
        .await;
    let total = lr.total_count;
    let mut items: Vec<Item> = lr.map.into_values().filter(|i| passes(i, q)).collect();
    items.sort_by(|a, b| b.id.cmp(&a.id));
    (total, items)
}

async fn admin(
    srv: &crate::state::data::Data,
    user: &Option<actix_identity::Identity>,
) -> Option<Item> {
    let user = user.as_ref()?;
    let usr = get_user(srv, principal(user)).await;
    if check_role(srv, &usr, "admin").await {
        usr
    } else {
        None
    }
}

/// `GET /audit/list`.
pub async fn audit_list(
    user: Option<actix_identity::Identity>,
    data: web::Data<State>,
    req: HttpRequest,
) -> HttpResponse {
    let srv = &data.server;
    if admin(srv, &user).await.is_none() {
        return HttpResponse::Forbidden().into();
    }
    let q = match serde_qs::from_str::<Query>(req.query_string()) {
        Ok(q) => q,
        Err(_) => return HttpResponse::BadRequest().into(),
    };
    HttpResponse::Ok().json(list_json(srv, &q).await)
}

/// What `/audit/list` answers, for the route and for plugins.
pub async fn list_json(srv: &crate::state::data::Data, q: &Query) -> Value {
    if !srv.has_collection(COLLECTION) {
        return json!({"declared": false, "total": 0, "events": []});
    }
    let (total, items) = select(srv, q, 500).await;
    let events: Vec<Value> = items.iter().map(to_json).collect();
    json!({
        "declared": true,
        "total": total,
        "events": events,
    })
}

/// `GET /audit/export?format=csv|json`. The export itself is recorded.
pub async fn audit_export(
    user: Option<actix_identity::Identity>,
    data: web::Data<State>,
    req: HttpRequest,
) -> HttpResponse {
    let srv = &data.server;
    let usr = match admin(srv, &user).await {
        Some(u) => Some(u),
        None => return HttpResponse::Forbidden().into(),
    };
    let mut q = match serde_qs::from_str::<Query>(req.query_string()) {
        Ok(q) => q,
        Err(_) => return HttpResponse::BadRequest().into(),
    };
    if q.limit == 0 {
        q.limit = 100_000;
    }
    let (_, items) = select(srv, &q, 100_000).await;
    record_req(
        srv,
        &req,
        Event::new("audit.export", Actor::of(&usr))
            .detail("format", json!(q.format))
            .detail("count", json!(items.len())),
    )
    .await;
    if q.format == "csv" {
        HttpResponse::Ok()
            .content_type("text/csv; charset=utf-8")
            .insert_header((
                "Content-Disposition",
                "attachment; filename=\"audit-log.csv\"",
            ))
            .body(to_csv(&items))
    } else {
        let events: Vec<Value> = items.iter().map(to_json).collect();
        HttpResponse::Ok()
            .insert_header((
                "Content-Disposition",
                "attachment; filename=\"audit-log.json\"",
            ))
            .json(events)
    }
}

/// `POST /audit/verify`.
pub async fn audit_verify(
    user: Option<actix_identity::Identity>,
    data: web::Data<State>,
) -> HttpResponse {
    let srv = &data.server;
    if admin(srv, &user).await.is_none() {
        return HttpResponse::Forbidden().into();
    }
    let v = verify(srv).await;
    HttpResponse::Ok().json(v)
}

/// `GET /audit/status`: what the settings page shows.
pub async fn audit_status(
    user: Option<actix_identity::Identity>,
    data: web::Data<State>,
) -> HttpResponse {
    let srv = &data.server;
    if admin(srv, &user).await.is_none() {
        return HttpResponse::Forbidden().into();
    }
    let s = srv.rw.get_settings().await;
    let count = if srv.has_collection(COLLECTION) {
        srv.rw
            .get_items(COLLECTION, u64::MAX, u64::MAX, "id", "", 0, 0)
            .await
            .total_count
    } else {
        0
    };
    let newest_id = newest(srv).await.map(|i| i.id).unwrap_or(0);
    let cursor = s.safe_u64(SET_SIEM_CURSOR, 0);
    HttpResponse::Ok().json(json!({
        "declared": srv.has_collection(COLLECTION),
        "count": count,
        "retention_days": s.safe_u64(SET_RETENTION_DAYS, DEFAULT_RETENTION_DAYS),
        "siem": {
            "url": s.safe_str(SET_SIEM_URL, ""),
            "format": siem_format(&s),
            "header": siem_header(&s),
            "has_secret": siem_secret(srv).is_some(),
            "cursor": cursor,
            "pending": newest_id.saturating_sub(cursor),
            "error": s.safe_str(SET_SIEM_ERROR, ""),
            "error_at": s.safe_u64(SET_SIEM_ERROR_AT, 0),
            "sent_at": s.safe_u64(SET_SIEM_SENT_AT, 0),
        },
    }))
}

/// `POST /audit/siem_test`: send one event now and say what the SIEM said.
pub async fn audit_siem_test(
    user: Option<actix_identity::Identity>,
    data: web::Data<State>,
    req: HttpRequest,
) -> HttpResponse {
    let srv = &data.server;
    let usr = match admin(srv, &user).await {
        Some(u) => Some(u),
        None => return HttpResponse::Forbidden().into(),
    };
    let s = srv.rw.get_settings().await;
    let url = s.safe_str(SET_SIEM_URL, "");
    if url.is_empty() {
        return HttpResponse::Ok()
            .json(json!({"succeeded": false, "error": "No SIEM address is set"}));
    }
    let mut test = Event::new("audit.siem_test", Actor::of(&usr)).ip(&client_ip(srv, &req));
    test.detail.insert("note".to_string(), json!("Test event"));
    let mut itm = test.to_item(now_ms());
    itm.id = 0;
    let res = post_event(srv, &s, &itm).await;
    record_req(
        srv,
        &req,
        Event::new("audit.siem_test", Actor::of(&usr)).outcome(if res.is_ok() {
            Outcome::Ok
        } else {
            Outcome::Failed
        }),
    )
    .await;
    match res {
        Ok(()) => HttpResponse::Ok().json(json!({"succeeded": true, "error": ""})),
        Err(e) => HttpResponse::Ok().json(json!({"succeeded": false, "error": e})),
    }
}

fn siem_format(s: &Item) -> String {
    match s.safe_str(SET_SIEM_FORMAT, "").as_str() {
        "splunk_hec" => "splunk_hec".to_string(),
        _ => "json".to_string(),
    }
}

fn siem_header(s: &Item) -> String {
    let h = s.safe_str(SET_SIEM_HEADER, "");
    if h.trim().is_empty() {
        "Authorization".to_string()
    } else {
        h.trim().to_string()
    }
}

fn siem_secret(srv: &crate::state::data::Data) -> Option<String> {
    let secrets = srv.secrets.lock();
    let store = secrets.as_ref()?;
    let v = store
        .get_by_name(SIEM_SECRET)?
        .safe_str(SIEM_SECRET_FIELD, "");
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// The body one event is sent as.
pub fn siem_body(format: &str, source: &str, itm: &Item) -> Value {
    let ev = to_json(itm);
    if format == "splunk_hec" {
        json!({
            "time": itm.safe_u64("at", 0) as f64 / 1000.0,
            "source": source,
            "sourcetype": "isabelle:audit",
            "event": ev,
        })
    } else {
        let mut ev = ev;
        ev["source"] = json!(source);
        ev
    }
}

async fn post_event(srv: &crate::state::data::Data, s: &Item, itm: &Item) -> Result<(), String> {
    let url = s.safe_str(SET_SIEM_URL, "");
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("The SIEM address must start with https://".to_string());
    }
    let client = reqwest::Client::builder()
        .timeout(SIEM_TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    let source = srv.public_url.lock().clone();
    let mut rq = client
        .post(&url)
        .json(&siem_body(&siem_format(s), &source, itm));
    if let Some(secret) = siem_secret(srv) {
        rq = rq.header(siem_header(s), secret);
    }
    match rq.send().await {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("The SIEM answered {}", r.status())),
        Err(e) => Err(format!("Could not reach the SIEM: {}", e)),
    }
}

/// One delivery round: send what the SIEM has not had, in order, stopping
/// at the first refusal so nothing is skipped.
pub async fn deliver(srv: &crate::state::data::Data) {
    if !srv.has_collection(COLLECTION) {
        return;
    }
    let s = srv.rw.get_settings().await;
    if s.safe_str(SET_SIEM_URL, "").is_empty() {
        return;
    }
    let cursor = s.safe_u64(SET_SIEM_CURSOR, 0);
    let lr = srv
        .rw
        .get_items(
            COLLECTION,
            cursor.saturating_add(1),
            u64::MAX,
            "id",
            "",
            0,
            SIEM_BATCH,
        )
        .await;
    let mut items: Vec<Item> = lr.map.into_values().filter(|i| i.id > cursor).collect();
    if items.is_empty() {
        return;
    }
    items.sort_by_key(|i| i.id);
    let mut sent = cursor;
    let mut failure: Option<String> = None;
    for itm in &items {
        match post_event(srv, &s, itm).await {
            Ok(()) => sent = itm.id,
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
    }
    let mut settings = srv.rw.get_settings().await;
    if sent != cursor {
        settings.set_u64(SET_SIEM_CURSOR, sent);
        settings.set_u64(SET_SIEM_SENT_AT, now_ms());
    }
    match failure {
        Some(e) => {
            warn!("audit: SIEM delivery stopped at event {}: {}", sent + 1, e);
            settings.set_str(SET_SIEM_ERROR, &e);
            settings.set_u64(SET_SIEM_ERROR_AT, now_ms());
        }
        None => {
            settings.set_str(SET_SIEM_ERROR, "");
        }
    }
    srv.rw.set_settings(settings).await;
}

/// The background work: delivery every ten seconds (backing off while the
/// SIEM refuses), retention once an hour.
pub async fn run(data: web::Data<State>) {
    let mut backoff = 1u64;
    let mut last_prune = 0u64;
    loop {
        let srv = &data.server;
        // A settings change ends the wait, and the back-off with it.
        if tokio::time::timeout(Duration::from_secs(10 * backoff), srv.audit_wake.notified())
            .await
            .is_ok()
        {
            backoff = 1;
        }
        deliver(srv).await;
        let failing = !srv
            .rw
            .get_settings()
            .await
            .safe_str(SET_SIEM_ERROR, "")
            .is_empty();
        backoff = if failing { (backoff * 2).min(30) } else { 1 };
        let now = now_ms();
        if now.saturating_sub(last_prune) >= 3_600_000 {
            prune(srv).await;
            last_prune = now;
        }
    }
}

/// The core's own sensitive writes, by path, and the action each is
/// recorded as. Their handlers answer a failure with 200 and
/// `succeeded:false`, so the reply is read to tell the outcome.
pub fn sensitive_action(method: &str, path: &str) -> Option<&'static str> {
    if method != "POST" {
        return None;
    }
    Some(match path {
        "/register" => "user.register",
        "/system/auth" | "/auth/config" => "auth.config_save",
        "/system/auth/forget" | "/auth/config/forget" => "auth.config_forget",
        "/system/update" => "system.update",
        "/system/mail" => "mail.config_save",
        "/system/mail/forget" => "mail.config_forget",
        "/secret/edit" => "secret.edit",
        "/secret/del" => "secret.delete",
        "/secret/get" => "secret.read",
        "/api_token/issue" => "token.issue",
        "/api_token/revoke" => "token.revoke",
        "/api_token/revoke_all" => "token.revoke_all",
        _ => return None,
    })
}

/// What a reply says about itself: whether it worked, and the id it names.
pub fn reply_outcome(status: u16, body: &[u8]) -> (Outcome, u64) {
    if status == 403 || status == 401 {
        return (Outcome::Denied, 0);
    }
    if !(200..300).contains(&status) {
        return (Outcome::Failed, 0);
    }
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let ok = v.get("succeeded").and_then(|b| b.as_bool()).unwrap_or(true);
    let id = v
        .pointer("/data/id")
        .and_then(|i| {
            i.as_u64()
                .or_else(|| i.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0);
    (if ok { Outcome::Ok } else { Outcome::Failed }, id)
}

/// Middleware.
///
/// - A signed-in caller refused anywhere is recorded, with what they asked
///   for. Anonymous refusals are the login page's business and would only
///   flood the log.
/// - The core's sensitive writes ([`sensitive_action`]) are recorded with
///   their outcome, read from the reply.
pub async fn record_denials(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<actix_web::body::BoxBody>, Error> {
    let principal = req.get_identity().ok().and_then(|i| i.id().ok());
    let method = req.method().to_string();
    let path = req.path().to_string();
    let data = req.app_data::<web::Data<State>>().cloned();
    // No clone of the request may live across `next.call`: the router
    // takes the request mutably, and a second handle makes every request
    // panic. The response carries the request back.
    let res = next.call(req).await?.map_into_boxed_body();
    let Some(data) = data else {
        return Ok(res);
    };
    let srv = &data.server;
    let status = res.status().as_u16();

    if let Some(action) = sensitive_action(&method, &path) {
        let (http_req, resp) = res.into_parts();
        let (resp_head, body) = resp.into_parts();
        let body_bytes = actix_web::body::to_bytes(body).await.unwrap_or_default();
        let usr = match &principal {
            Some(p) => get_user(srv, p.clone()).await,
            None => None,
        };
        let (outcome, id) = reply_outcome(status, &body_bytes);
        let collection = match action.split('.').next() {
            Some("token") => "api_token",
            Some("secret") => "secret",
            Some("user") => "user",
            _ => "",
        };
        record_req(
            srv,
            &http_req,
            Event::new(action, Actor::of(&usr))
                .outcome(outcome)
                .target(collection, if id == 0 { u64::MAX } else { id }, "")
                .detail("path", json!(path)),
        )
        .await;
        let resp = resp_head.set_body(actix_web::body::BoxBody::new(body_bytes));
        let res = ServiceResponse::new(http_req, resp);
        return Ok(res);
    }

    if status == 403 {
        if let Some(p) = principal {
            let usr = get_user(srv, p).await;
            if usr.is_some() {
                record_req(
                    srv,
                    res.request(),
                    Event::new("access.denied", Actor::of(&usr))
                        .outcome(Outcome::Denied)
                        .detail("method", json!(method))
                        .detail("path", json!(path)),
                )
                .await;
            }
        }
    }
    Ok(res)
}

/// The settings keys the audit log owns. `/setting/edit` never changes them:
/// the administrator's choices go through `/audit/settings`, and the rest is
/// the server's own delivery and retention state.
const OWNED: [&str; 10] = [
    SET_RETENTION_DAYS,
    SET_ANCHOR,
    SET_SIEM_URL,
    SET_SIEM_FORMAT,
    SET_SIEM_HEADER,
    SET_SIEM_SECRET_IN,
    SET_SIEM_CURSOR,
    SET_SIEM_ERROR,
    SET_SIEM_ERROR_AT,
    SET_SIEM_SENT_AT,
];

/// Whether `key` is one of the audit log's own settings.
pub fn owned_key(key: &str) -> bool {
    OWNED.contains(&key)
}

/// Replace whatever `sent` carries for the audit log's own keys with what
/// `stored` holds.
pub fn keep_owned(stored: &Item, sent: &mut Item) {
    for k in OWNED {
        sent.strs.remove(k);
        sent.u64s.remove(k);
        if let Some(v) = stored.strs.get(k) {
            sent.strs.insert(k.to_string(), v.clone());
        }
        if let Some(v) = stored.u64s.get(k) {
            sent.u64s.insert(k.to_string(), *v);
        }
    }
}

/// A header name a request can carry: letters, digits, `-` and `_`.
fn header_name_ok(h: &str) -> bool {
    !h.is_empty()
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Apply what an administrator sent to `/audit/settings` to the settings:
/// only the keys `sent` carries change. A new SIEM address starts delivery at
/// the newest event, `newest_id`: a destination gets what happens from then
/// on, and what happened before is in the download.
///
/// Returns the keys that changed.
pub fn apply_settings(s: &mut Item, sent: &Item, newest_id: u64) -> Result<Vec<String>, String> {
    let mut changed: Vec<String> = Vec::new();
    if let Some(days) = sent.u64s.get(SET_RETENTION_DAYS) {
        if s.u64s.get(SET_RETENTION_DAYS) != Some(days) {
            s.set_u64(SET_RETENTION_DAYS, *days);
            changed.push(SET_RETENTION_DAYS.to_string());
        }
    }
    if let Some(format) = sent.strs.get(SET_SIEM_FORMAT) {
        let format = format.trim();
        if format != "json" && format != "splunk_hec" {
            return Err("The SIEM format is json or splunk_hec".to_string());
        }
        if s.safe_str(SET_SIEM_FORMAT, "") != format {
            s.set_str(SET_SIEM_FORMAT, format);
            changed.push(SET_SIEM_FORMAT.to_string());
        }
    }
    if let Some(header) = sent.strs.get(SET_SIEM_HEADER) {
        let header = header.trim();
        if !header.is_empty() && !header_name_ok(header) {
            return Err("The header name has letters, digits, - and _ only".to_string());
        }
        if s.safe_str(SET_SIEM_HEADER, "") != header {
            s.set_str(SET_SIEM_HEADER, header);
            changed.push(SET_SIEM_HEADER.to_string());
        }
    }
    if let Some(url) = sent.strs.get(SET_SIEM_URL) {
        let url = url.trim();
        if !url.is_empty() && !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err("The SIEM address starts with https://".to_string());
        }
        if s.safe_str(SET_SIEM_URL, "") != url {
            s.set_str(SET_SIEM_URL, url);
            s.set_u64(SET_SIEM_CURSOR, newest_id);
            s.strs.remove(SET_SIEM_ERROR);
            s.u64s.remove(SET_SIEM_ERROR_AT);
            changed.push(SET_SIEM_URL.to_string());
        }
    }
    Ok(changed)
}

/// `POST /audit/settings`: how long the log is kept and where it is sent.
/// Only the fields sent change; an empty credential keeps the stored one.
pub async fn audit_settings(
    user: Option<actix_identity::Identity>,
    data: web::Data<State>,
    req: HttpRequest,
    mut payload: crate::util::multipart::FormBody,
) -> HttpResponse {
    use crate::util::multipart::{read_fields, Limits};
    let srv = &data.server;
    let usr = match admin(srv, &user).await {
        Some(u) => Some(u),
        None => return HttpResponse::Forbidden().into(),
    };
    let fields = match read_fields(&mut payload, Limits::from_data(srv)).await {
        Ok(f) => f,
        Err(e) => return HttpResponse::build(e.status()).into(),
    };
    let sent: Item = fields
        .get("item")
        .and_then(|b| serde_json::from_slice(b).ok())
        .unwrap_or_else(Item::new);
    let refuse = |e: &str| HttpResponse::Ok().json(json!({"succeeded": false, "error": e}));
    let newest_id = newest(srv).await.map(|i| i.id).unwrap_or(0);
    let mut s = srv.rw.get_settings().await;
    let mut changed = match apply_settings(&mut s, &sent, newest_id) {
        Ok(c) => c,
        Err(e) => return refuse(&e),
    };
    let secret = sent.safe_str(SET_SIEM_SECRET_IN, "").trim().to_string();
    if !secret.is_empty() {
        let mut guard = srv.secrets.lock();
        let Some(store) = guard.as_mut() else {
            return refuse("This server cannot keep credentials");
        };
        let mut carrier = Item::new();
        carrier.set_str(SET_SIEM_SECRET_IN, &secret);
        if let Err(e) = adopt_secret(&mut carrier, store) {
            error!("Audit: could not store the SIEM credential: {}", e);
            return refuse("Could not store the credential");
        }
        changed.push(SET_SIEM_SECRET_IN.to_string());
    }
    if !srv.rw.set_settings(s).await {
        return refuse("Could not store the settings");
    }
    record_req(
        srv,
        &req,
        Event::new("audit.settings", Actor::of(&usr)).detail("keys", json!(changed)),
    )
    .await;
    srv.audit_wake.notify_one();
    HttpResponse::Ok().json(json!({"succeeded": true, "error": ""}))
}

/// Settings fields a client may send that hold the SIEM credential: moved to
/// the secret store by [`adopt_secret`], never kept in the settings.
pub fn adopt_secret(
    settings: &mut Item,
    store: &mut crate::state::secrets::SecretStore,
) -> std::io::Result<()> {
    let v = settings.safe_str(SET_SIEM_SECRET_IN, "").trim().to_string();
    if !v.is_empty() {
        let existing = store.get_by_name(SIEM_SECRET);
        let mut itm = existing.clone().unwrap_or_else(Item::new);
        if existing.is_none() {
            itm.id = u64::MAX;
            itm.set_str("name", SIEM_SECRET);
        }
        itm.set_str(SIEM_SECRET_FIELD, &v);
        store.set(&itm, false)?;
    }
    settings.strs.remove(SET_SIEM_SECRET_IN);
    Ok(())
}

/// The settings an edit changed, by key. Secret fields are named, never
/// shown.
pub fn settings_keys(sent: &Item) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    keys.extend(sent.strs.keys().cloned());
    keys.extend(sent.bools.keys().cloned());
    keys.extend(sent.u64s.keys().cloned());
    keys.extend(sent.ids.keys().cloned());
    keys.extend(sent.strstrs.keys().cloned());
    keys.sort();
    keys.dedup();
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_of(events: &[Event]) -> Vec<Item> {
        let mut prev = String::new();
        let mut out = Vec::new();
        for (i, ev) in events.iter().enumerate() {
            let mut itm = ev.to_item(1_000 + i as u64);
            itm.id = i as u64 + 1;
            let h = digest(&prev, &itm);
            itm.set_str("prev_hash", &prev);
            itm.set_str("hash", &h);
            prev = h;
            out.push(itm);
        }
        out
    }

    fn sample() -> Vec<Item> {
        chain_of(&[
            Event::new("auth.login", Actor::anonymous("alice")),
            Event::new("item.edit", Actor::system())
                .target("workspace", 3, "Alpha")
                .detail("fields", json!(["name"])),
            Event::new("vuln.triage", Actor::system()).workspace(3),
        ])
    }

    #[test]
    fn an_untouched_chain_verifies() {
        let items = sample();
        let v = verify_items("", items.iter());
        assert!(v.ok);
        assert_eq!(v.checked, 3);
    }

    #[test]
    fn an_edited_record_breaks_the_chain_there() {
        let mut items = sample();
        items[1].set_str("actor_login", "mallory");
        let v = verify_items("", items.iter());
        assert!(!v.ok);
        assert_eq!(v.broken_at, Some(2));
        assert_eq!(v.checked, 1);
    }

    #[test]
    fn a_removed_record_breaks_the_chain_after_it() {
        let mut items = sample();
        items.remove(1);
        let v = verify_items("", items.iter());
        assert_eq!(v.broken_at, Some(3));
    }

    #[test]
    fn retention_leaves_a_chain_that_verifies_from_its_anchor() {
        let items = sample();
        let anchor = items[0].safe_str("hash", "");
        let v = verify_items(&anchor, items[1..].iter());
        assert!(v.ok);
        // Without the anchor the same records do not verify.
        assert!(!verify_items("", items[1..].iter()).ok);
    }

    #[test]
    fn moving_text_between_fields_changes_the_hash() {
        let mut a = Event::new("ab", Actor::system()).to_item(1);
        a.set_str("actor_login", "c");
        let mut b = Event::new("a", Actor::system()).to_item(1);
        b.set_str("actor_login", "bc");
        assert_ne!(digest("", &a), digest("", &b));
    }

    #[test]
    fn an_edit_is_recorded_by_field_names_only() {
        let mut old = Item::new();
        old.set_str("name", "x");
        old.set_str("password", "old");
        let mut new = Item::new();
        new.set_str("name", "x");
        new.set_str("password", "new");
        new.set_bool("role_is_admin", true);
        assert_eq!(
            changed_fields(Some(&old), &new),
            vec!["password".to_string(), "role_is_admin".to_string()]
        );
    }

    #[test]
    fn csv_defuses_formulas_and_quotes() {
        assert_eq!(csv_cell("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

    #[test]
    fn the_filter_and_the_check_agree() {
        let items = sample();
        let q = Query {
            action: "item.".to_string(),
            ..Default::default()
        };
        let kept: Vec<&Item> = items.iter().filter(|i| passes(i, &q)).collect();
        assert_eq!(kept.len(), 1);
        assert!(filter_of(&q).contains("^item\\\\."));
        let q = Query {
            actor: "ALI".to_string(),
            ..Default::default()
        };
        assert_eq!(items.iter().filter(|i| passes(i, &q)).count(), 1);
        assert_eq!(filter_of(&Query::default()), "");
    }

    #[test]
    fn a_reply_says_whether_it_worked() {
        assert_eq!(
            reply_outcome(200, br#"{"succeeded":true,"data":{"id":"12"}}"#),
            (Outcome::Ok, 12)
        );
        assert_eq!(
            reply_outcome(200, br#"{"succeeded":false,"error":"no"}"#),
            (Outcome::Failed, 0)
        );
        assert_eq!(reply_outcome(403, b""), (Outcome::Denied, 0));
        assert_eq!(reply_outcome(500, b"{}"), (Outcome::Failed, 0));
        assert_eq!(
            reply_outcome(200, br#"{"succeeded":true,"data":{"id":5}}"#),
            (Outcome::Ok, 5)
        );
    }

    #[test]
    fn only_the_sensitive_writes_are_read() {
        assert_eq!(sensitive_action("POST", "/secret/get"), Some("secret.read"));
        assert_eq!(
            sensitive_action("POST", "/api_token/issue"),
            Some("token.issue")
        );
        assert_eq!(sensitive_action("GET", "/system/auth"), None);
        assert_eq!(sensitive_action("POST", "/itm/edit"), None);
    }

    fn data_with(collections: &[&str]) -> crate::state::data::Data {
        let mut data = crate::state::data::Data::new();
        data.rw = Box::new(crate::state::store_memory::StoreMemory::with_collections(
            collections,
        ));
        data
    }

    #[actix_web::test]
    async fn recorded_events_chain_and_verify() {
        let data = data_with(&[COLLECTION]);
        record(&data, Event::new("auth.login", Actor::anonymous("a"))).await;
        record(&data, Event::new("item.edit", Actor::system())).await;
        record(&data, Event::new("auth.logout", Actor::system())).await;
        let v = verify(&data).await;
        assert!(v.ok, "{:?}", v);
        assert_eq!(v.checked, 3);
    }

    #[actix_web::test]
    async fn a_restart_continues_the_chain() {
        let mut data = data_with(&[COLLECTION]);
        record(&data, Event::new("a", Actor::system())).await;
        // A new process: the tail is read back from the store.
        data.audit = tokio::sync::Mutex::new(Chain::default());
        record(&data, Event::new("b", Actor::system())).await;
        assert!(verify(&data).await.ok);
    }

    #[actix_web::test]
    async fn nothing_is_recorded_where_the_collection_is_undeclared() {
        let data = data_with(&["user"]);
        record(&data, Event::new("a", Actor::system())).await;
        assert!(!data.has_collection(COLLECTION));
    }

    #[test]
    fn a_settings_save_cannot_touch_the_log_s_own_keys() {
        let mut stored = Item::new();
        stored.set_u64(SET_SIEM_CURSOR, 40);
        stored.set_str(SET_SIEM_URL, "https://siem.example/a");
        stored.set_str(SET_ANCHOR, "abc");
        let mut sent = Item::new();
        sent.set_u64(SET_SIEM_CURSOR, 9_999);
        sent.set_str(SET_SIEM_URL, "https://elsewhere.example");
        sent.set_str(SET_SIEM_SECRET_IN, "Splunk x");
        sent.set_str("public_url", "https://midair.example");
        keep_owned(&stored, &mut sent);
        assert_eq!(sent.safe_u64(SET_SIEM_CURSOR, 0), 40);
        assert_eq!(sent.safe_str(SET_SIEM_URL, ""), "https://siem.example/a");
        assert_eq!(sent.safe_str(SET_ANCHOR, ""), "abc");
        assert!(!sent.strs.contains_key(SET_SIEM_SECRET_IN));
        assert_eq!(sent.safe_str("public_url", ""), "https://midair.example");
        assert!(owned_key(SET_SIEM_CURSOR) && !owned_key("public_url"));
    }

    #[test]
    fn audit_settings_change_only_what_is_sent() {
        let mut s = Item::new();
        s.set_u64(SET_RETENTION_DAYS, 365);
        s.set_str(SET_SIEM_FORMAT, "json");
        s.set_str(SET_SIEM_ERROR, "old failure");
        s.set_u64(SET_SIEM_CURSOR, 3);
        let mut sent = Item::new();
        sent.set_str(SET_SIEM_URL, " https://siem.example/c ");
        let changed = apply_settings(&mut s, &sent, 120).unwrap();
        assert_eq!(changed, vec![SET_SIEM_URL.to_string()]);
        assert_eq!(s.safe_u64(SET_RETENTION_DAYS, 0), 365);
        assert_eq!(s.safe_str(SET_SIEM_URL, ""), "https://siem.example/c");
        // A new destination starts at the newest event, with no old failure.
        assert_eq!(s.safe_u64(SET_SIEM_CURSOR, 0), 120);
        assert!(!s.strs.contains_key(SET_SIEM_ERROR));

        // The same address again changes nothing, the cursor included.
        s.set_u64(SET_SIEM_CURSOR, 130);
        assert!(apply_settings(&mut s, &sent, 999).unwrap().is_empty());
        assert_eq!(s.safe_u64(SET_SIEM_CURSOR, 0), 130);

        let mut bad = Item::new();
        bad.set_str(SET_SIEM_URL, "ftp://siem");
        assert!(apply_settings(&mut s, &bad, 0).is_err());
        let mut bad = Item::new();
        bad.set_str(SET_SIEM_FORMAT, "xml");
        assert!(apply_settings(&mut s, &bad, 0).is_err());
        let mut bad = Item::new();
        bad.set_str(SET_SIEM_HEADER, "X-Bad Header:");
        assert!(apply_settings(&mut s, &bad, 0).is_err());
        let mut days = Item::new();
        days.set_u64(SET_RETENTION_DAYS, 0);
        assert_eq!(
            apply_settings(&mut s, &days, 0).unwrap(),
            vec![SET_RETENTION_DAYS.to_string()]
        );
    }

    #[test]
    fn the_item_api_cannot_reach_the_log() {
        assert!(crate::server::api_token::hidden_from_item_api(COLLECTION));
    }

    #[test]
    fn splunk_events_carry_time_in_seconds() {
        let itm = sample().remove(0);
        let b = siem_body("splunk_hec", "https://m", &itm);
        assert_eq!(b["time"], json!(1.0));
        assert_eq!(b["event"]["action"], json!("auth.login"));
        let j = siem_body("json", "https://m", &itm);
        assert_eq!(j["source"], json!("https://m"));
    }
}
