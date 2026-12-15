/*
 * Isabelle project
 *
 * Copyright 2023-2024 Maxim Menshikov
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
use crate::handler::route_call::*;
use crate::server::guards::SESSION_GEN_KEY;
use crate::server::list_filter::{field_is_allowed, redact_credentials, validate_client_filter};
use crate::server::user_control::*;
use crate::state::state::*;
use crate::state::store::Store;
use crate::util::multipart::{read_fields, Limits};
use actix_identity::Identity;
use actix_multipart::Multipart;
use actix_session::SessionExt;
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse};
use isabelle_dm::data_model::data_object_action::DataObjectAction;
use isabelle_dm::data_model::item::Item;
use isabelle_dm::data_model::list_query::ListQuery;
use isabelle_dm::data_model::list_result::ListResult;
use isabelle_dm::data_model::merge_coll::MergeColl;
use isabelle_dm::data_model::process_result::ProcessResult;
use log::{error, info};
use serde_qs;
use std::collections::HashMap;

/// Action that is called on editing items. This function unrolls the
/// multipart data, all needed hooks, and eventually prepare response.
pub async fn itm_edit(
    user: Identity,
    data: web::Data<State>,
    req: HttpRequest,
    mut payload: Multipart,
) -> HttpResponse {
    let srv: &crate::state::data::Data = &data.server;
    let usr = get_user(srv, principal(&user)).await;

    // Anything the item model reads as a number — `id` above all — fails to
    // parse when the client sends a word instead. Unwrapping panicked the
    // handler, and a panicked handler drops the connection with no status at
    // all, which no client can tell apart from a network failure. `itm_list`
    // has always answered 400 here; these do now too.
    let mc = match serde_qs::from_str::<MergeColl>(&req.query_string()) {
        Ok(v) => v,
        Err(e) => {
            error!("Malformed edit query: {}", e);
            return HttpResponse::BadRequest().into();
        }
    };
    // Credentials are not items. See `api_token::hidden_from_item_api`.
    if crate::server::api_token::hidden_from_item_api(&mc.collection) {
        error!("Refusing a write of {} through the item API", mc.collection);
        return HttpResponse::Forbidden().into();
    }

    let mut itm = match serde_qs::from_str::<Item>(&req.query_string()) {
        Ok(v) => v,
        Err(e) => {
            error!("Malformed edit query: {}", e);
            return HttpResponse::BadRequest().into();
        }
    };

    let fields = match read_fields(&mut payload, Limits::from_data(srv)).await {
        Ok(f) => f,
        Err(e) => {
            error!("Could not read the item body: {}", e);
            return HttpResponse::build(e.status()).into();
        }
    };
    if let Some(field_data) = fields.get("item") {
        let strv = std::str::from_utf8(field_data).unwrap_or("{}");
        let new_itm: Item = serde_json::from_str(strv).unwrap_or_else(|e| {
            log::error!("Failed to parse item JSON: {:?}", e);
            Item::new()
        });
        itm.merge(&new_itm);
    }

    // `itm_auth_hook` is a flat handler list with no ":"-split, so it's still
    // read straight from the cached internals. Pre-/post-edit hooks are read
    // from the pre-parsed route cache below.
    let internals = srv.rw.get_internals().await;
    let cache = srv.route_cache.lock().clone();

    // Stamped before the hooks run, so the ones deciding who may write see
    // the owner the record will have, not the one the request claims.
    if crate::server::owner::is_owned(&internals, &mc.collection) {
        let caller = match &usr {
            Some(u) => u.id,
            None => return HttpResponse::Forbidden().into(),
        };
        let old = srv.rw.get_item(&mc.collection, itm.id).await;
        crate::server::owner::stamp(&mut itm, old.as_ref(), caller);
    }

    /* call auth hooks */
    if let Some(routes) = internals.strstrs.get("itm_auth_hook") {
        for route in routes {
            if !call_item_auth_hook(
                srv,
                route.1,
                &usr,
                &mc.collection,
                itm.id,
                Some(itm.clone()),
                false,
            )
            .await
            {
                return HttpResponse::Forbidden().into();
            }
        }
    }

    itm.normalize_negated();

    if srv.has_collection(&mc.collection) {
        let mut itm_clone = itm.clone();

        let old_itm = srv.rw.get_item(&mc.collection, itm.id).await;
        /* call pre edit hooks */
        {
            let specific = cache.item_pre_edit.get(&mc.collection);
            for handler in specific
                .into_iter()
                .flatten()
                .chain(cache.item_pre_edit_wildcard.iter())
            {
                let res = call_item_pre_edit_hook(
                    srv,
                    handler,
                    &usr,
                    &mc.collection,
                    old_itm.clone(),
                    &mut itm_clone,
                    if old_itm.is_some() {
                        DataObjectAction::Modify
                    } else {
                        DataObjectAction::Create
                    },
                    mc.merge,
                )
                .await;
                if !res.succeeded {
                    info!("Item pre edit hook failed: {} - {}", handler, res.error);
                    let s = serde_json::to_string(&res);
                    return HttpResponse::Ok().body(s.unwrap_or("{}".to_string()));
                }
            }
        }

        // A write that changes a password or a role must not leave the
        // sessions opened under the old state running. The generation is
        // raised as part of the same write, so the guard middleware refuses
        // those cookies from the next request on.
        let revoked_gen = apply_session_revocation(
            srv,
            &mc.collection,
            old_itm.as_ref(),
            &mut itm_clone,
            mc.merge,
        )
        .await;

        let r = srv.rw.set_item(&mc.collection, &itm_clone, mc.merge).await;
        if r == u64::MAX {
            // The store could not write. Answering with an id would tell the
            // client it owns a record that does not exist.
            error!(
                "Collection {} element {} was not stored",
                mc.collection, itm.id
            );
            return HttpResponse::InternalServerError().body(
                serde_json::to_string(&ProcessResult {
                    succeeded: false,
                    error: "Could not store the item".to_string(),
                    data: HashMap::new(),
                })
                .unwrap(),
            );
        }
        info!("Collection {} element {} set", mc.collection, r);
        {
            let fields = crate::server::audit::changed_fields(old_itm.as_ref(), &itm_clone);
            let mut label = crate::server::audit::label_of(&itm_clone);
            if label.is_empty() {
                label = old_itm
                    .as_ref()
                    .map(crate::server::audit::label_of)
                    .unwrap_or_default();
            }
            let action = match (mc.collection.as_str(), old_itm.is_some()) {
                ("user", true) => "user.edit",
                ("user", false) => "user.create",
                (_, true) => "item.edit",
                (_, false) => "item.create",
            };
            crate::server::audit::record_req(
                srv,
                &req,
                crate::server::audit::Event::new(action, crate::server::audit::Actor::of(&usr))
                    .target(&mc.collection, r, &label)
                    .workspace(workspace_of(
                        &mc.collection,
                        r,
                        &itm_clone,
                        old_itm.as_ref(),
                    ))
                    .detail("fields", serde_json::json!(fields)),
            )
            .await;
        }

        // Editing your own account must not sign you out mid-flow (the
        // first-run wizard changes name, e-mail and password). Two things in a
        // session break on such an edit, and both are mended here for the
        // request's own session only — every *other* session the account holds
        // is still correctly refused.
        if mc.collection == "user" && usr.as_ref().map(|u| u.id) == Some(itm.id) {
            // (1) The session principal is the e-mail. If this edit changed it,
            // the old principal resolves to no user and every later request is
            // unauthenticated, so re-key the identity to the record's new
            // e-mail. Read it back so a merge that left it untouched is a no-op.
            let new_email = srv
                .rw
                .get_item("user", itm.id)
                .await
                .map(|u| u.safe_str("email", ""))
                .unwrap_or_default();
            if !new_email.is_empty() && new_email != principal(&user) {
                if let Err(e) = Identity::login(&req.extensions(), new_email) {
                    error!("Could not re-key the session after an e-mail change: {}", e);
                }
            }

            // (2) A password or role change bumped the generation to revoke the
            // account's sessions; re-stamp this one with the new generation so
            // it is not caught by that.
            if let Some(new_gen) = revoked_gen {
                if let Err(e) = req.get_session().insert(SESSION_GEN_KEY, new_gen) {
                    error!(
                        "Could not refresh the current session after a self-edit: {}",
                        e
                    );
                }
            }
        }

        /* call post edit hooks */
        // With the id the store gave it, not the one asked for: a new item is
        // asked for as u64::MAX, and a hook handed that has no record to read.
        {
            let specific = cache.item_post_edit.get(&mc.collection);
            for handler in specific
                .into_iter()
                .flatten()
                .chain(cache.item_post_edit_wildcard.iter())
            {
                call_item_post_edit_hook(
                    srv,
                    handler,
                    &mc.collection,
                    old_itm.clone(),
                    r,
                    if old_itm.is_some() {
                        DataObjectAction::Modify
                    } else {
                        DataObjectAction::Create
                    },
                )
                .await;
            }
        }

        let mut map = HashMap::new();
        map.insert("id".to_string(), r.to_string());
        return HttpResponse::Ok().body(
            serde_json::to_string(&ProcessResult {
                succeeded: true,
                error: "".to_string(),
                data: map,
            })
            .unwrap(),
        );
    } else {
        error!("Collection {} doesn't exist", mc.collection);
    }

    return HttpResponse::BadRequest().into();
}

/// The project a record belongs to, for the audit log: itself, when it is
/// one, or the workspace it names.
fn workspace_of(collection: &str, id: u64, itm: &Item, old: Option<&Item>) -> u64 {
    if collection == "workspace" {
        return id;
    }
    for i in std::iter::once(itm).chain(old) {
        let w = i.safe_u64("workspace", 0);
        if w != 0 {
            return w;
        }
        if let Some(w) = i.strids.get("workspace").and_then(|v| v.first()) {
            return *w;
        }
    }
    0
}

/// Action that is called on removing the item. This function calls
/// all necessary hooks and actually performs removal.
pub async fn itm_del(user: Identity, data: web::Data<State>, req: HttpRequest) -> HttpResponse {
    let srv: &crate::state::data::Data = &data.server;
    let usr = get_user(srv, principal(&user)).await;

    // See `itm_edit` on why these are matched rather than unwrapped.
    let mc = match serde_qs::from_str::<MergeColl>(&req.query_string()) {
        Ok(v) => v,
        Err(e) => {
            error!("Malformed delete query: {}", e);
            return HttpResponse::BadRequest().into();
        }
    };
    // Credentials are not items. See `api_token::hidden_from_item_api`.
    if crate::server::api_token::hidden_from_item_api(&mc.collection) {
        error!(
            "Refusing a delete of {} through the item API",
            mc.collection
        );
        return HttpResponse::Forbidden().into();
    }
    let itm = match serde_qs::from_str::<Item>(&req.query_string()) {
        Ok(v) => v,
        Err(e) => {
            error!("Malformed delete query: {}", e);
            return HttpResponse::BadRequest().into();
        }
    };

    // See itm_edit for the cache/internals split rationale.
    let internals = srv.rw.get_internals().await;
    let cache = srv.route_cache.lock().clone();

    /* call auth hooks */
    if let Some(routes) = internals.strstrs.get("itm_auth_hook") {
        for route in routes {
            if !call_item_auth_hook(srv, route.1, &usr, &mc.collection, itm.id, None, true).await {
                return HttpResponse::Forbidden().into();
            }
        }
    }

    if srv.has_collection(&mc.collection) {
        let old_itm = srv.rw.get_item(&mc.collection, itm.id).await;
        let mut new_itm = Item::new();

        /* call pre edit hooks before removal */
        {
            let specific = cache.item_pre_edit.get(&mc.collection);
            for handler in specific
                .into_iter()
                .flatten()
                .chain(cache.item_pre_edit_wildcard.iter())
            {
                let res = call_item_pre_edit_hook(
                    srv,
                    handler,
                    &usr,
                    &mc.collection,
                    old_itm.clone(),
                    &mut new_itm,
                    DataObjectAction::Delete,
                    mc.merge,
                )
                .await;
                if !res.succeeded {
                    info!("Item pre edit hook failed: {} - {}", handler, res.error);
                    let s = serde_json::to_string(&res);
                    return HttpResponse::Ok().body(s.unwrap_or("{}".to_string()));
                }
            }
        }

        if srv.rw.del_item(&mc.collection, itm.id).await {
            info!("Collection {} element {} removed", mc.collection, itm.id);
            let empty = Item::new();
            let old = old_itm.as_ref().unwrap_or(&empty);
            crate::server::audit::record_req(
                srv,
                &req,
                crate::server::audit::Event::new(
                    if mc.collection == "user" {
                        "user.delete"
                    } else {
                        "item.delete"
                    },
                    crate::server::audit::Actor::of(&usr),
                )
                .target(&mc.collection, itm.id, &crate::server::audit::label_of(old))
                .workspace(workspace_of(&mc.collection, itm.id, old, None)),
            )
            .await;
        }

        /* call post edit hooks */
        {
            let specific = cache.item_post_edit.get(&mc.collection);
            for handler in specific
                .into_iter()
                .flatten()
                .chain(cache.item_post_edit_wildcard.iter())
            {
                call_item_post_edit_hook(
                    srv,
                    handler,
                    &mc.collection,
                    old_itm.clone(),
                    itm.id,
                    DataObjectAction::Delete,
                )
                .await;
            }
        }

        return HttpResponse::Ok().into();
    } else {
        error!("Collection {} doesn't exist", mc.collection);
    }

    return HttpResponse::BadRequest().into();
}

/// Action that is called on any attempt to list database items.
/// This function invokes all necessary hooks before giving away the list
/// in form of json array.
pub async fn itm_list(
    user: Option<Identity>,
    data: web::Data<State>,
    req: HttpRequest,
) -> HttpResponse {
    let srv: &crate::state::data::Data = &data.server;

    let mut lq = match serde_qs::from_str::<ListQuery>(&req.query_string()) {
        Ok(v) => v,
        Err(e) => {
            error!("Malformed list query: {}", e);
            return HttpResponse::BadRequest().into();
        }
    };

    // Credentials are not items. See `api_token::hidden_from_item_api`: the
    // records hold the hash every presented token is checked against, and
    // `/api_token/list` is the read that exists for them.
    if crate::server::api_token::hidden_from_item_api(&lq.collection) {
        error!("Refusing a read of {} through the item API", lq.collection);
        return HttpResponse::Forbidden().into();
    }

    if !srv.has_collection(&lq.collection) {
        error!("Collection {} doesn't exist", lq.collection);
        return HttpResponse::BadRequest().into();
    }

    // No session: only on a public instance, and only the collections its
    // flavour opened (see `public_read`). The hooks below are then called
    // with no user and narrow the rest.
    let usr = match &user {
        Some(u) => get_user(srv, principal(u)).await,
        None => {
            if !crate::server::public_read::is_public(srv).await {
                return HttpResponse::Unauthorized().into();
            }
            if !crate::server::public_read::anonymous_may_list(srv, &lq.collection).await {
                // A public instance answers a visitor's question about what
                // it did not open with nothing, not with a refusal: see
                // `public_read`.
                let empty = ListResult {
                    map: HashMap::new(),
                    total_count: 0,
                };
                return HttpResponse::Ok()
                    .content_type("application/json")
                    .body(serde_json::to_string(&empty).unwrap());
            }
            None
        }
    };

    // The caller's filter and sort key both reach Mongo, and both leak through
    // `total_count`, which is counted on the raw query before any list filter
    // hook redacts the items it returns. Constrain them to what the UI builds;
    // see `crate::server::list_filter`. Plugin-supplied filters, added below,
    // are server-side code and stay unrestricted.
    if let Err(reason) = validate_client_filter(&lq.filter) {
        error!("Rejected list filter on {}: {}", lq.collection, reason);
        return HttpResponse::BadRequest().into();
    }
    if !lq.sort_key.is_empty() && !field_is_allowed(&lq.sort_key) {
        error!("Rejected sort key {} on {}", lq.sort_key, lq.collection);
        return HttpResponse::BadRequest().into();
    }

    // A single-id get is semantically a "view this one item in full" — the
    // listing-style trim plugins do via `item_list_filter_hook` (e.g. midair's
    // `reduce_test` that drops processed_mi*/ai_review for compactness) is
    // not what the caller wants. Force `context=full` so plugins skip the
    // trim, unless the caller explicitly overrode it.
    if lq.id != u64::MAX && lq.context.is_empty() {
        lq.context = "full".to_string();
    }

    let mut lr = ListResult {
        map: HashMap::new(),
        total_count: 0,
    };

    // Cache internals once per request to avoid repeated disk reads.
    let internals = srv.rw.get_internals().await;

    if lq.id != u64::MAX {
        let res = srv.rw.get_item(&lq.collection, lq.id).await;
        if res == None {
            error!(
                "Collection {} requested element {} doesn't exist",
                lq.collection, lq.id
            );
            return HttpResponse::BadRequest().into();
        }

        lr.map.insert(lq.id, res.unwrap());
        lr.total_count = 1;
        info!("Collection {} requested element {}", lq.collection, lq.id);
    } else if lq.id_min != u64::MAX || lq.id_max != u64::MAX || lq.sort_key != "" || lq.filter != ""
    {
        info!(
            "Collection {} requested range {} - {} sort {} skip {} limit {} filter {}",
            lq.collection, lq.id_min, lq.id_max, lq.sort_key, lq.skip, lq.limit, lq.filter
        );

        let mut filters: Vec<String> = Vec::new();
        let mut final_filter: String = "".to_string();

        if lq.filter != "" {
            filters.push(lq.filter.to_string());
        }

        if let Some(db_filter_routes) = internals.strstrs.get("itm_list_db_filter_hook") {
            for route in db_filter_routes {
                let new_filters = call_item_list_db_filter_hook(
                    srv,
                    route.1,
                    &usr,
                    &lq.collection,
                    &lq.context,
                    "mongo",
                )
                .await;
                filters.extend(new_filters);
            }
        }

        for filt in filters {
            if final_filter == "" {
                final_filter = filt;
            } else {
                final_filter = "{ \"$and\": [".to_owned() + &final_filter + ", " + &filt + "]}";
            }
        }

        lr = srv
            .rw
            .get_items(
                &lq.collection,
                lq.id_min,
                lq.id_max,
                &lq.sort_key,
                &final_filter,
                lq.skip,
                lq.limit,
            )
            .await;
    } else if !lq.id_list.is_empty() {
        // Fetch all requested ids, then paginate deterministically.
        // total_count reflects how many of the requested ids actually exist.
        let mut found: Vec<(u64, Item)> = Vec::new();
        for id in &lq.id_list {
            if let Some(itm) = srv.rw.get_item(&lq.collection, *id).await {
                found.push((*id, itm));
            }
        }
        found.sort_by_key(|(id, _)| *id);
        lr.total_count = found.len() as u64;

        let skip = if lq.skip == u64::MAX { 0 } else { lq.skip } as usize;
        let limit = if lq.limit == u64::MAX {
            usize::MAX
        } else {
            lq.limit as usize
        };
        for (id, item) in found.into_iter().skip(skip).take(limit) {
            lr.map.insert(id, item);
        }
        info!(
            "Collection {} requested list of IDs: {} matched, skip {} limit {}",
            lq.collection, lr.total_count, lq.skip, lq.limit
        );
    } else {
        info!("Collection {} unknown filter", lq.collection);
    }

    /* Redact credentials in the `user` collection before anything else sees
     * the items. This is core's own guarantee rather than a convention: a
     * stock deployment has no `itm_list_filter_hook` plugin, so without it
     * any account that can log in can read every Argon2 hash and every live
     * one-time code in the database.
     *
     * The record's owner and admins are exempt — they are the callers the
     * profile and user-management screens act as, and those screens read an
     * item, edit it and write it back, so handing them a stripped item would
     * blank the very fields being protected. Running before the hooks leaves
     * a plugin free to loosen this, rather than being the only thing that
     * stands between a login and the whole user table. */
    if lq.collection == "user" {
        let viewer_id = usr.as_ref().map(|u| u.id);
        let viewer_is_admin = check_role(srv, &usr, "admin").await;
        if !viewer_is_admin {
            for (_, item) in lr.map.iter_mut() {
                if viewer_id == Some(item.id) {
                    continue;
                }
                redact_credentials(item);
            }
        }
    }

    /* itm filter hooks. NOTE: these run after pagination and may mutate
     * (or remove) items on the current page. They do not affect total_count
     * — for cross-page filtering use itm_list_db_filter_hook instead, which
     * is pushed down into the database query. */
    let before_hooks = lr.map.len();
    if let Some(routes) = internals.strstrs.get("itm_list_filter_hook") {
        let mut sorted_routes: Vec<_> = routes.iter().collect();
        sorted_routes.sort_by(|a, b| a.0.cmp(b.0));
        for route in sorted_routes {
            call_item_list_filter_hook(
                srv,
                route.1,
                &usr,
                &lq.collection,
                &lq.context,
                &mut lr.map,
            )
            .await;
        }
    }

    // A record the hooks withheld has to read exactly like one that does not
    // exist, or asking for it by id tells the caller it is there. For the
    // reads by id the total was counted before the hooks ran, so it is put
    // right here; a single id nobody may see gets the missing record's answer.
    if lq.id != u64::MAX {
        if lr.map.is_empty() {
            return HttpResponse::BadRequest().into();
        }
        lr.total_count = lr.map.len() as u64;
    } else if !lq.id_list.is_empty() {
        let withheld = (before_hooks - lr.map.len()) as u64;
        lr.total_count = lr.total_count.saturating_sub(withheld);
    }

    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&lr).unwrap())
}

/// Owned collections, through a real app: the server decides the owner.
#[cfg(test)]
mod owner_tests {
    use super::*;
    use crate::server::login::login;
    use crate::state::data::Data;
    use crate::state::store_memory::StoreMemory;
    use crate::util::crypto::{get_new_salt, get_password_hash};
    use actix_web::cookie::Cookie;
    use actix_web::{test, App};

    const BOUNDARY: &str = "----isabelletestboundary";

    fn account(id: u64, login: &str) -> Item {
        let mut itm = Item::new();
        itm.id = id;
        itm.set_str("login", login);
        itm.set_str("email", &format!("{}@example.org", login));
        itm.set_str("password", &get_password_hash("hunter2", &get_new_salt()));
        itm.set_bool("role_is_active", true);
        itm
    }

    fn store() -> StoreMemory {
        let store = StoreMemory::with_collections(&["user", "workspace", "test"]);
        store.seed("user", account(2, "bob"));
        store.seed("user", account(3, "carol"));
        let mut internals = Item::new();
        let mut owned = HashMap::new();
        owned.insert("1".to_string(), "workspace".to_string());
        internals
            .strstrs
            .insert(crate::server::owner::INTERNALS_OWNED.to_string(), owned);
        store.set_internals(internals);
        store
    }

    fn form(fields: &[(&str, &str)]) -> String {
        let mut s = String::new();
        for (k, v) in fields {
            s += &format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
            );
        }
        s + &format!("--{BOUNDARY}--\r\n")
    }

    macro_rules! app_with {
        ($store:expr) => {{
            let mut data = Data::new();
            data.rw = Box::new($store);
            test::init_service(
                App::new()
                    .app_data(web::Data::new(State::from_data(data)))
                    .wrap(actix_identity::IdentityMiddleware::default())
                    .wrap(
                        actix_session::SessionMiddleware::builder(
                            actix_session::storage::CookieSessionStore::default(),
                            actix_web::cookie::Key::from(&[0u8; 64]),
                        )
                        .cookie_secure(false)
                        .build(),
                    )
                    .route("/login", web::post().to(login))
                    .route("/itm/edit", web::post().to(itm_edit)),
            )
            .await
        }};
    }

    macro_rules! send {
        ($app:expr, $req:expr) => {
            test::call_service(
                &$app,
                $req.insert_header((
                    "content-type",
                    format!("multipart/form-data; boundary={}", BOUNDARY),
                ))
                .to_request(),
            )
            .await
        };
    }

    macro_rules! sign_in {
        ($app:expr, $username:expr) => {{
            let res = send!(
                $app,
                test::TestRequest::post()
                    .uri("/login")
                    .set_payload(form(&[("username", $username), ("password", "hunter2")]))
            );
            let raw = res
                .response()
                .cookies()
                .find(|c| c.name() == "id")
                .expect("no session cookie was issued");
            Cookie::new(raw.name().to_string(), raw.value().to_string())
        }};
    }

    macro_rules! edit {
        ($app:expr, $who:expr, $collection:expr, $id:expr, $item:expr) => {{
            let res = send!(
                $app,
                test::TestRequest::post()
                    .uri(&format!("/itm/edit?collection={}&id={}", $collection, $id))
                    .cookie($who.clone())
                    .set_payload(form(&[("item", $item)]))
            );
            assert!(res.status().is_success(), "{}", res.status());
        }};
    }

    #[actix_web::test]
    async fn a_record_belongs_to_its_creator_whatever_it_claims() {
        let store = store();
        let app = app_with!(store.clone());
        let bob = sign_in!(app, "bob");
        let carol = sign_in!(app, "carol");

        edit!(
            app,
            bob,
            "workspace",
            10,
            r#"{"ids":{"owner":3},"strs":{"name":"w"}}"#
        );
        assert_eq!(store.peek("workspace", 10).unwrap().ids["owner"], 2);

        // A later change keeps it, whoever sends it and whatever it says.
        edit!(
            app,
            carol,
            "workspace",
            10,
            r#"{"ids":{"owner":3},"strs":{"name":"x"}}"#
        );
        let w = store.peek("workspace", 10).unwrap();
        assert_eq!(w.ids["owner"], 2);
        assert_eq!(w.strs["name"], "x");

        // A collection that is not owned is left as sent.
        edit!(app, bob, "test", 11, r#"{"ids":{"owner":3}}"#);
        assert_eq!(store.peek("test", 11).unwrap().ids["owner"], 3);
    }

    #[actix_web::test]
    async fn an_unowned_record_is_not_claimed_by_editing_it() {
        let store = store();
        store.seed("workspace", {
            let mut w = Item::new();
            w.id = 5;
            w
        });
        let app = app_with!(store.clone());
        let bob = sign_in!(app, "bob");
        edit!(app, bob, "workspace", 5, r#"{"ids":{"owner":2}}"#);
        assert!(!store
            .peek("workspace", 5)
            .unwrap()
            .ids
            .contains_key("owner"));
    }
}
