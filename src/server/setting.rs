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
use crate::notif::gcal::*;
use crate::server::user_control::*;
use crate::state::state::*;
use crate::state::store::Store;
use crate::util::multipart::{item_field, read_fields, FormBody, Limits};
use actix_identity::Identity;
use actix_web::{web, HttpRequest, HttpResponse};
use isabelle_dm::data_model::item::Item;
use isabelle_dm::data_model::process_result::ProcessResult;
use log::{error, info};
use serde::{Deserialize, Serialize};
use serde_qs;
use serde_qs::Config;
use std::collections::HashMap;

pub async fn setting_edit(
    user: Identity,
    data: web::Data<State>,
    req: HttpRequest,
    mut payload: FormBody,
) -> HttpResponse {
    let srv: &crate::state::data::Data = &data.server;
    let usr = get_user(srv, principal(&user)).await;

    // Settings can't be edited by non-admins.
    if !check_role(srv, &usr, "admin").await {
        return HttpResponse::Forbidden().into();
    }

    // Merge settings from multipart data. See `itm_edit` on why the query is
    // matched rather than unwrapped, and `util::multipart` on why the body is
    // read under a deadline and a size cap.
    let mut itm = match serde_qs::from_str::<Item>(&req.query_string()) {
        Ok(v) => v,
        Err(e) => {
            error!("Malformed settings query: {}", e);
            return HttpResponse::BadRequest().into();
        }
    };
    let fields = match read_fields(&mut payload, Limits::from_data(srv)).await {
        Ok(f) => f,
        Err(e) => {
            error!("Could not read the settings body: {}", e);
            return HttpResponse::build(e.status()).into();
        }
    };
    match item_field(&fields) {
        Ok(Some(new_itm)) => itm.merge(&new_itm),
        // This write replaces the settings whole, so one that says nothing
        // would erase them.
        Ok(None) if crate::server::audit::settings_keys(&itm).is_empty() => {
            error!("Refusing a settings edit that carries no settings");
            return HttpResponse::BadRequest().into();
        }
        Ok(None) => {}
        Err(e) => {
            error!("Refusing the settings body: {}", e);
            return HttpResponse::build(e.status()).into();
        }
    }

    // What the edit touched, by key, before the secrets are taken out. The
    // audit log's own keys are not this route's: `/audit/settings` sets them,
    // and the delivery and retention state is the server's. Whatever a client
    // sent for them is replaced by what is stored, so a page saving the copy
    // it loaded a while ago neither rewinds the SIEM delivery nor lets an
    // administrator skip events past the SIEM.
    let keys: Vec<String> = crate::server::audit::settings_keys(&itm)
        .into_iter()
        .filter(|k| !crate::server::audit::owned_key(k))
        .collect();
    crate::server::audit::keep_owned(&srv.rw.get_settings().await, &mut itm);

    // No password is kept in the settings: whatever a client sent in the
    // secret fields goes to the store, and the settings keep the rest.
    {
        let mut secrets = srv.secrets.lock();
        if let Some(store) = secrets.as_mut() {
            if let Err(e) = crate::state::settings_secrets::adopt(&mut itm, store) {
                error!("Settings: could not store the secrets they carried: {}", e);
                return HttpResponse::InternalServerError().body(
                    serde_json::to_string(&ProcessResult {
                        succeeded: false,
                        error: "Could not store the credentials".to_string(),
                        data: HashMap::new(),
                    })
                    .unwrap(),
                );
            }
        } else {
            for k in crate::state::settings_secrets::SECRET_SETTINGS {
                itm.strs.remove(k);
            }
        }
    }

    // Set settings. A write that did not reach disk must not be reported as
    // an edit — the admin would go away believing the change took, and the
    // next read would still serve the old values.
    if !srv.rw.set_settings(itm.clone()).await {
        error!("Settings write failed");
        return HttpResponse::InternalServerError().body(
            serde_json::to_string(&ProcessResult {
                succeeded: false,
                error: "Could not store the settings".to_string(),
                data: HashMap::new(),
            })
            .unwrap(),
        );
    }

    info!("Settings edited");
    crate::server::audit::record_req(
        srv,
        &req,
        crate::server::audit::Event::new("settings.edit", crate::server::audit::Actor::of(&usr))
            .detail("keys", serde_json::json!(keys)),
    )
    .await;

    return HttpResponse::Ok().body(
        serde_json::to_string(&ProcessResult {
            succeeded: true,
            error: "".to_string(),
            data: HashMap::new(),
        })
        .unwrap(),
    );
}

pub async fn setting_list(
    user: Option<Identity>,
    data: web::Data<State>,
    _req: HttpRequest,
) -> HttpResponse {
    let srv: &crate::state::data::Data = &data.server;
    let usr = match &user {
        Some(u) => get_user(srv, principal(u)).await,
        None => None,
    };

    // Everybody else who may read gets the part the flavour names — the
    // screens every reader opens need the site's name and its sections — and
    // nobody else gets anything.
    if !check_role(srv, &usr, "admin").await {
        let may_read = match &usr {
            Some(u) => u.safe_bool("role_is_active", false),
            None => user.is_none() && crate::server::public_read::is_public(srv).await,
        };
        if !may_read {
            return if user.is_none() {
                HttpResponse::Unauthorized().into()
            } else {
                HttpResponse::Forbidden().into()
            };
        }
        let st = crate::server::public_read::public_settings(srv).await;
        return HttpResponse::Ok()
            .content_type("application/json")
            .body(serde_json::to_string(&st).unwrap());
    }

    // Return settings finally
    let st = srv.rw.get_settings().await.clone();

    HttpResponse::Ok()
        .content_type("application/json")
        .body(serde_json::to_string(&st).unwrap())
        .into()
}

pub async fn setting_gcal_auth(
    user: Identity,
    data: web::Data<State>,
    _req: HttpRequest,
) -> HttpResponse {
    let srv: &crate::state::data::Data = &data.server;
    let usr = get_user(srv, principal(&user)).await;

    // Non-admins can't authenticate with Google Calendar
    if !check_role(srv, &usr, "admin").await {
        return HttpResponse::Forbidden().into();
    }

    // Start authentication
    HttpResponse::Ok().body(auth_google(srv).await).into()
}

pub async fn setting_gcal_auth_end(
    user: Identity,
    data: web::Data<State>,
    _req: HttpRequest,
) -> HttpResponse {
    let srv: &crate::state::data::Data = &data.server;
    let usr = get_user(srv, principal(&user)).await;

    // Non-admins can't finish Google Authentication
    if !check_role(srv, &usr, "admin").await {
        return HttpResponse::Forbidden().into();
    }

    // Take authentication data from query
    info!("Auth end");
    #[derive(Serialize, Deserialize, PartialEq, Clone, Debug)]
    pub struct AuthEndData {
        pub state: String,
        pub code: String,
        pub scope: String,
    }

    let config = Config::new(10, false);
    let data: AuthEndData = match config.deserialize_str(&_req.query_string()) {
        Ok(v) => v,
        Err(e) => {
            error!("Malformed gcal auth query: {}", e);
            return HttpResponse::BadRequest().into();
        }
    };

    // Finish authentication
    let public_url = srv.public_url.lock().clone();
    HttpResponse::Ok()
        .body(
            auth_google_end(
                srv,
                public_url + "/?" + _req.query_string(),
                data.state,
                data.code,
            )
            .await,
        )
        .into()
}
