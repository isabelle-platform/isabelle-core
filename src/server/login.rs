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
use crate::server::captcha;
use crate::server::guards::SESSION_GEN_KEY;
use crate::server::user_control::*;
use crate::state::state::*;
use crate::state::store::Store;
use crate::util::crypto::constant_time_eq;
use crate::util::crypto::verify_password;
use crate::util::crypto::{get_new_salt, get_otp_code, get_password_hash};
use crate::util::multipart::{field_str, read_fields, FormBody, Limits};
use actix_identity::Identity;
use actix_session::SessionExt;
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse, Responder};
use isabelle_dm::data_model::item::Item;
use isabelle_dm::data_model::process_result::ProcessResult;
use isabelle_dm::transfer_model::detailed_login_user::DetailedLoginUser;
use isabelle_dm::transfer_model::login_user::LoginUser;
use log::{error, info};
use std::collections::HashMap;

/// The JSON envelope these endpoints answer with, at a chosen status.
///
/// A body that could not be read is the request's own fault and gets a 4xx;
/// everything else keeps the 200-with-`succeeded:false` shape clients already
/// parse, so a rejected login still reads the same as before.
fn result_json(status: actix_web::http::StatusCode, succeeded: bool, error: &str) -> HttpResponse {
    HttpResponse::build(status).json(ProcessResult {
        succeeded,
        error: error.to_string(),
        data: HashMap::new(),
    })
}

fn ok_json(succeeded: bool, error: &str) -> HttpResponse {
    result_json(actix_web::http::StatusCode::OK, succeeded, error)
}

/// Generate one-time password for the user.
pub async fn gen_otp(
    _user: Option<Identity>,
    data: web::Data<State>,
    mut payload: FormBody,
    _req: HttpRequest,
) -> impl Responder {
    let srv: &crate::state::data::Data = &data.server;
    let fields = match read_fields(&mut payload, Limits::anonymous(srv)).await {
        Ok(f) => f,
        Err(e) => {
            error!("Could not read the gen_otp body: {}", e);
            return result_json(e.status(), false, "Malformed request");
        }
    };
    // Somebody already signed in asks for a code to change their own
    // password: they have been through the check once, at the door.
    if _user.is_none() {
        if let Err(msg) = captcha::check(srv, &field_str(&fields, captcha::FIELD), "otp").await {
            return ok_json(false, msg);
        }
    }
    let lu = LoginUser {
        username: field_str(&fields, "username"),
        password: "".to_string(),
    };

    info!("User name: {}", lu.username.clone());
    let usr = get_user(srv, lu.username.clone()).await;

    // Everything below is silent about its outcome: the response is identical
    // whether or not the account exists, is active, or is being throttled.
    // Otherwise this endpoint is a free oracle for enumerating logins.
    if let Some(usr) = usr {
        let now = now_ts();
        // An inactive account — one an operator provisioned but never
        // activated — has no OTP path at all: the code would be a credential
        // for an account its owner has never touched. The throttle bounds both
        // mail-bombing and repeated re-rolls of a code being brute-forced.
        if !otp_may_be_issued(&usr, now) {
            info!("OTP not issued for {}", lu.username);
        } else if let Some(mut new_usr_itm) = srv.rw.get_item("user", usr.id).await {
            new_usr_itm.set_str("otp", &get_otp_code());
            new_usr_itm.set_u64("otp_issued_at", now);
            new_usr_itm.set_u64("otp_expires_at", now + OTP_TTL_SECS);
            new_usr_itm.set_u64("otp_attempts", 0);
            srv.rw.set_item("user", &new_usr_itm, false).await;

            let routes = srv
                .rw
                .get_internals()
                .await
                .safe_strstr("otp_hook", &HashMap::new());
            for route in routes {
                call_otp_hook(srv, &route.1, new_usr_itm.clone()).await;
            }
        }
    } else {
        info!("No user {} found, couldn't otp", lu.username.clone());
    }

    return ok_json(true, "");
}

/// Log in into the system using username/password pair provided inside the
/// POST data.
pub async fn register(
    _user: Option<Identity>,
    data: web::Data<State>,
    mut payload: FormBody,
    _req: HttpRequest,
) -> impl Responder {
    let srv: &crate::state::data::Data = &data.server;

    // Take the registration details from POST data
    let fields = match read_fields(&mut payload, Limits::anonymous(srv)).await {
        Ok(f) => f,
        Err(e) => {
            error!("Could not read the register body: {}", e);
            return result_json(e.status(), false, "Malformed request");
        }
    };
    let login = field_str(&fields, "login");
    let email = field_str(&fields, "email");
    let dry = field_str(&fields, "dry");

    info!("User name: {}", login);

    // A dry run only says whether a name is free, as the form is typed into;
    // the submission that makes the account is the one that is checked.
    if dry != "true" {
        if let Err(msg) = captcha::check(srv, &field_str(&fields, captcha::FIELD), "register").await
        {
            return ok_json(false, msg);
        }
    }

    // Reject logins/emails that `get_user` cannot look up. Without this a
    // login containing `$` or `{` reports as free (the lookup returns None),
    // creating a record that no later lookup can ever find again.
    if !login_is_acceptable(&login) || !login_is_acceptable(&email) {
        return ok_json(false, "Invalid login or email");
    }
    if !login_is_registrable(&login) {
        return ok_json(false, "A login may not contain spaces");
    }
    if !email_is_registrable(&email) {
        return ok_json(false, "This is not an e-mail address");
    }

    if !crate::server::signin::registration_open(srv).await {
        info!("Self-registration is disabled, rejecting {}", login);
        return ok_json(false, "Registration is disabled");
    }
    if crate::server::signin::email_domain_blocked(srv, &email).await {
        info!("E-mail domain is blocked, rejecting {}", email);
        return ok_json(
            false,
            "Accounts cannot be made with an e-mail address at this domain",
        );
    }

    let usr_by_login = get_user(srv, login.clone()).await;
    let usr_by_email = get_user(srv, email.clone()).await;

    let target = registration_target(&usr_by_login, &usr_by_email);
    if target == RegistrationTarget::Taken
        || (target == RegistrationTarget::Create && taken_ignoring_case(srv, &login, &email).await)
    {
        info!("Login or email is already taken: {}", login);
        return ok_json(false, "Login is already used");
    }

    // Only ever create. A `Resume` is an exact re-submit of a registration
    // that is already on disk, so there is nothing left to write.
    if dry != "true" && target == RegistrationTarget::Create {
        let mut itm = Item::new();

        itm.set_str("name", &login);
        itm.set_str("login", &login);
        itm.set_str("email", &email);
        itm.set_bool("self_registered", true);
        itm.set_bool("role_is_active", true);

        let id = srv.rw.set_item("user", &itm, false).await;
        crate::server::signin::announce_new_user(srv, id).await;
    }

    return ok_json(true, "");
}

/// Log in into the system using username/password pair provided inside the
/// POST data.
pub async fn login(
    _user: Option<Identity>,
    data: web::Data<State>,
    mut payload: FormBody,
    req: HttpRequest,
) -> impl Responder {
    let srv: &crate::state::data::Data = &data.server;

    // Take the username/password from POST data
    let fields = match read_fields(&mut payload, Limits::anonymous(srv)).await {
        Ok(f) => f,
        Err(e) => {
            error!("Could not read the login body: {}", e);
            return result_json(e.status(), false, "Malformed request");
        }
    };
    let lu = LoginUser {
        username: field_str(&fields, "username"),
        password: field_str(&fields, "password"),
    };

    info!("User name: {}", lu.username.clone());

    // Before any credential is looked at: a robot learns nothing about the
    // account from being turned away here.
    if let Err(msg) = captcha::check(srv, &field_str(&fields, captcha::FIELD), "login").await {
        return ok_json(false, msg);
    }

    // The local check first, so a deployment that has always worked keeps
    // working whatever state the directory is in — and so an administrator
    // with a password here can still get in when the directory is the thing
    // that is broken.
    let itm_real = match local_login(srv, &lu).await {
        Local::Authenticated(itm) => itm,
        // Switched off here. A directory must not be able to overrule that:
        // deactivating an account is this deployment's decision, and it would
        // be worth very little if an unrelated system could undo it.
        Local::Inactive => {
            info!("User {} is inactive, couldn't log in", lu.username);
            crate::server::audit::record_req(
                srv,
                &req,
                crate::server::audit::Event::new(
                    "auth.login",
                    crate::server::audit::Actor::anonymous(&lu.username),
                )
                .outcome(crate::server::audit::Outcome::Denied)
                .detail("reason", serde_json::json!("inactive")),
            )
            .await;
            return ok_json(false, "User is inactive");
        }
        other => match match other {
            Local::NotAuthenticated => directory_login(srv, &lu).await,
            _ => Ok(None),
        } {
            Ok(Some(itm)) => itm,
            Ok(None) => {
                error!("Invalid credentials for {}", lu.username);
                crate::server::audit::record_req(
                    srv,
                    &req,
                    crate::server::audit::Event::new(
                        "auth.login",
                        crate::server::audit::Actor::anonymous(&lu.username),
                    )
                    .outcome(crate::server::audit::Outcome::Failed)
                    .detail("reason", serde_json::json!("invalid credentials")),
                )
                .await;
                return ok_json(false, "Invalid login/password");
            }
            Err(msg) => return ok_json(false, msg),
        },
    };

    // A failure to attach the identity means no session was created, so
    // reporting success would leave the caller believing it is logged in
    // when the next request is anonymous.
    if let Err(e) = Identity::login(&req.extensions(), itm_real.safe_str("email", "")) {
        error!("Could not establish a session for {}: {}", lu.username, e);
        return result_json(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            false,
            "Could not establish a session",
        );
    }

    // Stamp the session with the generation in force right now. The guard
    // middleware compares it on every later request, so bumping the number on
    // the record — at logout, on a password change, on a role change — stops
    // this cookie being accepted, which is the only revocation available when
    // the whole session lives in it.
    if let Err(e) = req
        .get_session()
        .insert(SESSION_GEN_KEY, session_generation(&itm_real))
    {
        error!("Could not stamp the session generation: {}", e);
    }

    // Burn the OTP on any successful login, addressed by id. The old
    // `clear_otp(login)` matched only records whose `login` and `email` were
    // both equal to the submitted string — never true for a normal account —
    // so codes were in practice never invalidated and stayed usable forever
    // as a second password. It also ran before verification, which would have
    // burned a code the legitimate user was still typing in.
    let mut logged = Item::new();
    logged.id = itm_real.id;
    logged.set_bool("logged_once", true);
    logged.set_str("otp", "");
    logged.set_u64("otp_expires_at", 0);
    logged.set_u64("otp_attempts", 0);
    srv.rw.set_item("user", &logged, true).await;
    info!("Logged in as {}", lu.username);
    crate::server::audit::record_req(
        srv,
        &req,
        crate::server::audit::Event::new(
            "auth.login",
            crate::server::audit::Actor::user(&itm_real),
        )
        .target(
            "user",
            itm_real.id,
            &crate::server::audit::label_of(&itm_real),
        ),
    )
    .await;

    return ok_json(true, "");
}

/// What the password and one-time-code check established.
enum Local {
    Authenticated(Item),
    /// The credentials were right and the account is switched off.
    Inactive,
    /// The account is switched off and the credentials were not its. Answered
    /// like any wrong password, but the directory does not get a turn.
    InactiveUnproven,
    /// No such record, or the credentials were not its. Deliberately one
    /// case: which of the two it was is not the caller's business, and it is
    /// also the point at which another way in gets its turn.
    NotAuthenticated,
}

/// Check the credentials against the record here.
async fn local_login(srv: &crate::state::data::Data, lu: &LoginUser) -> Local {
    let itm_real = match get_user(srv, lu.username.clone()).await {
        Some(u) => u,
        None => {
            // Checking a password takes long enough to measure, so not
            // checking one says there is no such account.
            check_nothing(&lu.password);
            return Local::NotAuthenticated;
        }
    };
    let active = itm_real.safe_bool("role_is_active", false);

    let pw = itm_real.safe_str("password", "");
    let pw_ok = if pw.is_empty() {
        check_nothing(&lu.password);
        false
    } else {
        verify_password(&lu.password, &pw)
    };

    // Codes are not issued to an inactive account, so there is none to try.
    if pw_ok || (active && try_otp(srv, &itm_real, &lu.password).await) {
        // That the account is switched off is for its owner to know, so it is
        // said only to somebody who has proved to be that.
        if active {
            Local::Authenticated(itm_real)
        } else {
            Local::Inactive
        }
    } else if active {
        Local::NotAuthenticated
    } else {
        Local::InactiveUnproven
    }
}

/// Spend the time a password check takes, and refuse.
fn check_nothing(password: &str) {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hash = HASH.get_or_init(|| get_password_hash("nobody", &get_new_salt()));
    let _ = verify_password(password, hash);
}

/// Try `code` as the account's one-time code.
///
/// The record is read again and the outcome written back with nobody else in
/// between. Guesses sent together would otherwise all read the same count of
/// attempts and all be allowed, which makes the limit on them no limit.
async fn try_otp(srv: &crate::state::data::Data, seen: &Item, code: &str) -> bool {
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    if seen.safe_str("otp", "").is_empty() {
        return false;
    }
    let _guard = ONE_AT_A_TIME.lock().await;
    let Some(now) = srv.rw.get_item("user", seen.id).await else {
        return false;
    };
    // An OTP is only a credential while it is fresh and unexhausted.
    if !otp_is_live(&now, now_ts()) {
        return false;
    }
    if constant_time_eq(now.safe_str("otp", "").as_bytes(), code.as_bytes()) {
        // Spent here and not at the end of the login, so that a second
        // request with the same code does not find it still good.
        let mut spent = Item::new();
        spent.id = now.id;
        spent.set_str("otp", "");
        srv.rw.set_item("user", &spent, true).await;
        return true;
    }
    bump_otp_attempts(srv, now.id, now.safe_u64("otp_attempts", 0)).await;
    false
}

/// Check the same credentials against the directory, if there is one.
///
/// `Ok(None)` covers every way this can decline — no directory configured,
/// the directory said no, the directory could not be reached — because the
/// caller answers all of them the same way, and the differences belong in the
/// log rather than in a reply that anyone can ask for.
async fn directory_login(
    srv: &crate::state::data::Data,
    lu: &LoginUser,
) -> Result<Option<Item>, &'static str> {
    let cfg = match crate::server::signin::ldap_config(srv) {
        Some(c) => c,
        None => return Ok(None),
    };

    let identity = match crate::util::ldap::authenticate(&cfg, &lu.username, &lu.password).await {
        Ok(i) => i,
        Err(crate::util::ldap::LdapError::Rejected) => return Ok(None),
        Err(crate::util::ldap::LdapError::NoAddress) => {
            // Authenticated, but there is nothing to make an account out of.
            // An operator can fix this; the person typing cannot, so it is
            // worth a line of its own in the log.
            error!(
                "The directory authenticated {} but its entry has no {} attribute",
                lu.username,
                cfg.email_attribute_or_default()
            );
            return Ok(None);
        }
        Err(crate::util::ldap::LdapError::Unavailable(e)) => {
            error!("Could not ask the directory about {}: {}", lu.username, e);
            return Ok(None);
        }
    };

    let existing = get_user(srv, identity.email.clone()).await;
    let allow_registration = crate::server::signin::may_register(srv, &identity.email).await;
    // The directory authenticated them, so the address on their entry is
    // vouched for in the sense this asks about.
    let resolution = crate::server::signin::resolve_identity(
        existing.as_ref(),
        &identity.email,
        true,
        &identity.dn,
        crate::server::signin::LDAP_SUBJECT_KEY,
        allow_registration,
    );
    if let crate::server::signin::Resolution::Refuse(r) = resolution {
        info!(
            "Refusing a directory sign-in for {}: {}",
            identity.email,
            r.slug()
        );
        return Err(match r {
            crate::server::signin::Refusal::Inactive => "User is inactive",
            _ => "Invalid login/password",
        });
    }
    if resolution == crate::server::signin::Resolution::Create
        && !login_is_acceptable(&identity.email)
    {
        return Ok(None);
    }

    let record = crate::server::signin::record_for(
        srv,
        &resolution,
        existing,
        &identity.email,
        &identity.name,
        &identity.dn,
        crate::server::signin::LDAP_SUBJECT_KEY,
    )
    .await;
    info!("Signed in {} through the directory", identity.email);
    Ok(record)
}

/// Log the user out.
///
/// Dropping the cookie is only half of it: the session lives entirely inside
/// that cookie, so a copy taken before this call would otherwise keep working
/// forever — a `BrowserSession` cookie has no expiry to run out. Bumping the
/// account's session generation is what actually revokes it, here and on every
/// other device.
pub async fn logout(
    _user: Identity,
    _data: web::Data<State>,
    _request: HttpRequest,
) -> impl Responder {
    let srv: &crate::state::data::Data = &_data.server;
    if let Ok(principal) = _user.id() {
        if let Some(usr) = get_user(srv, principal).await {
            bump_session_generation(srv, &usr).await;
            crate::server::audit::record_req(
                srv,
                &_request,
                crate::server::audit::Event::new(
                    "auth.logout",
                    crate::server::audit::Actor::user(&usr),
                ),
            )
            .await;
        }
    }
    _user.logout();
    info!("Logged out");

    HttpResponse::Ok()
}

/// Check if the user is logged in. Additionally, this function returns a json
/// with a few more basic site settings and user roles.
///
/// This used to exist in two copies — one reaching into `StoreMongo`'s client
/// and database name to issue a `find_one` by hand, the other scanning the
/// whole `user` collection under `full_file_database` — because the store was
/// a concrete type and there was no lookup on the trait to call. Both are now
/// the single `get_user` path every other handler already uses, which on the
/// Mongo backend answers from an indexed query behind a short-TTL cache
/// rather than an uncached hand-built one.
pub async fn is_logged_in(_user: Option<Identity>, data: web::Data<State>) -> impl Responder {
    let mut user = DetailedLoginUser {
        username: "".to_string(),
        id: 0,
        role: Vec::new(),
        site_name: "".to_string(),
        site_logo: "".to_string(),
        licensed_to: "".to_string(),
        params: HashMap::new(),
    };

    let srv: &crate::state::data::Data = &data.server;
    let settings = srv.rw.get_settings().await;
    let internals = srv.rw.get_internals().await;

    let pick = |key: &str, default_key: &str, default_value: &str| {
        let s = settings.safe_str(key, "");
        if s.is_empty() {
            internals.safe_str(default_key, default_value)
        } else {
            s
        }
    };
    user.site_name = pick("site_name", "default_site_name", "Isabelle");
    user.site_logo = pick("site_logo", "default_site_logo", "/logo.png");
    user.licensed_to = pick("licensed_to", "default_licensed_to", "end user");
    let language = pick("language", "default_language", "en");
    user.params.insert("language".to_string(), language);
    // Whether a visitor with no session may read: the UI shows a public
    // instance to them instead of sending them to the sign-in.
    user.params.insert(
        "public".to_string(),
        crate::server::public_read::is_public(srv).await.to_string(),
    );

    let identity = match _user.as_ref().and_then(|i| i.id().ok()) {
        Some(email) if srv.has_collection("user") => email,
        _ => {
            info!("No user or user database");
            return web::Json(user);
        }
    };

    let role_is = internals.safe_str("user_role_prefix", "role_is_");
    let found = match get_user(srv, identity.clone()).await {
        Some(found) => found,
        None => return web::Json(user),
    };

    // The session principal is an email (that is what `login` stores), while
    // `get_user` resolves either a login or an email. Confirm the record we
    // got is the one the session names, so a login that happens to equal
    // somebody else's email cannot borrow their roles.
    if found.strs.get("email").map(String::as_str) != Some(identity.as_str()) {
        return web::Json(user);
    }

    user.username = identity;
    user.id = found.id;

    // The person's display name, so the UI can greet and address them by name
    // rather than by a slice of their e-mail. Absent for a bare account; the
    // caller falls back to the login in that case.
    let display_name = found.safe_str("name", "");
    if !display_name.is_empty() {
        user.params.insert("name".to_string(), display_name);
    }

    // Roles are the `role_is_*` bool flags that are actually set. Only true
    // flags count: reading the key alone once handed "admin" to every user
    // carrying an explicit `role_is_admin: false`.
    for (key, value) in &found.bools {
        if *value {
            if let Some(role) = key.strip_prefix(role_is.as_str()) {
                if !role.is_empty() {
                    user.role.push(role.to_string());
                }
            }
        }
    }

    web::Json(user)
}

/// Handler-level tests for the authentication endpoints.
///
/// These reach the real `register` / `gen_otp` / `login` functions through a
/// real actix app, with an in-memory store behind `Data::rw`. The unit tests
/// in `user_control` prove the decision functions are right; these prove the
/// handlers actually consult them, which is the half that a refactor can
/// silently drop.
#[cfg(test)]
mod handler_tests {
    use super::*;
    use crate::state::data::Data;
    use crate::state::store_memory::StoreMemory;
    use actix_web::{test, App};

    const BOUNDARY: &str = "----isabelletestboundary";

    fn multipart_body(fields: &[(&str, &str)]) -> String {
        let mut body = String::new();
        for (name, value) in fields {
            body.push_str(&format!("--{}\r\n", BOUNDARY));
            body.push_str(&format!(
                "Content-Disposition: form-data; name=\"{}\"\r\n\r\n",
                name
            ));
            body.push_str(value);
            body.push_str("\r\n");
        }
        body.push_str(&format!("--{}--\r\n", BOUNDARY));
        body
    }

    fn state_with(store: StoreMemory) -> web::Data<State> {
        let mut data = Data::new();
        data.rw = Box::new(store);
        web::Data::new(crate::state::state::State::from_data(data))
    }

    /// An account an operator provisioned: real login and email, never
    /// logged in, no self-registration marker.
    fn provisioned_admin() -> Item {
        let mut itm = Item::new();
        itm.id = 1;
        itm.set_str("name", "admin");
        itm.set_str("login", "admin");
        itm.set_str("email", "admin@example.org");
        itm.set_bool("role_is_admin", true);
        itm.set_bool("role_is_active", true);
        itm
    }

    /// Drive one multipart POST through a real app and return the decoded
    /// `ProcessResult`.
    async fn call(
        state: web::Data<State>,
        route: &str,
        handler: actix_web::Route,
        fields: &[(&str, &str)],
    ) -> ProcessResult {
        // `Option<Identity>` is an extractor, not a plain argument: without
        // `IdentityMiddleware` installed it panics rather than yielding
        // `None`. The app therefore carries the same middleware stack the
        // real server does.
        let app = test::init_service(
            App::new()
                .app_data(state)
                .wrap(actix_identity::IdentityMiddleware::default())
                .wrap(
                    actix_session::SessionMiddleware::builder(
                        actix_session::storage::CookieSessionStore::default(),
                        actix_web::cookie::Key::from(&[0u8; 64]),
                    )
                    .cookie_secure(false)
                    .build(),
                )
                .route(route, handler),
        )
        .await;
        let req = test::TestRequest::post()
            .uri(route)
            .insert_header((
                "content-type",
                format!("multipart/form-data; boundary={}", BOUNDARY),
            ))
            .set_payload(multipart_body(fields))
            .to_request();
        let body = test::call_and_read_body(&app, req).await;
        serde_json::from_slice(&body).expect("handler returned non-JSON")
    }

    /// The account takeover, end to end: guess the login of a provisioned
    /// account and submit your own email. The handler must refuse, and — the
    /// part that actually mattered — must leave the stored email alone.
    #[actix_web::test]
    async fn register_cannot_repoint_a_provisioned_account() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", provisioned_admin());
        let state = state_with(store.clone());

        let result = call(
            state,
            "/register",
            web::post().to(register),
            &[
                ("login", "admin"),
                ("email", "attacker@evil.example"),
                ("dry", "false"),
            ],
        )
        .await;

        assert!(!result.succeeded, "registration on a taken login succeeded");
        let stored = store.peek("user", 1).unwrap();
        assert_eq!(
            stored.safe_str("email", ""),
            "admin@example.org",
            "the victim's email was rewritten"
        );
        assert_eq!(store.count("user"), 1, "a duplicate record was created");
    }

    /// The mirror image: keep your own login, submit the victim's email.
    #[actix_web::test]
    async fn register_cannot_claim_a_taken_email() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", provisioned_admin());
        let state = state_with(store.clone());

        let result = call(
            state,
            "/register",
            web::post().to(register),
            &[
                ("login", "newcomer"),
                ("email", "admin@example.org"),
                ("dry", "false"),
            ],
        )
        .await;

        assert!(!result.succeeded);
        assert_eq!(store.count("user"), 1);
        assert_eq!(
            store.peek("user", 1).unwrap().safe_str("login", ""),
            "admin"
        );
    }

    /// The legitimate path still works, and marks the record as
    /// self-registered so a later re-submit can be told apart from an
    /// operator-provisioned account.
    #[actix_web::test]
    async fn register_creates_a_marked_active_account() {
        let store = StoreMemory::with_collections(&["user"]);
        let state = state_with(store.clone());

        let result = call(
            state,
            "/register",
            web::post().to(register),
            &[
                ("login", "bob"),
                ("email", "bob@example.org"),
                ("dry", "false"),
            ],
        )
        .await;

        assert!(result.succeeded, "{}", result.error);
        assert_eq!(store.count("user"), 1);
        let created = store.peek("user", 1).unwrap();
        assert_eq!(created.safe_str("login", ""), "bob");
        assert_eq!(created.safe_str("email", ""), "bob@example.org");
        assert!(created.safe_bool("self_registered", false));
        assert!(created.safe_bool("role_is_active", false));
    }

    /// A login that `get_user` cannot look up must be refused, not stored:
    /// the lookup returns `None` for these, so such a record would report as
    /// free forever and be unfindable afterwards.
    #[actix_web::test]
    async fn register_refuses_logins_it_could_never_find_again() {
        let store = StoreMemory::with_collections(&["user"]);
        let state = state_with(store.clone());

        let result = call(
            state,
            "/register",
            web::post().to(register),
            &[
                ("login", "bob$"),
                ("email", "bob@example.org"),
                ("dry", "false"),
            ],
        )
        .await;

        assert!(!result.succeeded);
        assert_eq!(store.count("user"), 0);
    }

    /// An administrator who closes registration in the settings closes it:
    /// nothing is written, whatever the flavour shipped with.
    #[actix_web::test]
    async fn register_refuses_when_an_administrator_closed_it() {
        let store = StoreMemory::with_collections(&["user"]);
        let mut settings = Item::new();
        settings.set_bool("allow_self_registration", false);
        store.set_settings(settings).await;
        let state = state_with(store.clone());

        let result = call(
            state,
            "/register",
            web::post().to(register),
            &[
                ("login", "bob"),
                ("email", "bob@example.org"),
                ("dry", "false"),
            ],
        )
        .await;

        assert!(!result.succeeded, "registration went through while closed");
        assert_eq!(store.count("user"), 0);
    }

    /// An address at a blocked domain is refused, and the refusal says why;
    /// one at any other domain still goes through.
    #[actix_web::test]
    async fn register_refuses_a_blocked_e_mail_domain() {
        let store = StoreMemory::with_collections(&["user"]);
        let mut settings = Item::new();
        settings.set_str("blocked_email_domains", "mailinator.com");
        store.set_settings(settings).await;

        let refused = call(
            state_with(store.clone()),
            "/register",
            web::post().to(register),
            &[
                ("login", "bob"),
                ("email", "bob@sub.mailinator.com"),
                ("dry", "false"),
            ],
        )
        .await;
        assert!(!refused.succeeded);
        assert!(refused.error.contains("domain"), "{}", refused.error);
        assert_eq!(store.count("user"), 0);

        let accepted = call(
            state_with(store.clone()),
            "/register",
            web::post().to(register),
            &[
                ("login", "bob"),
                ("email", "bob@example.org"),
                ("dry", "false"),
            ],
        )
        .await;
        assert!(accepted.succeeded, "{}", accepted.error);
    }

    /// The settings are the administrator's answer and win over what
    /// `internals.js` ships with, in both directions; with no answer there,
    /// `internals.js` decides.
    #[actix_web::test]
    async fn the_setting_overrides_internals() {
        let open = |v: bool| {
            let mut itm = Item::new();
            itm.set_bool("allow_self_registration", v);
            itm
        };
        let decide = |settings: Option<bool>, internals: Option<bool>| {
            let store = StoreMemory::with_collections(&["user"]);
            if let Some(v) = internals {
                store.set_internals(open(v));
            }
            let mut data = Data::new();
            data.rw = Box::new(store.clone());
            async move {
                if let Some(v) = settings {
                    store.set_settings(open(v)).await;
                }
                crate::server::signin::registration_open(&data).await
            }
        };

        assert!(decide(None, None).await, "open by default");
        assert!(!decide(None, Some(false)).await);
        assert!(!decide(Some(false), Some(true)).await);
        assert!(decide(Some(true), Some(false)).await);
    }

    /// `/gen_otp` must answer identically whether or not the account exists,
    /// otherwise it enumerates logins for anyone who asks.
    #[actix_web::test]
    async fn gen_otp_does_not_reveal_whether_an_account_exists() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", provisioned_admin());

        let existing = call(
            state_with(store.clone()),
            "/gen_otp",
            web::post().to(gen_otp),
            &[("username", "admin")],
        )
        .await;
        let missing = call(
            state_with(store.clone()),
            "/gen_otp",
            web::post().to(gen_otp),
            &[("username", "nobody")],
        )
        .await;

        assert_eq!(existing.succeeded, missing.succeeded);
        assert_eq!(existing.error, missing.error);
    }

    /// The code itself must be issued only to the account that exists, and
    /// must carry an expiry — a code without one is a permanent password.
    #[actix_web::test]
    async fn gen_otp_issues_a_code_with_an_expiry() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", provisioned_admin());
        let state = state_with(store.clone());

        call(
            state,
            "/gen_otp",
            web::post().to(gen_otp),
            &[("username", "admin")],
        )
        .await;

        let stored = store.peek("user", 1).unwrap();
        assert_ne!(stored.safe_str("otp", ""), "", "no code was issued");
        assert!(
            stored.safe_u64("otp_expires_at", 0) > now_ts(),
            "code was issued without a future expiry"
        );
        assert_eq!(stored.safe_u64("otp_attempts", u64::MAX), 0);
    }

    /// An account an operator has not activated has no OTP path at all: the
    /// code would be a credential for an account nobody has ever used.
    #[actix_web::test]
    async fn gen_otp_refuses_inactive_accounts() {
        let store = StoreMemory::with_collections(&["user"]);
        let mut inactive = provisioned_admin();
        inactive.set_bool("role_is_active", false);
        store.seed("user", inactive);
        let state = state_with(store.clone());

        let result = call(
            state,
            "/gen_otp",
            web::post().to(gen_otp),
            &[("username", "admin")],
        )
        .await;

        assert!(result.succeeded, "the refusal must not be visible");
        assert_eq!(
            store.peek("user", 1).unwrap().safe_str("otp", ""),
            "",
            "a code was issued to an inactive account"
        );
    }

    /// A second request inside the resend window must not roll a new code —
    /// otherwise the endpoint is both a mail cannon and a way to keep
    /// re-rolling a code that is being guessed.
    #[actix_web::test]
    async fn gen_otp_is_throttled() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", provisioned_admin());

        call(
            state_with(store.clone()),
            "/gen_otp",
            web::post().to(gen_otp),
            &[("username", "admin")],
        )
        .await;
        let first = store.peek("user", 1).unwrap().safe_str("otp", "");

        call(
            state_with(store.clone()),
            "/gen_otp",
            web::post().to(gen_otp),
            &[("username", "admin")],
        )
        .await;
        let second = store.peek("user", 1).unwrap().safe_str("otp", "");

        assert_eq!(first, second, "throttle did not hold");
    }

    // ---- /login ---------------------------------------------------------
    //
    // Written when the handler was restructured to let a directory have a
    // turn after the local check. Nothing here is about directories: it is
    // about everything that was already true staying true, which is the half
    // a refactor drops silently.

    /// An account with a real password hash on it.
    fn account_with_password(pw: &str) -> Item {
        let mut itm = provisioned_admin();
        let salt = crate::util::crypto::get_new_salt();
        itm.set_str("salt", &salt);
        itm.set_str(
            "password",
            &crate::util::crypto::get_password_hash(pw, &salt),
        );
        itm
    }

    async fn try_login(store: StoreMemory, username: &str, password: &str) -> ProcessResult {
        call(
            state_with(store),
            "/login",
            web::post().to(login),
            &[("username", username), ("password", password)],
        )
        .await
    }

    #[actix_web::test]
    async fn the_right_password_still_gets_in() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_password("hunter2"));
        assert!(try_login(store, "admin", "hunter2").await.succeeded);
    }

    #[actix_web::test]
    async fn the_wrong_password_still_does_not() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_password("hunter2"));
        let r = try_login(store, "admin", "hunter3").await;
        assert!(!r.succeeded);
        assert_eq!(r.error, "Invalid login/password");
    }

    /// The address is looked up by login or email, and both still work.
    #[actix_web::test]
    async fn an_email_is_still_a_way_to_name_yourself() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_password("hunter2"));
        assert!(
            try_login(store, "admin@example.org", "hunter2")
                .await
                .succeeded
        );
    }

    #[actix_web::test]
    async fn an_unknown_account_is_refused_the_same_way_a_wrong_password_is() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_password("hunter2"));
        let r = try_login(store, "nobody", "hunter2").await;
        assert!(!r.succeeded);
        // The same words, so the endpoint is not an account oracle.
        assert_eq!(r.error, "Invalid login/password");
    }

    #[actix_web::test]
    async fn a_deactivated_account_is_still_shut_out() {
        let store = StoreMemory::with_collections(&["user"]);
        let mut itm = account_with_password("hunter2");
        itm.set_bool("role_is_active", false);
        store.seed("user", itm);
        let r = try_login(store, "admin", "hunter2").await;
        assert!(!r.succeeded);
        assert_eq!(r.error, "User is inactive");
    }

    /// An account with no password — one made through a provider or a
    /// directory — must not be reachable by submitting nothing.
    #[actix_web::test]
    async fn an_account_with_no_password_cannot_be_entered_with_an_empty_one() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", provisioned_admin());
        assert!(!try_login(store.clone(), "admin", "").await.succeeded);
        assert!(!try_login(store, "admin", "anything").await.succeeded);
    }

    fn account_with_otp(code: &str, expires_at: u64, attempts: u64) -> Item {
        let mut itm = account_with_password("hunter2");
        itm.set_str("otp", code);
        itm.set_u64("otp_issued_at", now_ts());
        itm.set_u64("otp_expires_at", expires_at);
        itm.set_u64("otp_attempts", attempts);
        itm
    }

    #[actix_web::test]
    async fn a_live_one_time_code_still_works_in_place_of_the_password() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_otp("123456", now_ts() + 600, 0));
        assert!(try_login(store, "admin", "123456").await.succeeded);
    }

    /// The whole point of a one-time code.
    #[actix_web::test]
    async fn a_used_code_is_burned() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_otp("123456", now_ts() + 600, 0));

        assert!(try_login(store.clone(), "admin", "123456").await.succeeded);

        let after = store.peek("user", 1).expect("the account is still there");
        assert_eq!(after.safe_str("otp", ""), "");
        assert_eq!(after.safe_u64("otp_expires_at", 1), 0);
        assert!(after.safe_bool("logged_once", false));
        // And it really cannot be used again.
        assert!(!try_login(store, "admin", "123456").await.succeeded);
    }

    #[actix_web::test]
    async fn an_expired_code_is_not_a_credential() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_otp("123456", now_ts() - 1, 0));
        assert!(!try_login(store, "admin", "123456").await.succeeded);
    }

    #[actix_web::test]
    async fn a_code_that_has_been_guessed_at_too_often_is_not_a_credential() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed(
            "user",
            account_with_otp("123456", now_ts() + 600, OTP_MAX_ATTEMPTS),
        );
        assert!(!try_login(store, "admin", "123456").await.succeeded);
    }

    /// What makes the attempt limit above ever be reached.
    #[actix_web::test]
    async fn a_wrong_guess_at_a_live_code_is_counted() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_otp("123456", now_ts() + 600, 0));

        assert!(!try_login(store.clone(), "admin", "999999").await.succeeded);

        let after = store.peek("user", 1).expect("the account is still there");
        assert_eq!(after.safe_u64("otp_attempts", 0), 1);
        // …and the code itself survives the wrong guess, so the person still
        // typing the right one is not locked out by somebody else's mistake.
        assert_eq!(after.safe_str("otp", ""), "123456");
    }

    /// A wrong password is not a guess at a code, and must not consume one of
    /// the attempts of a code that is not being guessed at.
    #[actix_web::test]
    async fn a_wrong_password_with_no_code_outstanding_counts_nothing() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_password("hunter2"));

        assert!(!try_login(store.clone(), "admin", "hunter3").await.succeeded);

        let after = store.peek("user", 1).expect("the account is still there");
        assert_eq!(after.safe_u64("otp_attempts", 0), 0);
    }

    /// That an account exists and is switched off is not for whoever merely
    /// typed its name.
    #[actix_web::test]
    async fn a_deactivated_account_does_not_show_itself_to_a_wrong_password() {
        let store = StoreMemory::with_collections(&["user"]);
        let mut itm = account_with_password("hunter2");
        itm.set_bool("role_is_active", false);
        store.seed("user", itm);
        let there = try_login(store.clone(), "admin", "wrong").await;
        let not_there = try_login(store, "nobody", "wrong").await;
        assert!(!there.succeeded);
        assert_eq!(there.error, not_there.error);
    }

    /// Guesses sent together are still guesses: the limit holds for them as
    /// it does for guesses made one after another.
    #[actix_web::test]
    async fn guesses_made_together_are_all_counted() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_otp("123456", now_ts() + 600, 0));

        let tries = (0..20).map(|_| try_login(store.clone(), "admin", "999999"));
        for r in futures_util::future::join_all(tries).await {
            assert!(!r.succeeded);
        }

        let after = store.peek("user", 1).expect("the account is still there");
        assert_eq!(after.safe_u64("otp_attempts", 0), OTP_MAX_ATTEMPTS);
        assert!(!try_login(store, "admin", "123456").await.succeeded);
    }

    /// A one-time code lets one login in, also when two present it at once.
    #[actix_web::test]
    async fn a_code_presented_twice_at_once_works_once() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_otp("123456", now_ts() + 600, 0));

        let tries = (0..8).map(|_| try_login(store.clone(), "admin", "123456"));
        let ok = futures_util::future::join_all(tries)
            .await
            .iter()
            .filter(|r| r.succeeded)
            .count();
        assert_eq!(ok, 1);
    }

    /// Nobody has signed in yet at these three, so none of them holds more of
    /// a body than a sign-in form can need, whatever uploads are allowed.
    #[actix_web::test]
    async fn an_anonymous_form_is_small() {
        let store = StoreMemory::with_collections(&["user"]);
        store.seed("user", account_with_password("hunter2"));
        let big = "x".repeat(crate::util::multipart::ANONYMOUS_FORM_BYTES + 1);
        let r = try_login(store, "admin", &big).await;
        assert!(!r.succeeded);
        assert_eq!(r.error, "Malformed request");
    }
}
