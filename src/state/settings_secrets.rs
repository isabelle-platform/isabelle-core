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

//! Secrets that arrive in the settings, moved into the secret store.
//!
//! The settings are one plain document, and every backup or copy of the
//! data directory carries it. No password may stay in it. Any client can
//! still send one — an older screen, a script, an API call — so the server
//! takes it out on the way in, on every write and once at start for what
//! older versions left behind, instead of trusting each screen to do so.
//!
//! An empty value is a field nobody typed into, never "remove the
//! password": a screen that cannot read the stored secret sends it back
//! empty, and that must not wipe what is stored.

use crate::state::secrets::SecretStore;
use isabelle_dm::data_model::item::Item;
use std::io;

/// The store entry that holds the mail login and password.
pub const SMTP_SECRET: &str = "global.smtp";

/// The store entry that holds the Google OAuth client JSON.
pub const GCAL_SECRET: &str = "global.gcal";

/// The field of [`GCAL_SECRET`] that holds the client JSON.
pub const GCAL_CLIENT_FIELD: &str = "client_json";

/// Settings keys that must never be stored in the settings.
pub const SECRET_SETTINGS: [&str; 3] = ["smtp_login", "smtp_password", "sync_google_creds"];

/// Take the secrets out of `settings` and put them into `store`.
///
/// Returns whether `settings` changed, so a caller at start knows whether to
/// write it back. On an error nothing is removed from `settings`: the only
/// copy of a password is not dropped before a second one exists.
pub fn adopt(settings: &mut Item, store: &mut SecretStore) -> io::Result<bool> {
    if !SECRET_SETTINGS
        .iter()
        .any(|k| settings.strs.contains_key(*k))
    {
        return Ok(false);
    }

    let login = settings.safe_str("smtp_login", "").trim().to_string();
    let password = settings.safe_str("smtp_password", "").trim().to_string();
    if !login.is_empty() || !password.is_empty() {
        let existing = store.get_by_name(SMTP_SECRET);
        let mut itm = existing.clone().unwrap_or_else(Item::new);
        if existing.is_none() {
            itm.id = u64::MAX;
            itm.set_str("name", SMTP_SECRET);
        }
        if !login.is_empty() {
            itm.set_str("login", &login);
        }
        if !password.is_empty() {
            itm.set_str("password", &password);
        }
        store.set(&itm, false)?;
    }

    let client = settings
        .safe_str("sync_google_creds", "")
        .trim()
        .to_string();
    if !client.is_empty() {
        let existing = store.get_by_name(GCAL_SECRET);
        let mut itm = existing.clone().unwrap_or_else(Item::new);
        if existing.is_none() {
            itm.id = u64::MAX;
            itm.set_str("name", GCAL_SECRET);
        }
        itm.set_str(GCAL_CLIENT_FIELD, &client);
        store.set(&itm, false)?;
    }

    for k in SECRET_SETTINGS {
        settings.strs.remove(k);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn store(dir: &tempfile::TempDir) -> SecretStore {
        SecretStore::open(&dir.path().join("k"), &dir.path().join("s.enc")).unwrap()
    }

    fn settings(pairs: &[(&str, &str)]) -> Item {
        let mut s = Item::new();
        s.set_str("smtp_server", "smtp.example.com");
        for (k, v) in pairs {
            s.set_str(k, v);
        }
        s
    }

    #[test]
    fn a_mail_password_in_the_settings_moves_into_the_store() {
        let dir = tempdir().unwrap();
        let mut st = store(&dir);
        let mut s = settings(&[("smtp_login", "bot"), ("smtp_password", "pw1")]);

        assert!(adopt(&mut s, &mut st).unwrap());

        assert!(!s.strs.contains_key("smtp_login"));
        assert!(!s.strs.contains_key("smtp_password"));
        assert_eq!(s.safe_str("smtp_server", ""), "smtp.example.com");
        let e = st.get_by_name(SMTP_SECRET).unwrap();
        assert_eq!(e.safe_str("login", ""), "bot");
        assert_eq!(e.safe_str("password", ""), "pw1");
    }

    #[test]
    fn an_empty_field_keeps_the_stored_password() {
        let dir = tempdir().unwrap();
        let mut st = store(&dir);
        adopt(
            &mut settings(&[("smtp_login", "bot"), ("smtp_password", "pw1")]),
            &mut st,
        )
        .unwrap();

        // A screen that never saw the password sends it back empty, with a
        // new login.
        let mut s = settings(&[("smtp_login", "bot2"), ("smtp_password", "")]);
        assert!(adopt(&mut s, &mut st).unwrap());

        let e = st.get_by_name(SMTP_SECRET).unwrap();
        assert_eq!(e.safe_str("login", ""), "bot2");
        assert_eq!(e.safe_str("password", ""), "pw1");
        assert!(!s.strs.contains_key("smtp_password"));
    }

    #[test]
    fn the_google_client_moves_into_the_store() {
        let dir = tempdir().unwrap();
        let mut st = store(&dir);
        let mut s = settings(&[("sync_google_creds", "{\"installed\":{}}")]);

        assert!(adopt(&mut s, &mut st).unwrap());

        assert!(!s.strs.contains_key("sync_google_creds"));
        let e = st.get_by_name(GCAL_SECRET).unwrap();
        assert_eq!(e.safe_str(GCAL_CLIENT_FIELD, ""), "{\"installed\":{}}");
    }

    #[test]
    fn settings_without_secrets_are_left_alone() {
        let dir = tempdir().unwrap();
        let mut st = store(&dir);
        let mut s = settings(&[]);

        assert!(!adopt(&mut s, &mut st).unwrap());
        assert!(st.get_by_name(SMTP_SECRET).is_none());
        assert_eq!(s.safe_str("smtp_server", ""), "smtp.example.com");
    }
}
