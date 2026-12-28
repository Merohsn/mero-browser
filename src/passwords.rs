//! Import passwords from a CSV file exported by a browser or password manager.
//!
//! They go into the web engine's own password store, in Mero Browser's profile, encrypted exactly as the engine does it,
//! so that filling them in keeps working as with passwords saved in Mero Browser. The engine must be off while writing.
//! Mero Browser never reads passwords out of other browsers: the user exports the file there.

use std::path::Path;

pub struct Login {
    /// Scheme, host, and port with a closing slash, for example `https://example.com/`.
    site: String,
    user: String,
    pass: String,
}

/// The rows of a CSV file (RFC 4180: fields may be quoted and may contain line breaks).
fn csv(text: &str) -> Vec<Vec<String>> {
    let (mut out, mut row, mut cell) = (vec![], vec![], String::new());
    let mut quoted = false;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                it.next();
                cell.push('"');
            }
            '"' if quoted => quoted = false,
            _ if quoted => cell.push(c),
            '"' if cell.is_empty() => quoted = true,
            ',' => row.push(std::mem::take(&mut cell)),
            '\r' if it.peek() == Some(&'\n') => {}
            '\n' => {
                row.push(std::mem::take(&mut cell));
                out.push(std::mem::take(&mut row));
            }
            _ => cell.push(c),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        out.push(row);
    }
    out
}

/// The site a password belongs to. Only websites: entries for Android apps have no page to fill in.
fn site(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let port = match scheme.as_str() {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.to_ascii_lowercase();
    let host = host.strip_suffix(port).unwrap_or(&host);
    // The engine stores international names in their ASCII form, which is also how browsers export them.
    let ok = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || "-._:[]".contains(c));
    ok.then(|| format!("{scheme}://{host}/"))
}

/// Passwords in an exported file, and how many rows were skipped. None: not a password file.
pub fn read(raw: &[u8]) -> Option<(Vec<Login>, usize)> {
    let text = String::from_utf8_lossy(raw);
    let mut rows = csv(text.trim_start_matches('\u{FEFF}')).into_iter();
    let head: Vec<String> = rows.next()?.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    let col = |names: &[&str]| names.iter().find_map(|n| head.iter().position(|h| h == n));
    // Chrome, Edge, Brave, Opera, Firefox, Safari, Bitwarden, LastPass, 1Password, KeePassXC.
    let u = col(&["url", "login_uri", "website", "web site"])?;
    let n = col(&["username", "login_username", "user name", "login name"])?;
    let p = col(&["password", "login_password"])?;
    let mut seen = std::collections::HashSet::new();
    let (mut out, mut skipped) = (vec![], 0);
    for r in rows.filter(|r| r.iter().any(|c| !c.is_empty())) {
        let get = |i: usize| r.get(i).map_or("", |s| s.as_str());
        match site(get(u)) {
            Some(site) if !get(p).is_empty() => {
                if seen.insert((site.clone(), get(n).to_string())) {
                    out.push(Login { site, user: get(n).into(), pass: get(p).into() });
                }
            }
            _ => skipped += 1,
        }
    }
    Some((out, skipped))
}

/// AES-256-GCM in the engine's format: "v10", nonce, encrypted text, tag.
fn seal(key: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    use windows::Win32::Security::Cryptography::*;
    let mut nonce = [0u8; 12];
    unsafe { BCryptGenRandom(None, &mut nonce, BCRYPT_USE_SYSTEM_PREFERRED_RNG).ok().ok()? };
    Some([b"v10".as_slice(), &nonce, &gcm(key, &nonce, text)?].concat())
}

/// The key that seals this profile's passwords: the engine's Local State, unwrapped with DPAPI for this Windows
/// account.
fn key(engine: &Path) -> Option<[u8; 32]> {
    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(engine.join("Local State")).ok()?).ok()?;
    let raw = crate::crx::unb64(state["os_crypt"]["encrypted_key"].as_str()?)?;
    let key = crate::store::unprotect(raw.strip_prefix(b"DPAPI")?)?;
    key.try_into().ok()
}

/// AES-256-GCM: ciphertext with the tag after it.
fn gcm(key: &[u8], nonce: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    use windows::Win32::Security::Cryptography::*;
    let mut tag = [0u8; 16];
    let mut out = vec![0u8; text.len()];
    unsafe {
        let mut k = BCRYPT_KEY_HANDLE::default();
        BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &mut k, None, key, 0).ok().ok()?;
        let mut n = [0u8; 12];
        n.copy_from_slice(nonce);
        let info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: 1,
            pbNonce: n.as_mut_ptr(),
            cbNonce: 12,
            pbTag: tag.as_mut_ptr(),
            cbTag: 16,
            ..Default::default()
        };
        let mut wrote = 0;
        let r = BCryptEncrypt(k, Some(text), Some(&info as *const _ as *const _), None, Some(&mut out), &mut wrote, BCRYPT_FLAGS(0));
        let _ = BCryptDestroyKey(k);
        r.ok().ok()?;
    }
    Some([out, tag.to_vec()].concat())
}

/// The reverse of `gcm`; None when the tag does not match, so a wrong key never yields text.
fn gcm_open(key: &[u8], nonce: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    use windows::Win32::Security::Cryptography::*;
    if sealed.len() < 16 {
        return None;
    }
    let (body, tag) = sealed.split_at(sealed.len() - 16);
    let mut tag = tag.to_vec();
    let mut n = [0u8; 12];
    n.copy_from_slice(nonce);
    let mut out = vec![0u8; body.len()];
    unsafe {
        let mut k = BCRYPT_KEY_HANDLE::default();
        BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &mut k, None, key, 0).ok().ok()?;
        let info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: 1,
            pbNonce: n.as_mut_ptr(),
            cbNonce: 12,
            pbTag: tag.as_mut_ptr(),
            cbTag: 16,
            ..Default::default()
        };
        let mut wrote = 0;
        let r = BCryptDecrypt(k, Some(body), Some(&info as *const _ as *const _), None, Some(&mut out), &mut wrote, BCRYPT_FLAGS(0));
        let _ = BCryptDestroyKey(k);
        r.ok().ok()?;
        out.truncate(wrote as usize);
    }
    Some(out)
}

/// One remembered form entry: what kind it is ("field", "name", "email", "phone", "address"), the field's name
/// when it has one, and the value.
pub struct Field {
    pub kind: String,
    pub name: String,
    pub value: String,
}

/// The form entries this profile remembers: the field values the engine keeps (sealed, like the passwords) and the
/// name, email, phone and address rows it offers when a form asks for them (those it keeps as plain text).
pub fn fields(engine: &Path) -> Option<(Vec<Field>, usize)> {
    let file = engine.join("Default").join("Web Data");
    if !file.exists() {
        return None;
    }
    let key = key(engine)?;
    let copy = std::env::temp_dir().join(format!("mero-isian-{}.db", std::process::id()));
    std::fs::copy(&file, &copy).ok()?;
    // Each query stands alone: a table this engine version does not have is skipped, not guessed at.
    let ask = |sql: &str, n: i32| crate::shell::query(&copy, sql, n).unwrap_or_default();
    let (mut out, mut failed) = (Vec::new(), 0);
    for r in ask("SELECT name, hex(value) FROM autofill", 2) {
        let hex = &r[1];
        let blob: Option<Vec<u8>> = (0..hex.len() / 2).map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()).collect();
        let plain = match blob.as_deref() {
            Some(b) if b.starts_with(b"v10") && b.len() > 15 => gcm_open(&key, &b[3..15], &b[15..]),
            other => other.map(<[u8]>::to_vec),
        };
        match plain.and_then(|b| String::from_utf8(b).ok()) {
            Some(v) if !v.is_empty() => out.push(Field { kind: "field".into(), name: r[0].clone(), value: v }),
            Some(_) => {}
            None => failed += 1,
        }
    }
    // The rows offered when a form asks for a name, an email, a phone number or an address.
    for (kind, sql) in [
        ("name", "SELECT full_name FROM autofill_profile_names"),
        ("email", "SELECT email FROM autofill_profile_emails"),
        ("phone", "SELECT number FROM autofill_profile_phones"),
        ("street_address", "SELECT street_address FROM autofill_profiles"),
        ("city", "SELECT city FROM autofill_profiles"),
        ("state", "SELECT state FROM autofill_profiles"),
        ("zipcode", "SELECT zipcode FROM autofill_profiles"),
        ("country_code", "SELECT country_code FROM autofill_profiles"),
    ] {
        for r in ask(sql, 1) {
            if let Some(v) = r.first().filter(|v| !v.trim().is_empty()) {
                // An address row names its part, so it can be put back where it came from.
                let (kind, name) = if sql.contains("autofill_profiles") { ("address", kind.to_string()) } else { (kind, String::new()) };
                out.push(Field { kind: kind.into(), name, value: v.clone() });
            }
        }
    }
    // Current engines keep the same rows in `addresses` and `address_type_tokens`: one row per part, the part named
    // by the field type it fills. The numbers are Chromium's own field types.
    for r in ask("SELECT type, value FROM address_type_tokens", 2) {
        let (kind, part) = match r[0].parse::<u32>().unwrap_or(0) {
            3 | 5 | 7 => ("name", ""),
            9 => ("email", ""),
            14 => ("phone", ""),
            77 => ("address", "street_address"),
            33 => ("address", "city"),
            34 => ("address", "state"),
            35 => ("address", "zipcode"),
            36 => ("address", "country_code"),
            _ => continue,
        };
        if !r[1].trim().is_empty() {
            out.push(Field { kind: kind.into(), name: part.into(), value: r[1].clone() });
        }
    }
    let _ = std::fs::remove_file(&copy);
    Some((out, failed))
}

/// The rows of a form-entry table written by `fields_csv`.
pub fn fields_from_csv(raw: &[u8]) -> Vec<Field> {
    let text = String::from_utf8_lossy(raw);
    let mut out = Vec::new();
    for (i, r) in csv(text.trim_start_matches('\u{feff}')).into_iter().enumerate() {
        if r.len() < 3 || r[2].trim().is_empty() {
            continue;
        }
        if i == 0 && r[0].trim().eq_ignore_ascii_case("kind") {
            continue;
        }
        out.push(Field { kind: r[0].trim().to_ascii_lowercase(), name: r[1].clone(), value: r[2].clone() });
    }
    out
}

/// A SQL text literal.
fn text(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// A SQL blob literal.
fn hex(b: &[u8]) -> String {
    b.iter().fold(String::from("x'"), |s, b| s + &format!("{b:02x}")) + "'"
}

/// (name, must have a value, has a default) for each column of a table. Empty when the table is not there.
fn columns(db: &Path, table: &str) -> Vec<(String, bool, bool)> {
    let sql = format!("SELECT name, \"notnull\", dflt_value IS NOT NULL FROM pragma_table_info('{table}')");
    crate::shell::query(db, &sql, 3)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.len() == 3 && !r[0].is_empty())
        .map(|r| (r[0].clone(), r[1] == "1", r[2] == "1"))
        .collect()
}

/// One row, into the columns this code knows. None when the table has a column that must have a value and this
/// code does not know what belongs there: a table is skipped rather than filled with a guess.
fn insert(db: &Path, table: &str, given: &[(&str, String)]) -> Option<()> {
    let cols = columns(db, table);
    if cols.is_empty() {
        return None;
    }
    for (name, notnull, has_default) in &cols {
        let known = given.iter().any(|(n, _)| n == name);
        if *notnull && !has_default && !known {
            return None;
        }
    }
    let mut names = Vec::new();
    let mut values = Vec::new();
    for (n, v) in given {
        if cols.iter().any(|(c, ..)| c == n) {
            names.push(n.to_string());
            values.push(v.clone());
        }
    }
    if names.is_empty() {
        return None;
    }
    let sql = format!("INSERT OR IGNORE INTO {table} ({}) VALUES ({})", names.join(","), values.join(","));
    crate::shell::query(db, &sql, 0).map(|_| ())
}

/// Write form entries back into the engine's store. Returns how many rows were written and how many were skipped
/// because their table could not be mapped. Nothing is guessed at: a table with a column this code does not know
/// is left alone.
pub fn add_fields(engine: &Path, list: &[Field]) -> Option<(usize, usize)> {
    use windows::Win32::Security::Cryptography::*;
    let file = engine.join("Default").join("Web Data");
    if !file.exists() {
        return None;
    }
    let key = key(engine)?;
    let mut raw = [0u8; 16];
    unsafe { BCryptGenRandom(None, &mut raw, BCRYPT_USE_SYSTEM_PREFERRED_RNG).ok().ok()? };
    let guid = raw.iter().fold(String::new(), |s, b| s + &format!("{b:02x}"));
    let now = (crate::store::now() + 11_644_473_600) * 1_000_000;
    let mut done = 0;
    let mut skipped = 0;
    for f in list.iter().filter(|f| f.kind == "field") {
        if f.name.is_empty() {
            skipped += 1;
            continue;
        }
        let wrote = seal(&key, f.value.as_bytes()).and_then(|b| {
            insert(
                &file,
                "autofill",
                &[
                    ("name", text(&f.name)),
                    ("value", hex(&b)),
                    ("value_lower", text(&f.value.to_lowercase())),
                    ("date_created", now.to_string()),
                    ("date_last_used", "0".into()),
                    ("count", "1".into()),
                ],
            )
        });
        match wrote {
            Some(()) => done += 1,
            None => skipped += 1,
        }
    }
    // The name, email, phone and address rows hang off one profile row, so that row goes in first.
    let part = |k: &str| list.iter().find(|f| f.kind == "address" && f.name == k).map(|f| f.value.clone()).unwrap_or_default();
    let profile = insert(
        &file,
        "autofill_profiles",
        &[
            ("guid", text(&guid)),
            ("company_name", text("")),
            ("street_address", text(&part("street_address"))),
            ("dependent_locality", text("")),
            ("city", text(&part("city"))),
            ("state", text(&part("state"))),
            ("zipcode", text(&part("zipcode"))),
            ("sorting_code", text("")),
            ("country_code", text(&part("country_code"))),
            ("use_count", "0".into()),
            ("use_date", "0".into()),
            ("date_modified", now.to_string()),
            ("language_code", text("")),
            ("label", text("")),
            ("initial_company_name", text("")),
        ],
    )
    .is_some();
    for f in list.iter().filter(|f| f.kind != "field" && f.kind != "address") {
        let wrote = profile
            && match f.kind.as_str() {
                "name" => insert(&file, "autofill_profile_names", &[("guid", text(&guid)), ("full_name", text(&f.value))]),
                "email" => insert(&file, "autofill_profile_emails", &[("guid", text(&guid)), ("email", text(&f.value))]),
                "phone" => insert(&file, "autofill_profile_phones", &[("guid", text(&guid)), ("number", text(&f.value))]),
                _ => None,
            }
            .is_some();
        match wrote {
            true => done += 1,
            false => skipped += 1,
        }
    }
    // Address parts travel in the profile row above; each one counts once it is in.
    let parts = list.iter().filter(|f| f.kind == "address").count();
    if profile {
        done += parts;
    } else {
        skipped += parts;
    }
    Some((done, skipped))
}

/// The form entries as a plain readable table: kind, name, value.
pub fn fields_csv(list: &[Field]) -> String {
    let cell = |s: &str| if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() };
    let mut out = String::from("\u{feff}kind,name,value\r\n");
    for f in list {
        out.push_str(&format!("{},{},{}\r\n", cell(&f.kind), cell(&f.name), cell(&f.value)));
    }
    out
}

/// The passwords saved in this profile, and how many could not be opened (a newer engine format).
/// The engine keeps the database open, so a copy is read instead.
pub fn saved(engine: &Path) -> Option<(Vec<Login>, usize)> {
    let file = engine.join("Default").join("Login Data");
    if !file.exists() {
        return None;
    }
    let key = key(engine)?;
    let copy = std::env::temp_dir().join(format!("mero-sandi-{}.db", std::process::id()));
    std::fs::copy(&file, &copy).ok()?;
    let rows = crate::shell::query(
        &copy,
        "SELECT origin_url, username_value, hex(password_value) FROM logins WHERE blacklisted_by_user = 0 ORDER BY origin_url",
        3,
    );
    let _ = std::fs::remove_file(&copy);
    let (mut out, mut failed) = (Vec::new(), 0);
    for row in rows.unwrap_or_default() {
        let hex = row.get(2).map(String::as_str).unwrap_or("");
        let blob: Option<Vec<u8>> = (0..hex.len() / 2).map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()).collect();
        // "v10" then the nonce; anything else (a newer, app-bound format) is counted, never guessed at.
        let pass = blob
            .as_deref()
            .filter(|b| b.starts_with(b"v10") && b.len() > 15)
            .and_then(|b| gcm_open(&key, &b[3..15], &b[15..]))
            .and_then(|p| String::from_utf8(p).ok());
        match pass {
            Some(pass) => out.push(Login { site: row[0].clone(), user: row[1].clone(), pass }),
            None => failed += 1,
        }
    }
    Some((out, failed))
}

/// The logins as a CSV table, the shape Chrome, Edge and Firefox export, so it imports anywhere.
fn table(list: &[Login]) -> String {
    let cell = |s: &str| if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() };
    let mut out = String::from("name,url,username,password\r\n");
    for l in list {
        let name = crate::store::host_of(&l.site);
        out.push_str(&format!("{},{},{},{}\r\n", cell(name), cell(&l.site), cell(&l.user), cell(&l.pass)));
    }
    out
}

/// PBKDF2-HMAC-SHA256 through the system library, so no new dependency and no hand-written crypto.
fn derive(phrase: &[u8], salt: &[u8], rounds: u64) -> Option<[u8; 32]> {
    use std::ffi::c_void;
    use windows::core::{s, w};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    let lib = unsafe { LoadLibraryExW(w!("bcrypt.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok()?;
    type Open = unsafe extern "system" fn(*mut *mut c_void, *const u16, *const u16, u32) -> i32;
    type Derive = unsafe extern "system" fn(*mut c_void, *const u8, u32, *const u8, u32, u64, *mut u8, u32, u32) -> i32;
    type Close = unsafe extern "system" fn(*mut c_void) -> i32;
    let open: Open = unsafe { std::mem::transmute(GetProcAddress(lib, s!("BCryptOpenAlgorithmProvider"))?) };
    let kdf: Derive = unsafe { std::mem::transmute(GetProcAddress(lib, s!("BCryptDeriveKeyPBKDF2"))?) };
    let close: Close = unsafe { std::mem::transmute(GetProcAddress(lib, s!("BCryptCloseAlgorithmProvider"))?) };
    let mut h = std::ptr::null_mut();
    // BCRYPT_SHA256_ALGORITHM with BCRYPT_ALG_HANDLE_HMAC_FLAG (0x8).
    if unsafe { open(&mut h, w!("SHA256").as_ptr(), std::ptr::null(), 0x8) } != 0 {
        return None;
    }
    let mut key = [0u8; 32];
    let r = unsafe { kdf(h, phrase.as_ptr(), phrase.len() as u32, salt.as_ptr(), salt.len() as u32, rounds, key.as_mut_ptr(), 32, 0) };
    let _ = unsafe { close(h) };
    (r == 0).then_some(key)
}

/// A vault file: a small readable header, then the CSV table sealed with a key derived from the password.
/// Nothing in it is plaintext except the format name and the parameters.
pub fn vault(list: &[Login], phrase: &str) -> Option<Vec<u8>> {
    use windows::Win32::Security::Cryptography::*;
    const ROUNDS: u64 = 600_000;
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 12]);
    unsafe {
        BCryptGenRandom(None, &mut salt, BCRYPT_USE_SYSTEM_PREFERRED_RNG).ok().ok()?;
        BCryptGenRandom(None, &mut nonce, BCRYPT_USE_SYSTEM_PREFERRED_RNG).ok().ok()?;
    }
    let key = derive(phrase.as_bytes(), &salt, ROUNDS)?;
    let sealed = gcm(&key, &nonce, table(list).as_bytes())?;
    Some(
        format!(
            "Mero Browser passwords\nformat 1\nkdf pbkdf2-sha256 {ROUNDS}\nsalt {}\nnonce {}\ndata {}\n",
            crate::crx::b64(&salt),
            crate::crx::b64(&nonce),
            crate::crx::b64(&sealed)
        )
        .into_bytes(),
    )
}

/// The logins in a vault file written by `vault`. None when the password is wrong or the file is not one.
pub fn unvault(raw: &[u8], phrase: &str) -> Option<Vec<Login>> {
    let text = String::from_utf8_lossy(raw);
    let mut rounds = 0u64;
    let (mut salt, mut nonce, mut data) = (Vec::new(), Vec::new(), Vec::new());
    for line in text.lines() {
        let (k, v) = line.split_once(' ').unwrap_or((line, ""));
        match k {
            "kdf" => rounds = v.split_whitespace().last()?.parse().ok()?,
            "salt" => salt = crate::crx::unb64(v.trim())?,
            "nonce" => nonce = crate::crx::unb64(v.trim())?,
            "data" => data = crate::crx::unb64(v.trim())?,
            _ => {}
        }
    }
    if rounds == 0 || salt.len() != 16 || nonce.len() != 12 || data.is_empty() {
        return None;
    }
    let key = derive(phrase.as_bytes(), &salt, rounds)?;
    let plain = gcm_open(&key, &nonce, &data)?;
    read(&plain).map(|(list, _)| list)
}

/// True when the file is a vault written by `vault`.
pub fn is_vault(raw: &[u8]) -> bool {
    raw.starts_with(b"Mero Browser passwords")
}

/// Add the passwords to the profile in `engine` (the `EBWebView` folder). A login that is already there keeps its
/// password. Returns how many were added; None when the store cannot be used.
pub fn add(engine: &Path, list: &[Login]) -> Option<usize> {
    let file = engine.join("Default").join("Login Data");
    let key = key(engine)?;
    if !file.exists() {
        return None;
    }
    // Everything is passed as hexadecimal, so no text from the file can end up as part of the command.
    let hex = |b: &[u8]| b.iter().fold(String::from("x'"), |s, b| s + &format!("{b:02x}")) + "'";
    let count = || crate::shell::query(&file, "SELECT count(*) FROM logins", 1)?.first()?.first()?.parse::<usize>().ok();
    let before = count()?;
    let now = (crate::store::now() + 11_644_473_600) * 1_000_000; // microseconds since 1601
    for part in list.chunks(200) {
        let rows: Option<Vec<String>> = part
            .iter()
            .map(|l| Some(format!("({},{},{})", hex(l.site.as_bytes()), hex(l.user.as_bytes()), hex(&seal(&key, l.pass.as_bytes())?))))
            .collect();
        let sql = format!(
            "WITH v(s,u,p) AS (VALUES {}) INSERT OR IGNORE INTO logins (origin_url, action_url, username_element, \
             username_value, password_element, password_value, submit_element, signon_realm, date_created, \
             blacklisted_by_user, scheme, password_type, times_used, form_data, display_name, icon_url, \
             federation_url, skip_zero_click, generation_upload_status, possible_username_pairs, \
             date_password_modified) SELECT CAST(s AS TEXT), '', '', CAST(u AS TEXT), '', p, '', CAST(s AS TEXT), \
             {now}, 0, 0, 0, 0, x'', '', '', '', 0, 0, x'', {now} FROM v WHERE NOT EXISTS (SELECT 1 FROM logins l \
             WHERE l.signon_realm = CAST(s AS TEXT) AND l.username_value = CAST(u AS TEXT) AND l.blacklisted_by_user = 0)",
            rows?.join(",")
        );
        crate::shell::query(&file, &sql, 0)?;
    }
    count()?.checked_sub(before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_exports() {
        let chrome = b"\xEF\xBB\xBFname,url,username,password,note\r\na,https://Contoh.test:443/login?x=1,budi,\"a,\"\"b\",\r\n\
            b,android://x@com.app/,budi,z,\r\nc,http://localhost:8080,,\"dua\nbaris\",\r\nd,https://contoh.test/lain,budi,ganda,\r\n";
        let (v, skipped) = read(chrome).unwrap();
        let got: Vec<_> = v.iter().map(|l| (l.site.as_str(), l.user.as_str(), l.pass.as_str())).collect();
        assert_eq!(got, [("https://contoh.test/", "budi", "a,\"b"), ("http://localhost:8080/", "", "dua\nbaris")]);
        assert_eq!(skipped, 1);
        assert_eq!(read(b"folder,login_uri,login_username,login_password\n,https://a.b,u,p").unwrap().0.len(), 1);
        assert!(read(b"<html></html>").is_none() && read(b"").is_none() && read(b"url,title\nhttps://a.b,x").is_none());
        assert_eq!(site("https://user:x@a.b/"), Some("https://a.b/".into()));
        assert_eq!(site("https://a'b.c/"), None);
    }

    #[test]
    fn vault_round_trip() {
        let list = vec![
            Login { site: "https://a.test/".into(), user: "budi".into(), pass: "rahasia, \"x\"".into() },
            Login { site: "https://b.test/".into(), user: String::new(), pass: "dua\nbaris".into() },
        ];
        let file = vault(&list, "kata sandi uji").unwrap();
        assert!(is_vault(&file) && !String::from_utf8_lossy(&file).contains("rahasia"));
        let back = unvault(&file, "kata sandi uji").unwrap();
        let got: Vec<_> = back.iter().map(|l| (l.site.as_str(), l.user.as_str(), l.pass.as_str())).collect();
        assert_eq!(got, [("https://a.test/", "budi", "rahasia, \"x\""), ("https://b.test/", "", "dua\nbaris")]);
        assert!(unvault(&file, "salah").is_none());
        assert!(!is_vault(b"name,url,username,password\r\n"));
    }

    #[test]
    fn seals_like_the_engine() {
        let a = seal(&[7; 32], b"rahasia").unwrap();
        assert!(a.starts_with(b"v10") && a.len() == 3 + 12 + 7 + 16);
        assert_ne!(a, seal(&[7; 32], b"rahasia").unwrap());
    }
}
