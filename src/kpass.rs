//! A KeePass vault (.kdbx), opened with a master password and/or a key file.
//!
//! The file on disk stays the source of truth: entries are read for filling and written back to the same file.
//! The master password lives in memory for the session only; it is never written anywhere, and no plaintext copy of
//! the vault is made.
use std::path::{Path, PathBuf};

use keepass::config::DatabaseConfig;
use keepass::db::{Entry, Group, Value};
use keepass::{Database, DatabaseKey};

/// One login from the vault.
#[derive(Clone, Default)]
pub struct Item {
    pub title: String,
    pub user: String,
    pub pass: String,
    pub url: String,
    /// The folder it lives in, for the list in Settings.
    pub group: String,
}

pub struct Vault {
    db: Database,
    key: DatabaseKey,
    path: PathBuf,
}

fn field(e: &Entry, k: &str) -> String {
    e.get(k).unwrap_or_default().to_string()
}

fn walk(group: &Group, path: &str, out: &mut Vec<Item>) {
    let name = group.get_name().to_string();
    let here = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
    for e in group.entries() {
        out.push(Item {
            title: field(e, "Title"),
            user: field(e, "UserName"),
            pass: field(e, "Password"),
            url: field(e, "URL"),
            group: here.clone(),
        });
    }
    for g in group.groups() {
        walk(g, &here, out);
    }
}

fn put_field(e: &mut Entry, key: &str, value: &str) {
    e.fields.insert(key.to_string(), Value::Unprotected(value.to_string()));
}

impl Vault {
    /// Open a vault. `keyfile` is optional; a vault made with both needs both.
    pub fn open(path: &Path, password: &str, keyfile: Option<&Path>) -> Result<Vault, String> {
        let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut key = DatabaseKey::new().with_password(password);
        if let Some(k) = keyfile {
            let mut kf = std::fs::File::open(k).map_err(|e| e.to_string())?;
            key = key.with_keyfile(&mut kf).map_err(|e| e.to_string())?;
        }
        let db = Database::open(&mut file, key.clone()).map_err(|e| e.to_string())?;
        Ok(Vault { db, key, path: path.to_path_buf() })
    }

    /// A new, empty vault that is written to `path` on the first save.
    pub fn create(path: &Path, password: &str) -> Result<Vault, String> {
        let db = Database::new(DatabaseConfig::default());
        let key = DatabaseKey::new().with_password(password);
        Ok(Vault { db, key, path: path.to_path_buf() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Every login in the vault, in folder order.
    pub fn items(&self) -> Vec<Item> {
        let mut out = Vec::new();
        walk(&self.db.root, "", &mut out);
        out
    }

    /// The login whose address matches `url`: the entry's address contains the page's host, or the other way round.
    pub fn find(&self, url: &str) -> Option<Item> {
        let page = crate::store::host_of(url).to_ascii_lowercase();
        if page.is_empty() {
            return None;
        }
        let items = self.items();
        let same = |i: &&Item| {
            let h = crate::store::host_of(&i.url).to_ascii_lowercase();
            !i.pass.is_empty() && !h.is_empty() && (h == page || page.ends_with(&format!(".{h}")))
        };
        items.iter().find(same).cloned()
    }

    /// Add or update one login in the vault's root group and write the file back.
    pub fn put(&mut self, item: &Item) -> Result<(), String> {
        let mut found = false;
        for e in self.db.root.entries_mut() {
            if field(e, "Title") == item.title && field(e, "UserName") == item.user {
                put_field(e, "Password", &item.pass);
                put_field(e, "URL", &item.url);
                found = true;
                break;
            }
        }
        if !found {
            let mut e = Entry::new();
            put_field(&mut e, "Title", &item.title);
            put_field(&mut e, "UserName", &item.user);
            put_field(&mut e, "Password", &item.pass);
            put_field(&mut e, "URL", &item.url);
            self.db.root.add_child(e);
        }
        self.save()
    }

    /// Write the whole vault back to the same file, through a temporary file beside it so a failure cannot
    /// leave a half-written vault behind.
    pub fn save(&mut self) -> Result<(), String> {
        let tmp = self.path.with_extension("kdbx.new");
        {
            let mut out = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
            self.db.save(&mut out, self.key.clone()).map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_round_trip() {
        let path = std::env::temp_dir().join(format!("mero-kdbx-{}.kdbx", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let mut v = Vault::create(&path, "correct horse").unwrap();
            v.put(&Item {
                title: "Contoh".into(),
                user: "budi".into(),
                pass: "rahasia".into(),
                url: "https://contoh.test/masuk".into(),
                group: String::new(),
            })
            .unwrap();
        }
        let mut v = Vault::open(&path, "correct horse", None).unwrap();
        let items = v.items();
        assert_eq!(items.len(), 1);
        assert_eq!(
            (items[0].title.as_str(), items[0].user.as_str(), items[0].pass.as_str()),
            ("Contoh", "budi", "rahasia")
        );
        assert_eq!(v.find("https://contoh.test/login").map(|i| i.pass), Some("rahasia".to_string()));
        assert!(v.find("https://lain.test/").is_none());
        v.put(&Item {
            title: "Kedua".into(),
            user: "siti".into(),
            pass: "lain".into(),
            url: "https://kedua.test/".into(),
            group: String::new(),
        })
        .unwrap();
        let again = Vault::open(&path, "correct horse", None).unwrap();
        assert_eq!(again.items().len(), 2);
        assert!(Vault::open(&path, "salah", None).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
