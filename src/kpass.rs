//! A KeePass vault (.kdbx), opened with a master password and/or a key file.
//!
//! The file on disk stays the source of truth: entries are read for filling and written back to the same file.
//! The master password lives in memory for the session only; it is never written anywhere, and no plaintext copy of
//! the vault is made.
use std::path::{Path, PathBuf};

use keepass::db::{Entry, Group};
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

fn text(e: &Entry, k: &str) -> String {
    e.get(k).map(|v| v.to_string()).unwrap_or_default()
}

fn walk(group: &Group, path: &str, out: &mut Vec<Item>) {
    let here = if path.is_empty() { group.name.clone() } else { format!("{path}/{}", group.name) };
    for e in &group.entries {
        out.push(Item {
            title: text(e, "Title"),
            user: text(e, "UserName"),
            pass: text(e, "Password"),
            url: text(e, "URL"),
            group: here.clone(),
        });
    }
    for g in &group.groups {
        walk(g, &here, out);
    }
}

impl Vault {
    /// Open a vault. `keyfile` is optional; a vault made with both needs both.
    pub fn open(path: &Path, password: &str, keyfile: Option<&Path>) -> Result<Vault, String> {
        let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut key = DatabaseKey::new().with_password(password);
        if let Some(k) = keyfile {
            key = key.with_keyfile(&mut std::fs::File::open(k).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        }
        let db = Database::open(&mut file, key.clone()).map_err(|e| e.to_string())?;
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

    /// The login whose address matches `url`: same site, or the entry's host is the page's host.
    pub fn find(&self, url: &str) -> Option<Item> {
        let page = crate::store::host_of(url).to_ascii_lowercase();
        if page.is_empty() {
            return None;
        }
        let items = self.items();
        items
            .iter()
            .find(|i| !i.pass.is_empty() && i.url.to_ascii_lowercase().contains(&page))
            .or_else(|| items.iter().find(|i| !i.pass.is_empty() && page.contains(&crate::store::host_of(&i.url).to_ascii_lowercase())))
            .cloned()
    }

    /// Add or update one login in the vault's root group and write the file back.
    pub fn put(&mut self, item: &Item) -> Result<(), String> {
        let root = &mut self.db.root;
        let existing = root.entries.iter_mut().find(|e| {
            e.get("Title").map(|v| v.to_string()).unwrap_or_default() == item.title
                && e.get("UserName").map(|v| v.to_string()).unwrap_or_default() == item.user
        });
        match existing {
            Some(e) => {
                e.set("Password", item.pass.as_str());
                e.set("URL", item.url.as_str());
            }
            None => {
                let mut e = Entry::new();
                e.set("Title", item.title.as_str());
                e.set("UserName", item.user.as_str());
                e.set("Password", item.pass.as_str());
                e.set("URL", item.url.as_str());
                root.entries.push(e);
            }
        }
        self.save()
    }

    /// Write the whole vault back to the same file, through a temporary file next to it so a failure cannot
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

    /// The vault the test makes lives in the temporary folder and is deleted afterwards.
    #[test]
    fn buat_buka_simpan() {
        let path = std::env::temp_dir().join(format!("mero-kdbx-{}.kdbx", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let mut file = std::fs::File::create(&path).unwrap();
            let key = DatabaseKey::new().with_password("kata sandi uji");
            let mut db = Database::create(&mut file, key).unwrap();
            db.root.entries.push(Entry::new());
            db.root.entries[0].set("Title", "Contoh");
            db.root.entries[0].set("UserName", "budi");
            db.root.entries[0].set("Password", "rahasia");
            db.root.entries[0].set("URL", "https://contoh.test/");
            db.save(&mut file, DatabaseKey::new().with_password("kata sandi uji")).unwrap();
        }
        let mut v = Vault::open(&path, "kata sandi uji", None).unwrap();
        let items = v.items();
        assert_eq!(items.len(), 1);
        assert_eq!((items[0].title.as_str(), items[0].user.as_str(), items[0].pass.as_str()), ("Contoh", "budi", "rahasia"));
        assert!(v.find("https://contoh.test/masuk").is_some());
        assert!(v.find("https://lain.test/").is_none());
        v.put(&Item { title: "Kedua".into(), user: "siti".into(), pass: "lain".into(), url: "https://kedua.test/".into(), group: String::new() })
            .unwrap();
        let again = Vault::open(&path, "kata sandi uji", None).unwrap();
        assert_eq!(again.items().len(), 2);
        assert!(Vault::open(&path, "salah", None).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
