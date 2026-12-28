//! The host-side filter: Brave's `adblock` engine (MPL-2.0, unmodified dependency) fed with EasyList and EasyPrivacy.
//!
//! Why the host: an extension inside the web engine can only use declarativeNetRequest, which has no cosmetic
//! filtering, no scriptlets and no removeparam. The host sees the request before it leaves, so it can use the same
//! engine uBlock Origin's rules are written for.
//!
//! The engine holds `Rc`s and cannot cross threads, so it lives on the interface thread. Compiling the lists takes
//! hundreds of milliseconds, so the result is serialized next to the data and loaded back on later starts, which
//! takes a fraction of that. The lists themselves travel with the program as a zip and are unpacked once.
use std::cell::RefCell;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use adblock::engine::Engine;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;

/// The lists the engine is built from, in the order they are added.
const LISTS: [&str; 2] = ["easylist.txt", "easyprivacy.txt"];
/// The zip that carries them, built into the program.
const PACK: &[u8] = include_bytes!("../assets/lists.zip");

/// What the owner asked to see: how many requests were looked at, how many were blocked, and how long the checks
/// took together, so the cost of a host-side filter can be compared with the engine's own rules.
#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub checked: u64,
    pub blocked: u64,
    pub micros: u64,
}

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = const { RefCell::new(None) };
    static COUNTS: RefCell<Counts> = const { RefCell::new(Counts { checked: 0, blocked: 0, micros: 0 }) };
}

static ON: AtomicBool = AtomicBool::new(false);

/// Whether the host filter is doing the blocking in this session.
pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

pub fn set_on(v: bool) {
    ON.store(v, Ordering::Relaxed);
}

/// The engine is built and can answer.
pub fn ready() -> bool {
    ENGINE.with(|e| e.borrow().is_some())
}

/// One CSS rule that hides everything these selectors name. None when there is nothing to hide.
fn css_of(sels: &[String]) -> Option<String> {
    if sels.is_empty() {
        return None;
    }
    // A page can name thousands of classes; past a few thousand the rule stops being worth its size.
    let mut css = sels.iter().take(4000).cloned().collect::<Vec<_>>().join(",");
    css.push_str("{display:none!important}");
    Some(css)
}

/// The rule that hides this page's ads, from the rules written for its site.
pub fn site_css(page: &str) -> Option<String> {
    let sels = ENGINE.with(|slot| -> Option<Vec<String>> {
        let slot = slot.borrow();
        let engine = slot.as_ref()?;
        let res = engine.url_cosmetic_resources(page);
        Some(res.hide_selectors.into_iter().collect())
    });
    css_of(&sels?)
}

/// The rule for the class names and ids a page reported, from the rules that are not tied to one site.
pub fn generic_css(page: &str, msg: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(msg).ok()?;
    let list = v.get("__mero_ad")?;
    let names = |k: &str| -> Vec<String> {
        list.get(k)
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).take(600).collect())
            .unwrap_or_default()
    };
    let (classes, ids) = (names("c"), names("i"));
    if classes.is_empty() && ids.is_empty() {
        return None;
    }
    let sels = ENGINE.with(|slot| -> Option<Vec<String>> {
        let slot = slot.borrow();
        let engine = slot.as_ref()?;
        let res = engine.url_cosmetic_resources(page);
        // The page asked for no generic hiding at all.
        if res.generichide {
            return None;
        }
        Some(engine.hidden_class_id_selectors(classes.iter(), ids.iter(), &res.exceptions))
    });
    css_of(&sels?)
}

/// The sites the filter leaves alone. It is read for every request, so a change shows after a reload.
pub fn set_off(list: &[String]) {
    crate::engine::HOST_OFF.with(|o| {
        let mut o = o.borrow_mut();
        o.clear();
        o.extend(list.iter().cloned());
    });
}

pub fn counts() -> Counts {
    COUNTS.with(|c| *c.borrow())
}

pub fn reset_counts() {
    COUNTS.with(|c| *c.borrow_mut() = Counts::default());
}

/// Where the unpacked lists and the compiled cache live.
fn home(dir: &Path) -> PathBuf {
    dir.join("penyaring")
}

/// Unpack the lists that travel with the program. `true` when they were just written.
fn unpack(dir: &Path) -> bool {
    let home = home(dir);
    if LISTS.iter().all(|n| home.join(n).is_file()) {
        return false;
    }
    let zip = home.join("daftar.zip");
    if std::fs::create_dir_all(&home).is_err() || std::fs::write(&zip, PACK).is_err() {
        return false;
    }
    let tar = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32\\tar.exe");
    let ok = std::process::Command::new(tar)
        .arg("-xf")
        .arg(&zip)
        .arg("-C")
        .arg(&home)
        .creation_flags(0x0800_0000)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = std::fs::remove_file(&zip);
    ok
}

fn build(dir: &Path) -> Option<Engine> {
    let home = home(dir);
    let cache = home.join("mesin.bin");
    // A compiled cache from this crate version loads in a fraction of the compile; anything else is rebuilt.
    if let Ok(bytes) = std::fs::read(&cache) {
        let mut engine = Engine::default();
        if engine.deserialize(&bytes).is_ok() {
            return Some(engine);
        }
    }
    let mut set = FilterSet::new(false);
    let mut any = false;
    for name in LISTS {
        if let Ok(text) = std::fs::read_to_string(home.join(name)) {
            set.add_filter_list(text, ParseOptions::default());
            any = true;
        }
    }
    if !any {
        return None;
    }
    let engine = Engine::new_with_filter_set(set);
    let bytes = engine.serialize();
    if !bytes.is_empty() {
        let _ = std::fs::write(&cache, bytes);
    }
    Some(engine)
}

/// Unpack the lists and load the engine. Call on the interface thread, once, when the filter is switched on.
pub fn prepare(dir: &Path) {
    if ready() {
        return;
    }
    unpack(dir);
    let engine = build(dir);
    ENGINE.with(|e| *e.borrow_mut() = engine);
}

/// Should this request be blocked? Counted, so the cost can be measured on a real machine.
pub fn blocked(url: &str, page: &str, kind: &str, method: &str) -> bool {
    ENGINE.with(|slot| {
        let slot = slot.borrow();
        let Some(engine) = slot.as_ref() else { return false };
        let started = Instant::now();
        let answer = Request::new(url, page, kind, method).map(|r| engine.check_network_request(&r).should_block()).unwrap_or(false);
        let micros = started.elapsed().as_micros() as u64;
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.checked += 1;
            c.blocked += answer as u64;
            c.micros += micros;
        });
        answer
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message that is not ours, and one that names nothing, hide nothing; the rule itself is built as expected.
    #[test]
    fn kosmetik() {
        assert_eq!(css_of(&[]), None);
        assert_eq!(css_of(&[".ad".into(), "#banner".into()]).unwrap(), ".ad,#banner{display:none!important}");
        assert!(generic_css("https://news.example.com/", "nonsense").is_none());
        assert!(generic_css("https://news.example.com/", "{\"__mero_ad\":{\"c\":[],\"i\":[]}}").is_none());
    }

    /// The engine compiles from the lists that travel with the program and answers the obvious cases. This is also
    /// where the per-request cost is measured: the log line says what one check costs on the build machine.
    #[test]
    fn penyaring() {
        let dir = std::env::temp_dir().join(format!("mero-penyaring-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(unpack(&dir), "the lists travel with the program");
        let started = Instant::now();
        let engine = build(&dir).expect("engine");
        let build_ms = started.elapsed().as_millis();
        let page = "https://news.example.com/story";
        let check = |url: &str, kind: &str| {
            Request::new(url, page, kind, "GET").map(|r| engine.check_network_request(&r).should_block()).unwrap_or(false)
        };
        // What the engine makes of a few known cases, printed so the log carries the truth about each one.
        for (url, kind) in [
            ("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", "script"),
            ("https://securepubads.g.doubleclick.net/tag/js/gpt.js", "script"),
            ("https://www.google-analytics.com/collect", "image"),
            ("https://news.example.com/style.css", "stylesheet"),
            ("https://news.example.com/logo.png", "image"),
        ] {
            println!("penyaring: {:5} {}", check(url, kind), url);
        }
        assert!(check("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", "script"), "a known ad script is blocked");
        assert!(!check("https://news.example.com/style.css", "stylesheet"), "the page's own files are not blocked");
        let n = 2000;
        let page2 = "https://news.example.com/story";
        let urls: Vec<String> = (0..n).map(|i| format!("https://cdn{}.example.com/app.{}.js", i % 7, i)).collect();
        // Building a request: parsing the URL and looking its host up in the public suffix list.
        let started = Instant::now();
        let reqs: Vec<_> = urls.iter().filter_map(|u| Request::new(u, page2, "script", "GET").ok()).collect();
        let per_new = started.elapsed().as_micros() as f64 / n as f64;
        // Matching only, against requests that are already built.
        let started = Instant::now();
        for r in &reqs {
            let _ = engine.check_network_request(r);
        }
        let per_match = started.elapsed().as_micros() as f64 / n as f64;
        println!(
            "penyaring: build {} ms, request {:.2} us, match {:.2} us, together {:.2} us",
            build_ms, per_new, per_match, per_new + per_match
        );
        // The cached copy must load back, or every start pays the compile.
        let cached = std::fs::read(home(&dir).join("mesin.bin")).expect("cache");
        let mut again = Engine::default();
        let started = Instant::now();
        assert!(again.deserialize(&cached).is_ok());
        println!("penyaring: cache loads in {} ms", started.elapsed().as_millis());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
