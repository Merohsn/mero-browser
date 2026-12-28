<p align="center"><img src="assets/icon.png" width="112" alt="Mero Browser"></p>

<h1 align="center">Mero Browser</h1>

<p align="center">A light web browser for Windows 10 and 11, written in Rust.</p>

Mero Browser draws its own window, tabs, menus, settings, and built-in pages with Win32 and GDI+, and renders the
pages themselves with Microsoft Edge WebView2, which Windows 11 already has. Nothing is bundled twice: the browser
itself is a few megabytes.

It is built on [Madify](https://github.com/madriztra/Madify-Source) by madriztra, © 2026 Madriztra, used under the
MIT licence. The code is Madify's, with the name, the identity, and (in time) the artwork changed.

## What it does

- Tabs, tab groups, vertical tabs, pinned tabs, private windows, and named profiles
- A start page with wallpapers, themes, and an AMOLED mode
- Ad and tracker blocking, built in
- Extensions from the Chrome Web Store, reader mode, page translation, picture-in-picture
- Bookmarks, history, downloads, and an optional portable mode
- Seven interface languages, including Arabic with a right-to-left layout

## Build

You need Rust (stable, the MSVC toolchain) and the WebView2 Runtime.

```powershell
.\build.ps1 -Test
```

That writes three files into `dist\`:

| File | What it is |
| --- | --- |
| `MeroBrowser.exe` | The browser |
| `MeroBrowser-Setup-<version>.exe` | The installer: one per-user install, no administrator prompt |
| `MeroBrowser-Portable.zip` | A folder you can carry on a USB stick |

GitHub Actions builds the same thing on a Windows runner: pushing a `v*` tag publishes
`MeroBrowser-Setup-<version>.exe` on a release, built from that commit and attested.

## State of this first version

- **The icon is a placeholder.** `assets/merobrowser.ico`, `assets/icon.png`, and `assets/logo.png` are a plain M on a
  blue tile, drawn by hand. They are replaced by the owner's own artwork, exactly as drawn.
- **Google sign-in and cross-device sync are off.** Both need an OAuth client of Mero Browser's own: either a
  `google.json` from Google Cloud in the data folder, or the helper worker in `server/` deployed under the owner's
  account. Until then the account and sync settings stay hidden.
- Behaviour is unchanged from Madify 1.2.3. Trimming the code and making the app leaner comes next.

## Licence

MIT. See [LICENSE](LICENSE), which keeps the original copyright notice as the licence requires.

`assets/blocker.zip` is filter data from EasyList and EasyPrivacy and is licensed separately; see
[THIRD-PARTY.md](THIRD-PARTY.md).
