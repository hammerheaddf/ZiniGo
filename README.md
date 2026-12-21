# ZiniGo

A tool written in Go for saving (legally purchased) magazines from Zinio as DRM-free PDFs.

This fork updates ZiniGo for Zinio's current BFF API (`www.zinio.com/api/*`), removes the Chrome/Playwright dependency, and adds reliable Firefox session authentication, automatic token renewal, chronologically sortable filenames, and configurable output directories.

## Features

- **No browser rendering dependencies** — Downloads page PDFs directly from Zinio's reader API, decrypts them, and merges them with `pdfcpu` (no Chrome or Playwright required).
- **Firefox session authentication (`-firefox`)** — Reads Zinio auth/WAF cookies and your user ID directly from a local Firefox profile (`cookies.sqlite` WAL-safe copy, `sessionstore-backups/recovery.jsonlz4`, and `localStorage`), avoiding AWS WAF / reCAPTCHA blocks on scripted password logins.
- **Unattended multi-hour token refresh** — Tracks the 2-hour `zwrt` access token (`Path=/api`) and 30-day `zwrrt` refresh token (`Path=/api/refresh_token`), automatically discovers your registered browser device fingerprint via Zinio's device-limit API, and proactively renews `zwrt` 20 minutes before expiry.
- **Local session cache (`.zinigo-session.json`)** — Persists rotated tokens and discovered device fingerprints (`0600` permissions, gitignored) across restarts so re-runs reuse fresher tokens automatically.
- **Wait-and-resume fallback (`-auth-wait`)** — If automatic refresh ever fails in `-firefox` mode, ZiniGo waits and polls Firefox (default `15m`) so reloading `https://www.zinio.com/my-library` in Firefox resumes downloads without losing progress.
- **Chronologically sortable filenames** — Names saved PDFs with ISO-8601 date prefixes (`<Title> - YYYY-MM - <Issue Name>.pdf` or `<Title> - YYYY-MM-DD - <Issue Name>.pdf`) and renames existing legacy `<Title> - <Issue Name>.pdf` files in place without re-downloading.
- **Configurable output path (`-o` / `-output` / `output_dir`)** — Save PDFs to any directory (supports absolute paths, relative paths, and `~` home expansion; defaults to `./issue`).

## Quick Start (Recommended: Firefox Session)

Zinio's direct password login endpoint is protected by AWS WAF and reCAPTCHA, so authenticating via an existing Firefox session is the most reliable method:

1. Open Firefox and sign in at `https://www.zinio.com/my-library`.
2. Run ZiniGo with `-firefox`:

```bash
go run ./ZiniGo -firefox
```

Or specify a custom output directory:

```bash
go run ./ZiniGo -firefox -o ~/Magazines/Zinio
```

Or run a prebuilt binary (e.g. Linux ARM64):

```bash
./built/Zinigo_Linux_ARM64 -firefox -o /path/to/magazines
```

ZiniGo will auto-detect your Firefox profile (supporting standard Linux, Snap, Flatpak, macOS, and Windows paths), load your Zinio cookies and user ID, discover your registered device fingerprint for token renewal, and download every issue in your library that isn't already present in the output directory.

### Alternative Authentication Methods

- **Specific Firefox profile:**
  ```bash
  go run ./ZiniGo -firefox-profile "default-release"
  # or pass a profile directory path directly:
  go run ./ZiniGo -firefox-profile ~/.mozilla/firefox/xxxxxxxx.default-release
  ```
- **Manual browser cookies (`-cookies`):**
  ```bash
  go run ./ZiniGo -cookies "aws-waf-token=...; zwrt=...; zwrrt=..." -userid 1234567890
  ```
  *(If `-userid` is omitted, ZiniGo attempts to extract it from the `ab.storage.userId.*` cookie or JWT claims.)*
- **Direct username/password (`-u` / `-p`):**
  ```bash
  go run ./ZiniGo -u your@email.com -p yourpassword
  ```
  *(Note: direct login may be challenged or blocked by AWS WAF / reCAPTCHA.)*

## CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `-firefox` | `false` | Read Zinio session cookies and user ID from a local Firefox profile |
| `-firefox-profile` | `""` | Firefox profile name or directory path (implies `-firefox`) |
| `-cookies` | `""` | Raw browser `Cookie` header from a signed-in Zinio session |
| `-userid` | `""` | Zinio `user_id_string` (auto-detected from Firefox/cookies when possible) |
| `-o`, `-output` | `./issue` | Output directory for downloaded PDFs (supports `~` expansion) |
| `-auth-wait` | `15m` | How long to wait for Firefox to renew an expired session before aborting (`0` to fail immediately) |
| `-u` | `""` | Zinio username/email (direct login) |
| `-p` | `""` | Zinio password (direct login) |
| `-fingerprint` | `"abcd123"` | Fallback device fingerprint |
| `-ns` | `101` | Zinio newsstand ID |
| `-project` | `99` | Zinio project ID used for registered device discovery |

Explicit CLI flags always override values in `config.json`.

## Configuration File (`config.json`)

Place a `config.json` file in your working directory to avoid passing flags on every run:

```json
{
  "firefox": true,
  "firefox_profile": "",
  "output_dir": "/path/to/magazines",
  "auth_wait": "15m",
  "newsstand_id": 101,
  "project_id": 99
}
```

Additional supported keys: `username`, `password`, `fingerprint`, `cookies`, `user_id`.

> **Note:** Do not commit personal credentials, cookies, or `.zinigo-session.json` to version control. `.zinigo-session.json` is created with `0600` permissions and listed in `.gitignore`.

## Output Naming

Downloaded PDFs are named for natural chronological sorting:

- **Monthly / bi-monthly / seasonal issues:** `<Publication> - YYYY-MM - <Issue Name>.pdf`  
  *(e.g. `Esquire - 2014-12 - December 2014.pdf`, `Playboy Magazine - 2020-01 - Winter 2020.pdf`)*
- **Weekly / day-dated / numbered issues:** `<Publication> - YYYY-MM-DD - <Issue Name>.pdf`  
  *(e.g. `ESPN The Magazine - 2013-02-04 - February 4, 2013.pdf`, `AppleMagazine - 2017-06-16 - #294.pdf`)*

If a file already exists under the legacy `<Publication> - <Issue Name>.pdf` name, ZiniGo renames it to the dated format and skips re-downloading it.

## How It Works

1. Authenticates via Firefox cookies (`-firefox`), `-cookies`, cached `.zinigo-session.json`, or direct login (`-u`/`-p`).
2. Discovers registered devices from `GET /api/device-limit/projects/{project}/users/{user_id}/devices` so `POST /api/refresh_token` can renew the 2-hour `zwrt` cookie automatically using your real browser fingerprint.
3. Paginates through your purchased library via `GET /api/newsstand/newsstands/{ns}/users/{user_id}/library-issues`.
4. For each issue not already saved, fetches page URLs and decryption hashes from `GET /api/reader/content`.
5. Downloads each page PDF, decrypts it (trying `legacy_hash`, `hash`, then unencrypted), strips extra pages, merges all pages into a single PDF with `pdfcpu`, and cleans up temporary page files.

## Building & Testing

Requires Go 1.26+ (see `go.mod`).

```bash
# Run unit tests
go test -v ./ZiniGo

# Build for your current platform
go build -o zinigo ./ZiniGo

# Build Linux ARM64 binary into ./built/Zinigo_Linux_ARM64
sh ./arm64.sh
```
