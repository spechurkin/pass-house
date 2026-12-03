<p align="center">
  <img src="packaging/app.svg" alt="PassHouse" width="128">
</p>

<h1 align="center">PassHouse</h1>

<p align="center"><strong>Your passwords, on your machine. Nothing else.</strong></p>

<p align="center">
  <a href="https://github.com/spechurkin/pass-house/releases">Download</a> ·
  <a href="#features">Features</a> ·
  <a href="#security--storage">Security</a> ·
  <a href="#build-from-source">Build from source</a>
</p>

PassHouse is a local-first encrypted password manager built on Java 25 and JavaFX. No cloud accounts, no subscriptions, no third-party runtime dependencies — just portable `.phdb` vault files you own outright, shipped as self-contained native packages for Windows, macOS, and Linux.

## Download

Grab the latest native installer or portable archive from [GitHub Releases](https://github.com/spechurkin/pass-house/releases):

| Platform | Architecture | Packages |
| --- | --- | --- |
| Windows | `x64` | `.msi`, `.exe`, portable `.zip` |
| Windows | `arm64` | portable `.zip` |
| macOS | `arm64`, `x64` | `.dmg`, `.pkg` |
| Linux | `x64`, `arm64` | `.deb`, `.rpm`, portable `.tar.gz` |

Each release includes a `SHA256SUMS.txt` file for verifying package integrity.

## Features

| Area | Highlights |
| --- | --- |
| **Multi-Vault Storage** | Create, open, switch between, and lock multiple independent `.phdb` vaults in one window. |
| **Password & Passphrase Generator** | Uniform `SecureRandom` character passwords (4–4096 chars, optional ambiguous-character exclusion) and Diceware-style passphrases from the 7,776-word EFF Large Wordlist (2–128 words, configurable separator). Accessible directly from the unlock screen before opening any vault. |
| **Security Audit** | Local password strength scoring, duplicate-password detection, and privacy-preserving Have I Been Pwned (HIBP) breach checks. |
| **Browser CSV Import** | Imports exports from major browsers with automatic UTF-8 / Windows-1251 decoding, delimiter detection, domain normalization, and duplicate handling. |
| **Groups, Tags & Icons** | Organize credentials by groups and tags, filter by duplicates or compromised entries, and pick from 20 built-in vector icons or locally cached custom icons downloaded by URL. |
| **Desktop Experience** | Light and Dark themes, English and Russian UI, responsive collapsible sidebar, and automatic clipboard clearing after 30 seconds for copied passwords. |

## Security & Storage

- **Vault encryption**: `AES-256-GCM` (128-bit authentication tag, 12-byte random IV) with keys derived via `PBKDF2-HMAC-SHA256` (600,000 iterations, 16-byte random salt).
- **Versioned envelope & safe writes**: `.phdb` files use a versioned, algorithm-tagged binary envelope (`PMV1`) backed by an extensible `CipherRegistry`, written atomically with owner-only POSIX permissions (`0600`) on Unix systems.
- **Session protection**: Saved session state (`session.dat`) is encrypted with native Windows DPAPI (`CryptProtectData` via the Java 25 Foreign Function & Memory API) on Windows, and a local `session.key` file on macOS and Linux.
- **Privacy-preserving breach checks**: HIBP audits query the k-Anonymity range API over HTTPS with `Add-Padding: true` — only the first 5 uppercase hex characters of a password's SHA-1 hash leave your device.
- **SSRF-hardened custom icons**: Custom group icon URLs are restricted to public HTTP/HTTPS hosts, capped at 1 MB, format-validated, and cached locally for offline rendering.
- **Clipboard hygiene**: Copied passwords are automatically wiped from the clipboard after 30 seconds.
- **Local data directory**: `~/.password-manager/` holds the default vault (`vault.phdb`), session files (`session.dat`, `session.key`), UI preferences (`ui.properties`), and cached group icons (`icons/`).

## Build from Source

### Prerequisites

- **JDK 25 + JavaFX 25** — [BellSoft Liberica JDK 25 Full](https://bell-sw.com/pages/downloads/) (JDK + JavaFX bundled) works out of the box and matches CI. Alternatively, use any JDK 25 with JavaFX 25 SDK/JMODs (`-PjavafxSdk=...`, `-PjavafxJmods=...`) or Maven Central JavaFX dependencies.
- **Linux packaging only**: `fakeroot`, `rpm`, and `binutils` are required to build `.deb` and `.rpm` packages.

### Commands

**macOS / Linux:**

```bash
./gradlew run          # Launch the application
./gradlew test         # Run the test suite
./gradlew jpackageAll  # Build native packages into build/jpackage/dist/
```

**Windows (PowerShell):**

```powershell
.\gradlew.bat run          # Launch the application
.\gradlew.bat test         # Run the test suite
.\gradlew.bat jpackageAll  # Build native packages into build/jpackage/dist/
```

Pass `-PappVersion=X.Y.Z` to override the packaged version.

## License

Licensed under the MIT License — see [LICENSE.md](LICENSE.md).

Third-party attributions (including the bundled EFF Long Wordlist under CC BY 4.0) are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
