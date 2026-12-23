# helper

The KeySeal desktop helper, in Rust. It handles `keyseal://sign?job=...` and `keyseal://enrol?job=...` links in these steps:

1. It checks the link and the origin.
2. It asks the user to trust a new origin.
3. It claims the job.
4. It reads certificates from the user's PKCS#11 token.
5. It validates the SignedAttributes the server asks it to sign.
6. It shows the origin, title, signer, documents, certificate and digests.
7. It asks for the PIN once.
8. It returns a signature for every document of the job, all made in one token session.

The protocol is [spec/protocol-v1.md](../spec/protocol-v1.md); section numbers in the code refer to it.

The design and security rules, including the order in which it looks for a driver, are in [docs/design.md](../docs/design.md). Building, testing and running it against a local server are in [docs/development.md](../docs/development.md).

## Layout

A Cargo workspace with four crates.

### `crates/keyseal-core`

The library the CLI and the GUI share:

| Module | What it does |
| --- | --- |
| `protocol` | Link parsing (3.3) and the job client: claim (checking that a sign job lists 1 to 20 documents, each at the job URL followed by `/documents/<index>`), certificate, signatures, document download and failure requests with `X-KeySeal-Version`, and the status codes of 8.8 turned into messages that name the origin |
| `origin` | Origin rules (4): https only, A-label hosts, no IP literals or localhost, and an HTTP agent whose resolver refuses other origins (so cross-origin redirects fail) and private addresses on every connection; at most 5 same-origin redirects; TLS against the system trust store; `KEYSEAL_ALLOW_INSECURE_ORIGINS` |
| `trust` | Trust on first use (5): `trust.json` in the config directory, one record per exact origin with the time it was trusted |
| `preferences` | The signer's choices from Settings, `preferences.json` in the config directory: transparent windows (on by default) and always showing the technical details (off); a missing or damaged file, or a missing setting, means the defaults |
| `manifest` | `/.well-known/keyseal.json` and its icon within 2 seconds (6), with the last good copy cached in `manifests/` |
| `cms` | SignedAttributes validation in strict DER against the posted certificate's hash (10), the key, digest and scheme pairings of 11.1 (RSA; ECDSA on P-256 and brainpoolP256r1 with SHA-256, on P-384 and brainpoolP384r1 with SHA-384), DER ECDSA-Sig-Value encoding, the DigestInfo of a PKCS#1 v1.5 signature |
| `token` | The `TokenBackend` trait the flow signs through (`pin_pad`, `pin_warning`, `certificates`, `login`, `sign`, `close`; `sign` takes every document of the job and finds the key once), `tokens`, which loads the module in process or in the worker and lists every initialised token (label, manufacturer, model, serial number) through a `Driver` that reads the certificates a token shows before login, only when there are several tokens to choose from, and opens the chosen slot, and PKCS#11 through cryptoki: certificates before and after login; key type cross-checked with the certificate, RSA PKCS#1 v1.5 (`CKM_SHA256_RSA_PKCS`, `CKM_SHA384_RSA_PKCS`, or `CKM_RSA_PKCS` over a DigestInfo hashed by the helper when the slot's mechanism list, read once per session, lacks the combined one), RSA-PSS (`CKM_RSA_PKCS_PSS`, MGF1 with the digest, salt the digest's length), ECDSA (`CKM_ECDSA`, r\|\|s length checked). A key with `CKA_ALWAYS_AUTHENTICATE` gets a `CKU_CONTEXT_SPECIFIC` login after each `C_SignInit`, with the PIN the token keeps in a zeroising buffer from login until the job's signatures are made, or with no PIN on a PIN pad, which then asks once per document; cryptoki has no `C_Sign` after its own `C_SignInit`, so that path calls the module's `C_Sign` from its function list |
| `certificate` | Reading X.509 certificates: offered for signing when the key is supported, not a CA and their KeyUsage asserts nonRepudiation, or digitalSignature or nonRepudiation when the job's `certificatePolicy.keyUsage` is `digitalSignature`; refused outside their validity period; the issuer chain among a token's other certificates; the subject and the chooser's summary (common names in any DirectoryString encoding); and whether a certificate meets the job's `certificatePolicy` |
| `modules` | Where to look for the job's key, in order: `KEYSEAL_PKCS11_MODULE` alone when set; else the module in `config.json`, the driver catalogue's modules for plugged-in tokens, then for every token, the known DSC drivers for the OS and on Linux p11-kit's modules, each that is installed; then the system's certificate store on Windows and macOS, which on Windows comes first when a plugged-in token's catalogue entry has `cng`. Drivers load only from system and vendor directories (`/usr/lib`, `/usr/lib64`, `/usr/local/lib`, `/Library`, `/opt` and `/Applications` on macOS and Linux; `System32` and `Program Files` on Windows), never from user-writable places such as the home directory unless `KEYSEAL_PKCS11_MODULE` names them |
| `store` | The system's certificate store, tried when no PKCS#11 module reaches a token, over a `KeyStore` trait that `cng` and `keychain` implement. Offers certificates that pass the same checks as on PKCS#11 (the job's key usage, a supported key, not a CA) and whose key is on a token, so a store with none the job accepts is skipped like a module without a token; hashes each document and hands the store the digest and padding, and encodes ECDSA r\|\|s as on PKCS#11 |
| `cng` | Windows only: the current user's `MY` store through CNG. A key counts as on a token when its provider is hardware or removable (`NCRYPT_IMPL_TYPE_PROPERTY`); signs with `NCryptSignHash`: PKCS#1 v1.5 and PSS (salt the digest's length) padding named by the digest, ECDSA as r\|\|s, every document of a job through one key handle. The vendor's provider shows its own PIN dialog, attached to the window the `Ui` names (`NCRYPT_WINDOW_HANDLE_PROPERTY`) when it names one |
| `keychain` | macOS only: the keychain identities CryptoTokenKit copies from a plugged-in token (`kSecAttrAccessGroupToken`). A key counts as on a token when it has a `kSecAttrTokenID` other than the Secure Enclave's; signs with `SecKeyCreateSignature` (`RSASignatureDigestPKCS1v15`, `RSASignatureDigestPSS` and `ECDSASignatureRFC4754` over the digest), every document of a job through one key reference. The system shows its own PIN dialog |
| `worker` | Intel-only macOS drivers: reads the Mach-O header of the module without loading it, and when the helper runs as arm64 and the module has only an x86_64 slice, runs the token operations in `keyseal-token-worker` over JSON lines on its stdin and stdout: `Tokens` lists the module's tokens, `Shown` reads the certificates one shows before login, `Open` opens the chosen slot, and a job's documents go in one `Sign` request. The worker keeps the PIN from `Login` for a key that needs it for each signature, as the helper does. The PIN travels as hex, which JSON carries without escaping, and a reply longer than 4 MiB is refused. The worker is reaped on a background thread, since some drivers take seconds to unload |
| `flow` | The sign and enrol state machine over a `Ui` trait (`confirm_origin`, `choose_certificate`, `choose_token`, `prompt_pin`, `confirm_digest`, `confirm_enrol`, `show_error`, `show_info`, `window_handle`), whose failures say whether the user cancelled; every document of a sign job is checked before the PIN and signed after one login. With several tokens the signer chooses before certificates are read or the PIN is asked, unless only one shows the job's `expectedCertificateSha256`; a headless run fails instead. The PIN prompt then names the chosen token. The PIN stays in zeroising buffers from the `Ui` to the login, and on PKCS#11 until the job's signatures are made |
| `backend` | Where the job's key is: each place `modules` lists in turn, moving on when a module fails to load or sees no token, or the store holds no signing certificate on hardware. Every token of the drivers of plugged-in tokens is listed; any other driver that reaches a token ends the search with all its tokens, the configured module first since the signer chose it, so drivers that may hang aren't loaded once a token is found, and a token two drivers reach (same serial number) is listed once. The flow, `keyseal doctor` and `keyseal list` find tokens through `open_backend` |
| `update` | Updates (13): after a job, at most daily or at once after a `426` or a `minHelperVersion` refusal, reads the latest release's `keyseal-update.json`, verifies it with `verify_threshold` over Ed25519 signatures from the pinned keys, refuses it once its signed `expires` has passed, downloads the newer build for this platform, checks its hash and stages it in the config directory. The next launch verifies the staged build again, installs the verified bytes and runs the new build with the same arguments. The Linux update is the AppImage, which replaces the AppImage the helper runs from as a whole file (`APPIMAGE`) and never a deb or tarball install: outside an AppImage nothing is downloaded, and a window says once per version that the release is out and to install it the way this one was. Where the folder can't be written (an AppImage there, or `/Applications` for a standard macOS user), the build is left in the config directory (on macOS the app's zip, to open and move to the app's folder) and a window says where, once per version; a build left there isn't downloaded again. The expiry isn't checked again at launch, so a build staged before it installs after it. A check is recorded once the manifest verifies, expired or not, so one that fails to fetch or verify runs again after the next job. Why an update wasn't installed or checked is written to `keyseal.log` |
| `doctor` | What `keyseal doctor` reports: the config directory and trusted origins, the GPU, the driver catalogue, USB devices with the catalogue token each one is, every driver path, and each attempt a job would make through `backend::open_backend` with how it went. One `Report` holds the rows the settings window shows (devices, drivers with their state: used, no token, failed with the reason, missing, not tried; and the outcome) and the report text. `in_child` runs `keyseal doctor --json` and reads the report, so a driver that crashes or hangs never takes a window with it; a child still running after 30 seconds is stopped and the window says so |
| `install` | `keyseal install` and `uninstall`: the `keyseal://` scheme for this user, without administrator rights (Launch Services on macOS; on Windows `HKCU\Software\Classes`, a Start menu shortcut to the settings and an Apps entry that uninstalls; on Linux the packaged desktop entry, which the app menu shows, its icon and `xdg-mime`). On Windows the running exe can't delete itself, so `uninstall` leaves a hidden PowerShell to delete the helper's own files and the empty install folder once it exits |
| `macos` | Registers the app bundle with Launch Services, and reads the `keyseal://` link from the launch Apple Event for a headless run |

### `crates/keyseal-ui`

The windows, on GPUI Kit. `helper/Cargo.toml` pins its version and the GPUI snapshot it brings. All strings are in `src/strings.rs`.

`native.rs` holds each platform's look:

- Light or dark, as the system is.
- The accent, type size, radii and heading weight.
- The dialog button order: primary last on macOS, first on a footer band on Windows 11, full width on GNOME.
- Glass on macOS, a blurred window under a transparent title bar. It is opaque when the system's Reduce transparency is on, the signer turns it off in Settings or a job's manifest has `translucent: false`.

The icons are a few Lucide SVGs in `icons/` (ISC licence alongside), plus KeySeal's own mark for the About section of Settings. `keyseal-helper/build.rs` embeds `packaging/windows/keyseal.ico` in `keyseal.exe` as icon resource 1, which GPUI gives its windows.

#### The windows

| Window | What it shows |
| --- | --- |
| Trust prompt | First contact (5): the origin's host in A-label form (with the port when it isn't the default) as the heading, "wants to use KeySeal for the first time", one line of advice, Allow and Cancel. No branding, and Allow is not the default button. Escape cancels; Enter doesn't allow |
| Job | Branding from the manifest when there is one, never outweighing the origin: the name in small text, the icon as the header tile with a sign or enrol badge, and the accent colour on the top border, the primary button, the focus ring and the selection (reset before any trust prompt). Then the host and what it asks, then the document title and signer. The certificate subject and the digest (lowercase hex grouped by 8) sit under "Show technical details", shown from the start when the signer turned on "Always show technical details" in Settings. A batch asks to "sign several documents", its first row says how many ("12 documents") over the job's title, then a numbered list of the documents' titles, to which the details add each digest beside its title; the list takes the height left in a taller window and scrolls inside itself, so the PIN field and the buttons stay in view with 20 documents; Sign stays one button for the whole batch. A masked PIN field with the token's warning when one more wrong PIN locks it or a wrong PIN was entered before, Cancel and Sign. A wrong PIN clears the field and asks again in the same window, with a line under the field; a locked PIN gets the error window instead of the field. The login-first path shows it twice: PIN first, then Confirm. Several fitting certificates are a list in the same window. A certificate choice names each certificate by its subject's common name, with its issuer, the last day it is valid and the end of its serial number underneath, so a renewed certificate and the one it replaces differ. Enter submits the PIN once Sign responds, after the same delay as the button; it never confirms a signature or a certificate choice, which take a click or Space on the focused button. Escape cancels |
| Message | The flow's error with a status icon and Close; for "no driver found" it also says to open KeySeal on its own, which shows Settings with the tokens and drivers it found. Not shown when the user cancelled a prompt: the failure is reported to the server and the helper exits. The same window says where an update was left for the user to install, and that KeySeal is busy when a link arrives during a job, in one window that later links bring forward. A panic in the job shows an internal-error message |
| Settings | Trusted sites with a Forget button each. Tokens and drivers: what `keyseal doctor` finds, checked in a `keyseal doctor --json` process on the background executor each time the window opens or Refresh is pressed, with a busy row meanwhile: whether a job could use a token now, each plugged-in catalogue token with its driver's state in plain words (working, doesn't see the token, didn't work with the reason, not installed; the certificate store, when it holds no certificate from a token, as checked and empty), the other installed drivers that loaded or failed, and Copy diagnostics, which puts the whole report text on the clipboard for a support request. Signing: an Always show technical details switch. On macOS, Appearance: a Transparent windows switch. Both switches are saved in `preferences.json`. An About section with the KeySeal mark and version, and the config directory; from the app menu (Settings..., cmd-,) or `keyseal settings`. A second request focuses the open window |

#### How a job runs in the windows

The flow runs on a background thread. Each `Ui` prompt sends a request to the main thread, where GPUI runs, and blocks until the user answers.

The job window opens at the job's first step, once the origin is trusted, and shows each step until the next prompt. A step only sends its request and reads whether the signer cancelled.

Cancel, or closing the job window, closes it at once and answers Cancel to every later prompt and step of the job. Behind it, the flow logs out and reports the failure. A cancelled job shows no error.

A failed job's error shows at once while its failure report is sent, with a 10 second limit. The process waits for the report before it exits.

When the job is over, these follow in order before the process exits:

1. A window says where an update was left for the user to install, if there is one.
2. The job's windows close.
3. The driver catalogue is downloaded, at most once a day.
4. The update check runs when it is due (`update` above).

A failed download or check is only logged, and no catalogue is downloaded while the catalogue key in `catalogue.rs` is the placeholder. A headless run does none of this.

Links that reach the running app (macOS sends later links to it) start a job once the previous job's windows have closed. The process exits after the last job.

#### The system's certificate store

From the system's certificate store the helper never asks for a PIN itself. [docs/design.md](../docs/design.md#token-access) describes the sign flow there, and [docs/development.md](../docs/development.md#testing-the-system-certificate-stores) how far it has been tested.

An enrol job shows the origin, title and signer, with Continue, before the store is read (12.2). It then always shows the certificate choice before anything is sent.

### `crates/keyseal-helper`

The `keyseal` binary:

```
keyseal run <keyseal://link>       run a job in the windows, or headless with KEYSEAL_HEADLESS=1
keyseal settings                 the settings window
keyseal list                     certificates on each token
keyseal doctor                   what the helper sees
keyseal doctor --json            the same report as JSON, which the settings window reads
keyseal doctor --forget <origin> stop trusting an origin
keyseal install                  register the keyseal:// scheme for this user
keyseal uninstall                remove that registration and the installed copy
keyseal update                   look for an update now
keyseal update verify <manifest> <signatures>
                               verify an update manifest with the pinned keys
keyseal --version
```

### `crates/keyseal-token-worker`

The `keyseal-token-worker` binary: the x86_64 process the helper starts under Rosetta for an Intel-only driver. It sits beside the helper's executable; [packaging/README.md](packaging/README.md) has the build.

## Environment

| Variable | Effect |
| --- | --- |
| `KEYSEAL_HEADLESS=1` | `run` without windows. Prompts go to stderr; the outcome to stdout; the exit code is 0 on success |
| `KEYSEAL_PIN` | The PIN for headless runs, used once per job and never retried, so a wrong one fails the job. `list` uses it to log in when no certificate is visible without login |
| `KEYSEAL_HEADLESS_TRUST_ORIGIN` | A headless run accepts a first contact only with this exact origin, for example `https://dash.example.org`; any other new origin is refused before any request |
| `KEYSEAL_ALLOW_INSECURE_ORIGINS=1` | Development and CI: also allows `http://localhost` and `http://127.0.0.1` on any port. Such origins skip the private-address check, are never stored as trusted and are flagged as insecure in every prompt |
| `KEYSEAL_PKCS11_MODULE` | Absolute path of the PKCS#11 module to load instead of the known drivers. A path with no file there fails the job, and `doctor`, with an error naming the variable and the path |
| `KEYSEAL_CONFIG_DIR` | Replaces the config directory (the platform config directory's `keyseal`, e.g. `~/Library/Application Support/keyseal`), which holds `trust.json`, `preferences.json`, `manifests/` and `keyseal.log`. On macOS and Linux the helper makes the directory readable only by the user (0700) and its data files 0600 |

## Windows and logging

Without `KEYSEAL_HEADLESS`, `run` opens the windows and exits with 0 when the job is signed or enrolled, 1 otherwise. [docs/development.md](../docs/development.md#running-the-helper-against-a-local-server) has a headless run against the reference server.

### How the link arrives

- **macOS:** `keyseal` started without arguments and without a terminal (as the `keyseal://` handler is) takes the link from the open-URL event. It opens the settings window if none arrives within a second. With `KEYSEAL_HEADLESS=1` it reads the link from that event itself.
- **Windows and Linux** pass the link as the only argument. There, `keyseal` started without arguments and without a terminal (from the Start menu, the app menu or the file manager) opens the settings window. From a terminal it prints the usage.

### The log

A helper started by the browser has no terminal. So the window path writes what it reports, and each step of a job, to stderr and to `keyseal.log` in the config directory. The log is started afresh past 1 MB.

The link, which holds the job token, and the PIN are never logged. A panic on the job's thread is logged with where in the code it happened and not with its message, which could quote the link.

### Without a GPU

There is no fallback UI. No GPU can be used when there is no Metal device on macOS, or when the window can't be created elsewhere. `keyseal` then says so on stderr and in the log and exits with 1.

`doctor` prints the Metal device on macOS. A panic while the windows start, such as GPUI failing to set up DirectX, is also written to the log.

### `keyseal.exe` in a terminal

On Windows `keyseal.exe` is a GUI program, so a browser starting it opens no console window. Run from a terminal, it prints to that terminal, but only a batch script such as `install.cmd` waits for it. At a `cmd` or PowerShell prompt the prompt comes back at once and the exit code isn't set.

Where the output or the exit code matters, as for `doctor` or a headless run, use:

- In `cmd`: `start /wait keyseal doctor`, then `%ERRORLEVEL%`.
- In PowerShell: `(Start-Process keyseal -ArgumentList doctor -Wait -NoNewWindow -PassThru).ExitCode`.

## doctor

`keyseal doctor` prints, in order:

- The helper version, OS and architecture.
- The config directory and trusted origins.
- The GPU (macOS).
- Whether insecure origins are allowed.
- Every module path, missing or found.
- Each attempt a job would make and how it went: used, failed to load, can't run here naming its architectures, no token; on Windows also CNG.
- Where the used module runs: in this process, or in the token worker with its path.
- The certificates visible before login.

It exits non-zero when nothing is installed or every attempt failed for another reason than a missing token. With no token plugged in it says so and exits 0.

Settings shows the same report under Tokens and drivers, with Copy diagnostics for the text. `keyseal doctor --forget https://dash.example.org` deletes that origin's trust record.

## Tests

The commands, including the SoftHSM suite, are in [docs/development.md](../docs/development.md#checks). To preview a window with sample data in any platform's look, run the `gallery` example; [docs/development.md](../docs/development.md#previewing-the-windows) has the commands.

- **`crates/keyseal-ui`** tests the strings table, digest grouping and host form. It also opens every window headlessly through GPUI's `TestAppContext` to drive it with clicks and keys, the settings window with a sample doctor report.
- **`crates/keyseal-core/tests/http.rs`** runs the job client and manifest fetch against a server in the test.

### The SoftHSM test

The SoftHSM test runs `keyseal run` against a two-round server in the test, and verifies each signature with openssl. Its keys are RSA-2048 (PKCS#1 v1.5 and PSS, SHA-256 and SHA-384), P-256, P-384, brainpoolP256r1 and brainpoolP384r1. It covers:

- The login-first path, with a token whose certificate is a private object.
- A batch of three documents signed after one login, on both paths.
- Wrong PINs, tampered SignedAttributes and mismatched algorithms.
- A batch with one tampered document.
- Enrolment and untrusted origins.
- A batch on keys with `CKA_ALWAYS_AUTHENTICATE` (RSA and P-256).
- A certificate with digitalSignature but not nonRepudiation, used only under `keyUsage: "digitalSignature"`.

With `KEYSEAL_SOFTHSM_MODULE` set, `cargo test` also runs the worker against SoftHSM, including an always-authenticate key. It also checks in `keyseal-core` that `CKM_RSA_PKCS` over the helper's DigestInfo gives the combined mechanism's signature.
