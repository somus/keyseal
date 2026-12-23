# KeySeal signing service

A pyHanko service behind FastAPI. It prepares PDFs with empty signature fields and returns the DER SignedAttributes a token signs. It embeds the returned signature with a timestamp, validates signed PDFs and adds long-term validation data. The signer's key never reaches it; only the integrator backend talks to it, over a private network.

This README is the service's reference: its routes, the validation report, its environment and plugins. `@keyseal/server`'s `ServiceClient` calls it ([packages/server/README.md](../packages/server/README.md#signing-service-client)), and [docs/production.md](../docs/production.md) covers running it.

## Routes

Every route except `GET /health` and `GET /ready`, plugin routes included, needs `Authorization: Bearer $SIGNING_SERVICE_TOKEN`. The token is checked before any of the body is read, and a missing or wrong one is a 401.

An error answer is JSON with a `detail` member: a message string, or for a body that doesn't match its schema, FastAPI's list of validation errors with a 422.

| Route | Does |
|---|---|
| `GET /health` | Liveness and the number of trust roots loaded |
| `GET /ready` | Whether the service can sign right now (below): 200 with `{"ready": true, "checks": {"tsa": "ok"}}`, or `"off"` with timestamps turned off; 503 with `{"ready": false, "checks": {"tsa": "unreachable"}}` |
| `POST /validate?base=<bytes>&keyUsage=<usage>` | The [validation report](#validation-report) for the PDF body. `base`, a positive integer, adds what changed since the copy the signer was given, its first `base` bytes; `keyUsage` is the key usage a `trusted` signer's certificate asserts (below) |
| `POST /certificate` | Body `{ certificate, chain?, keyUsage? }`, the certificate and up to 8 chain certificates as base64 DER. Answers `{ trusted, revocationChecked }`: whether it chains to a configured root and may sign, and whether its revocation status was checked. A certificate that can't be read or has an unsupported key is a 400 |
| `POST /prepare` | Body `{ pdf, fields }`, the PDF in base64 and 1 to 20 fields `{ name, page, box }`: a unique `name` of 1 to 64 letters, digits or underscores, a 0-based `page` (negative counts from the last page), and `box` `[x1, y1, x2, y2]` in PDF points from the lower-left corner. Answers the PDF with those empty signature fields added as one incremental update; no fields, a repeated name, a missing page or an unreadable PDF is a 422 |
| `POST /sign/start` | Body `{ pdf, fieldName, certificate, chain?, stampStyle?, rsaPadding?, reason?, location?, contactInfo? }`. Reserves the signature in the empty field `fieldName` and returns `toSign` (base64 DER SignedAttributes), `digestAlgorithm` (`sha256` or `sha384`), `signatureAlgorithm` (`rsa-pkcs1-v1_5`, `rsa-pss` or `ecdsa`) and an opaque `state`; `rsaPadding` is `pkcs1`, the default, or `pss`. An unknown stamp style or an unsupported key is a 400, and a PDF it can't sign is a 422 |
| `POST /sign/finish` | Body `{ state, signature }`. Builds the CMS around the token's signature and returns the signed PDF (PAdES B-T); a 503 when no timestamp authority answered, and a 422 when the only tokens it got don't stamp the digest of that signature, or the state's MAC doesn't match |
| `POST /finalize` | Revocation data for every signature and a document timestamp (PAdES B-LTA); a 503 when no timestamp authority answered |
| `POST /retimestamp` | Another document timestamp before the last one's certificate expires; a 503 when no timestamp authority answered |

### Key usage

`keyUsage` on `/certificate` and `/validate` is `nonRepudiation`, the default, or `digitalSignature`. With `nonRepudiation` a certificate may sign only when its KeyUsage extension asserts nonRepudiation; with `digitalSignature`, when it asserts digitalSignature or nonRepudiation. A certificate without a KeyUsage extension never may, nor may a CA's certificate on `/certificate`. Any other value is a 422.

### Signature details

`reason`, `location` and `contactInfo` go into the signature dictionary as `/Reason`, `/Location` and `/ContactInfo`, which PDF viewers show in their signature panel. Each is trimmed and must then be 1 to 200 characters without control characters, or the request is a 422. The built-in stamp adds a `Reason:` line, wrapped to two lines and shortened past that.

They are written into the prepared PDF at `/sign/start`, so the state's MAC covers them and `/sign/finish` takes nothing more.

### Signing state

The `state` from `/sign/start` is a JSON object passed back unchanged to `/sign/finish`. Its `output` member is base64 of the prepared PDF that `toSign` was computed for. It is a stable part of this API: `@keyseal/server` reads it to serve the document to the helper. Every other member is opaque and may change.

The state's last member, `mac`, is an HMAC-SHA256 over the exact JSON text before it. Its key is HMAC-SHA256 of the label `keyseal-service sign state v1` under the bearer token. `/sign/finish` refuses a state whose MAC is missing or doesn't match with a 422, before reading anything in it. So no member can change, and a state from before the token was rotated is refused too.

### Supported keys

- RSA: PKCS#1 v1.5, or PSS with MGF1 and a 32-byte salt, with SHA-256.
- ECDSA P-256 or brainpoolP256r1: SHA-256.
- ECDSA P-384 or brainpoolP384r1: SHA-384.

ECDSA signatures are DER `ECDSA-Sig-Value`.

### Limits

PDFs are limited to 25 MiB. Bodies are capped as they stream in, so a chunked body is held to the same limits as one with a `Content-Length`:

- 25 MiB for the raw PDF that `/validate`, `/finalize` and `/retimestamp` take.
- 60 MiB plus 16 KiB for a JSON body. A PDF in base64 inside a JSON body may be at most 25 MiB once decoded.

A larger body is a 413, and a `Content-Length` that isn't a non-negative decimal number is a 400.

`/validate` and `/finalize` refuse a PDF with more than 50 signatures and document timestamps with a 422.

`/validate`, `/certificate`, `/finalize` and `/retimestamp` each get 45 seconds, fetches and the TSA's answer included. That's under the 60-second request timeout `@keyseal/server` uses by default. Past it they answer 422 too, except `/certificate`, which answers 504. There the cause is a slow revocation server, and `@keyseal/server` leaves a job for the helper to retry on anything but a 400 or 422.

The budget cancels the work at its next await. So a synchronous step already running, such as parsing or pyHanko's diff analysis of one signature, finishes on its worker thread first. The 25 MiB and 50-signature caps bound how long that can be.

### PDFs that take no signature

A PDF no signature can be added to is a 422 that says why:

- An encrypted one, even when it opens without a password, on `/prepare`, `/sign/start`, `/finalize` and `/retimestamp`.
- One certified with no changes allowed (DocMDP level 1), on `/prepare` and `/sign/start`.

A certified PDF still takes revocation data and document timestamps, which PAdES allows.

## Validation report

`POST /validate` answers 200 with a report for any body, a PDF it can't read included. It refuses with a 422 only a PDF with more than 50 signatures and document timestamps, or one that takes longer than 45 seconds (above). The report carries certificate facts and pyHanko's verdicts, never the document's text, except the form's text field values:

```json
{
  "status": "valid",
  "checkedAt": "2026-11-16T09:30:12.418Z",
  "signatures": [
    {
      "fieldName": "Signature1",
      "intact": true,
      "coversWholeRevision": true,
      "trusted": true,
      "revocationChecked": false,
      "timestamped": true,
      "timestampValid": true,
      "signingTime": "2026-11-16T09:29:58+00:00",
      "modificationLevel": "LTA_UPDATES",
      "certifies": false,
      "locks": [],
      "signerName": "Asha Rao",
      "subject": "Common Name: Asha Rao, ...",
      "issuer": "Common Name: Example Sub CA for Class 3 Individual, ...",
      "serial": "1A2B3C",
      "sha256Fingerprint": "9f86d081...",
      "notBefore": "2026-01-01T00:00:00+00:00",
      "notAfter": "2028-01-01T00:00:00+00:00"
    }
  ],
  "documentTimestamps": [{ "intact": true, "trusted": true, "time": "2026-11-16T09:31:02+00:00" }],
  "textFields": { "Name": "Asha Rao" },
  "changesSinceBase": "FORM_FILLING",
  "baseSignatureFields": ["Signature1"]
}
```

| Member | Meaning |
| --- | --- |
| `status` | `valid` when every signature is `intact`, `coversWholeRevision`, has no invalid signature timestamp and passes the document's certification (DocMDP) rules, and every document timestamp is `intact`; `invalid` otherwise, or when the body isn't a readable PDF; `no_signatures` when it has no signatures, even with document timestamps. It doesn't include `trusted` or `revocationChecked`: check those on each signature. |
| `checkedAt` | When the service checked, ISO 8601 in UTC. |
| `message` | Present only for a body that isn't a readable PDF, such as `Not a readable PDF: PdfReadError`, with `status` `invalid` and no signatures. |
| `signatures` | One entry per signature, in the order of the file, without document timestamps. |
| `documentTimestamps` | Present when the PDF has document timestamps (PAdES B-LTA): each with `intact`, `trusted` (the TSA chains to a trusted root) and `time`, ISO 8601 or null. An entry that couldn't be checked has `intact` false and an `error`. |
| `textFields` | Every text field's value in the latest revision, by full field name; an unset field is `""`. |
| `changesSinceBase` | With `base` only: the most the revisions appended to the copy the signer was given change, as `modificationLevel` names it. `NONE`, `LTA_UPDATES` (revocation data and document timestamps), `FORM_FILLING` (form fields filled and signatures added) or `ANNOTATIONS`; `OTHER` for anything else, including an update that doesn't build on that copy's last revision, a form field widget added, moved or drawn differently (a field signed since may change only its value and appearance), a changed `/NeedAppearances`, or a copy that can't be read. Use it to check that a signed copy is the document you sent plus signatures. |
| `baseSignatureFields` | With `base` only: the names of the signature fields, signed or not, in the copy the signer was given, so you can tell which signatures were added since. |

Each entry of `signatures`:

| Member | Meaning |
| --- | --- |
| `fieldName` | The signature field. |
| `intact` | The signed bytes hash to the signed digest and the signature verifies with the certificate's key. |
| `coversWholeRevision` | The signature covers the whole file up to the end of its revision. One that doesn't makes the report `invalid`. |
| `trusted` | The certificate chains to a configured root (`SIGNING_TRUST_ROOTS_DIR` and `SIGNING_EXTRA_TRUST_ROOTS_DIR`, not the system's) and asserts the `keyUsage` asked for, either now or at the time of a trusted signature timestamp, so a signature proven older than its certificate's expiry or revocation stays trusted. |
| `revocationChecked` | Revocation data for every certificate on the trusted path that names a CRL or OCSP responder checked out (below). Always false when `trusted` is false. |
| `timestamped` | The signature carries a signature timestamp. |
| `timestampValid` | That timestamp is intact and stamps this signature; `null` without one. False makes the report `invalid`. It doesn't say which TSA issued it (see the TSA note below). |
| `signingTime` | The time the signer's software claims, not proven; ISO 8601 or null. |
| `modificationLevel` | The most the revisions after this signature change: `NONE`, `LTA_UPDATES`, `FORM_FILLING`, `ANNOTATIONS` or `OTHER`; null when it couldn't be judged. |
| `certifies` | The signature is a certification (DocMDP) signature, which limits what later revisions may change. |
| `locks` | The field locks (FieldMDP) in its signature dictionary and its field's `/Lock`: each `{ action, fields }`, where `action` is `all` (every field), `include` (only `fields`) or `exclude` (every field but `fields`). Empty when it locks nothing; one `all` entry when the lock can't be read. |
| `signerName` | The certificate subject's common name, or null. |
| `subject`, `issuer` | The certificate's subject and issuer names, as readable text. |
| `serial` | The certificate's serial number, uppercase hex. |
| `sha256Fingerprint` | SHA-256 of the certificate's DER, lowercase hex; compare it with the `expectedCertificateSha256` of the job that signed. |
| `notBefore`, `notAfter` | The certificate's validity period, ISO 8601. |
| `error` | Present when the signature couldn't be checked at all: the exception's name. The entry then has `intact`, `trusted` and `coversWholeRevision` false, empty certificate facts, and makes the report `invalid`. |

## Run

```bash
cd service
uv sync
uv run pytest
SIGNING_SERVICE_TOKEN="$(openssl rand -base64 32)" \
  uv run uvicorn keyseal_service.app:create_app --factory --port 8090
```

The service refuses to start when the token is unset, shorter than 32 characters, or has fewer than 10 distinct characters. It logs which rule failed and exits 1. Both `openssl rand -base64 32` and `openssl rand -hex 32` pass.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `SIGNING_SERVICE_TOKEN` | none, required | Bearer token shared with the integrator backend |
| `SIGNING_TSA_URL` | `http://timestamp.digicert.com` | RFC 3161 timestamp authorities, one or more http or https URLs separated by commas or whitespace and tried in that order (below); `none` turns timestamps off, and `/finalize` and `/retimestamp` then answer 503. Anything else refuses to start |
| `SIGNING_TRUST_ROOTS_DIR` | bundled CCA India roots and intermediates | Directory of `.pem`, `.cer`, `.crt` or `.der` certificates replacing the bundled ones; self-signed ones are roots, the rest intermediates |
| `SIGNING_EXTRA_TRUST_ROOTS_DIR` | none | Directory of `.pem`, `.cer`, `.crt` or `.der` certificates added to the bundled ones, or to `SIGNING_TRUST_ROOTS_DIR`'s; self-signed ones are roots, the rest intermediates |
| `SIGNING_ALLOW_FETCHING` | off | `true` lets validation fetch issuer certificates, OCSP and CRL data |
| `SIGNING_LOG_LEVEL` | `INFO` | Level of the service's own log records: `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`, in any case. They go to stderr as `LEVEL: logger: message`, beside uvicorn's own; any other value refuses to start. At `INFO` they include why `/certificate` refused a certificate |
| `TZ` | container's (UTC) | Time zone of the date in the built-in stamp, for example `Asia/Kolkata`; a zone name, since pyHanko refuses POSIX zones such as `IST-5:30` |

### Timestamp authorities

Each timestamp, on `/sign/finish`, `/finalize` and `/retimestamp`, asks the timestamp authorities in turn. It takes the first token that stamps the digest it asked for. A second authority is opt-in: list one only if its tokens are trusted wherever the PDFs are validated.

An authority counts as failed, and the next one is asked, when it:

- can't be reached,
- takes more than 10 seconds,
- answers with an HTTP error, a rejection or something unreadable, or
- stamps another digest.

One timestamp asks for at most 20 seconds in all. That keeps `/finalize` and `/retimestamp`, which ask twice, inside their 45 and `/sign/finish` inside the 60 `@keyseal/server` waits.

An authority that failed is asked after the others for the next minute, so a dead first one costs its timeout once, not on every request. A failure followed by an answer is logged as a warning and every one failing as an error, naming the hosts.

When none answered, the route answers 503. `@keyseal/server` treats that as an outage, leaving the job for the helper to retry. When the only tokens it got stamp another digest, it is a 422 that fails the job.

### The default TSA

The default TSA is plain HTTP, as DigiCert serves no HTTPS endpoint for it. `/sign/finish` refuses a token whose imprint isn't the digest of the signature. But someone on the network path could still answer with a correctly imprinted token from another TSA.

That shows up only at validation, and only where the TSA's trust is checked. `timestampValid` says the timestamp is intact and matches, not who issued it, and a token from any TSA chaining to a system root is trusted. Point `SIGNING_TSA_URL` at an HTTPS TSA to close the gap.

### Readiness

`GET /ready` says whether a timestamp authority answered lately. A timestamp the service got for a request in the last minute answers it, and so does one that couldn't be had from any authority. Otherwise it asks the list for a timestamp, giving each authority 4 seconds. That answer stands for the next minute, so probing every few seconds doesn't load a public TSA.

Concurrent probes share one check. A probe waits at most 10 seconds, answering 503 if the check hasn't finished by then. The body names no authority or error; the log does.

Use it for monitoring and for showing your own "signing is unavailable" message, not as a load balancer's or Kubernetes readiness gate. A TSA outage hits every instance at once, and taking them all out of rotation would stop validation too, which needs no TSA. The image's `HEALTHCHECK` stays on `/health`.

### Revocation

Revocation is checked soft-fail: a certificate whose CRL or OCSP data is missing or unreachable is still `trusted`. With fetching off, the default, no revocation data is fetched at all, so a revoked certificate is trusted unless a PDF carries the data that revokes it.

`revocationChecked` is on `/certificate` and on each signature `/validate` reports. It is true only when every certificate on the trusted path that names a CRL or OCSP responder had data that checked out. Treat `trusted` without it as "chains to a configured root", not "not revoked".

### Fetching

With `SIGNING_ALLOW_FETCHING=true`, the URLs fetched come from the certificates being checked. So the service only connects to public IP addresses, over direct HTTP or HTTPS:

- Every DNS answer and the address actually connected to must be public.
- Each redirect is checked again.
- Proxies, proxy environment variables and cookies are not used.

A response body past 8 MiB for a CRL or issuer certificate, or 64 KiB for an OCSP response, is a failed fetch. Both sizes are counted after decompression. That data then counts as unavailable and `revocationChecked` is false.

### The fetch cache

What the service fetched is kept in memory for later requests, so `@keyseal/server`'s two certificate checks per sign job and the signers of one CA share a download. Restarting the service empties the cache.

A CRL or OCSP response is reused until its own nextUpdate, for an hour at most, and one without a nextUpdate isn't kept. Issuer certificates are kept for an hour. The cache holds DER, at most 64 MiB in all, evicting the least recently used. Each request parses what it reuses, as it would a download.

pyHanko checks the reused data exactly as fresh data, so a certificate revoked in it is refused and a check at a signature's timestamp still works. The cost is timeliness: a revocation the CA publishes is seen up to an hour later than a fresh fetch would see it. The hour is the limit because a nextUpdate is often days away, and a CA lists a revocation in its next CRL long before that.

### Trust roots

Setting `SIGNING_TRUST_ROOTS_DIR` replaces both the bundled CCA India roots and the bundled intermediates. So put every root and intermediate the chains need in that directory. The service refuses to start when the directory holds no readable root.

To trust another CA as well, such as a foreign or private one, keep the bundled set and point `SIGNING_EXTRA_TRUST_ROOTS_DIR` at a directory of its certificates instead. The service refuses to start when that directory can't be read or holds no readable certificate. `/health` counts its roots with the others.

## Plugins

Install a package into the image that declares entry points.

A stamp style is a callable returning a pyHanko stamp style, chosen with `"stampStyle": "<name>"` on `/sign/start`. The built-in one is `signed-by`, and an unknown name is a 400. The style's text parameters are `signer`, `reason`, `location` and `contact_info`, the last three empty when not given, so a `TextStampStyle` can show them with `%(reason)s`.

A router factory takes the service's `Settings` and returns an `APIRouter`, mounted behind the bearer token. With fetching on, that `settings.validation` refuses to build a validation context: the public-only fetcher opens when the app starts, and only the built-in routes use it.

```toml
# pyproject.toml of your plugin
[project.entry-points."keyseal.stamp_styles"]
acme = "acme_keyseal:stamp_style"

[project.entry-points."keyseal.routers"]
acme = "acme_keyseal:router"
```

```python
# acme_keyseal/__init__.py
from fastapi import APIRouter
from pyhanko.stamp import TextStampStyle

def stamp_style():
    return TextStampStyle(stamp_text="Signed for Acme by %(signer)s")

def router(settings):
    r = APIRouter(prefix="/acme")
    r.get("/ping")(lambda: {"trustRoots": len(settings.validation.trust_roots)})
    return r
```

## Docker

Released images are published as `ghcr.io/somus/keyseal-service`, for linux/amd64 and linux/arm64, tagged with the full version and with major.minor. Pin the digest for an image that can't change ([docs/releasing.md](../docs/releasing.md#signing-service-image)).

```bash
docker run --rm -p 8080:8080 \
  -e SIGNING_SERVICE_TOKEN="$(openssl rand -base64 32)" \
  ghcr.io/somus/keyseal-service:0.5
```

To build it from a checkout instead, run `docker build -t keyseal-service service` and use `keyseal-service` as the image.

A derived image adds plugins and, if needed, its own roots:

```dockerfile
FROM ghcr.io/somus/keyseal-service:0.5
USER root
RUN uv pip install --python /app/.venv/bin/python acme-keyseal
USER signing
```

The bundled Geist font is under the SIL Open Font License; see `keyseal_service/fonts/OFL-Geist.txt`.
