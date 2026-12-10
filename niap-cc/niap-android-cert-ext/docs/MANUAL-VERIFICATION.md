# Manual Verification Guide — `validator-test-app` / `cert-lib`

**Audience:** NIAP evaluation laboratory
**Evaluated platform:** Android 17 (API 37). Differences on Android 16 (API 36) are listed in §6.3.

This guide shows how to check the TLS, stapled-OCSP, mutual-authentication and session-resumption behavior of `cert-lib` by hand, using the packaged `validator-test-app-strict-debug.apk` and local OpenSSL test servers. The same checks can be run in three ways:

| Way | Effort | Section |
|---|---|---|
| Interactive app UI (tap through each case) | highest; closest to manual evaluation | §5–§6 |
| One `adb shell am start` command per case (Intent extras, no file import) | low; scriptable | §7 |
| Fully automated matrix (`tools/tls-lab-repro/run_matrix.sh`) | none; compares against expected tables | [AGD §7.2](AGD-TLS-guidance.md) |

For the evaluated configuration itself (policy XML, trust anchors, revocation behavior), see [AGD-TLS-guidance.md](AGD-TLS-guidance.md).

---

## 0. Findings referenced in this guide

The finding numbers 1–5 used in this guide (and in [RELEASE-NOTES.md](RELEASE-NOTES.md)) are **our own numbering**. They are not identifiers assigned by the laboratory. They follow the order in which the evaluation laboratory reported the issues against the 2026-11-19 submission:

| Finding | Issue reported by the laboratory (2026-11-19 submission) | Checks in §6.1 |
|---|---|---|
| 1 | `TLS_CHACHA20_POLY1305_SHA256` was offered, and could be negotiated, although the cipher suites were restricted in the XML policy | 3–7 |
| 2 | Stapled OCSP responses were not checked: revoked, unauthorized-responder, corrupted and SHA-256-signed responses were accepted | 9, 11–13 |
| 3 | A missing OCSP staple was accepted | 10 |
| 4 | Mutual (client-certificate) authentication could not be tested with `validator-test-app` | 14–15 |
| 5 | Session resumption could not be tested with `validator-test-app` | 16–17 |

Checks 1, 2, 8 and 18 are not tied to a finding. They cover the trust anchor, the baseline connection, Extended Master Secret, and parity between the two client stacks.

---

## 1. Requirements

- Android 17 device with USB debugging enabled and default hidden-API enforcement. All of the following must print `null`:
  ```bash
  adb shell settings get global hidden_api_policy
  adb shell settings get global hidden_api_policy_pre_p_apps
  adb shell settings get global hidden_api_policy_p_apps
  ```
- Host with `adb`, bash and OpenSSL 3.x or later (tested with OpenSSL 4.1).
- From the submission package: `validator-test-app-strict-debug.apk`, `SHA256SUMS`, `MANIFEST.txt`, and the source tree (`niap-android-cert-ext.zip`), which contains `tools/tls-lab-repro/`.

## 2. Install the app and identify the build

```bash
shasum -a 256 validator-test-app-strict-debug.apk    # compare with SHA256SUMS
adb install -r validator-test-app-strict-debug.apk
```

Launch **NIAP Cert Ext Test App** from the launcher. The three lines at the top of the screen identify the build and the mode `cert-lib` selected at runtime:

| Line | Example (Android 17) | Check |
|---|---|---|
| Title | `NIAP TLS Validator` | — |
| Build | `v1.1.0 (strict, <git-sha>, <build time UTC>)` | `strict` flavor; `<git-sha>` matches `Git Commit` in `MANIFEST.txt` |
| Mode | `SDK API 37 \| Public stapled-OCSP API available -> TLS 1.2 + TLS 1.3` | Android 16 shows `SDK API 36 \| Public stapled-OCSP API unavailable -> TLS 1.2 only (wire capture)` |

Leave **Force TLS 1.2 wire-capture path (test)** unchecked. It is a test-only switch, available only in debuggable builds, that reproduces the Android 16 code path on Android 17. It is not part of the evaluated configuration.

## 3. Test servers

### Option A — bundled scenario servers (recommended)

From the root of the source tree, with the device connected:

```bash
./tools/tls-lab-repro/manual_servers.sh start
```

The script:

- creates the test PKI with `gen_pki.sh` if it does not exist yet. The server chain uses P-384 keys and `ecdsa-with-SHA384`. The OCSP staples are good, revoked, unauthorized-signer, corrupted and SHA-256-signed. A client CA and a client PKCS#12 are also created.
- starts one OpenSSL `s_server` per scenario on ports 9443–9455 (table in §6.1).
- forwards each port to the device with `adb reverse`, so the app reaches the servers at `https://localhost:<port>/`. The forwards are re-applied automatically if the adb server restarts.
- copies `niap-lab-ca.der` (the test root CA) and `niap-lab-client.p12` (the client certificate, password `changeit`) to the device's `Download` folder.

Other commands: `./tools/tls-lab-repro/manual_servers.sh status` shows the state, and `./tools/tls-lab-repro/manual_servers.sh stop` stops the servers and removes the forwards and the copied files. Server logs are written to `tools/tls-lab-repro/out/manual/logs/`. The port 9443 log contains a full `-trace` of every handshake.

### Option B — your own test servers

`cert-lib` only accepts servers that meet the NIAP profile. Your servers need:

- **Server certificate:** P-384 (or RSA ≥ 3072) key, signed with SHA-384 or SHA-512, `subjectAltName` matching the host name used in the URL, EKU `serverAuth`, AKID/SKID, KeyUsage, and `CA:FALSE`. The server sends all intermediate CA certificates.
- **OCSP stapling:** the server staples an OCSP response for the leaf. The response is signed with SHA-384 or SHA-512, by a P-384/P-521 or RSA ≥ 3072 key, by the issuing CA or by a delegated responder with `id-kp-OCSPSigning`. A missing staple is always rejected.
- **TLS 1.2:** the Extended Master Secret extension is supported.
- **Cipher suites:** at least one of `TLS_AES_128_GCM_SHA256` or `TLS_AES_256_GCM_SHA384` (TLS 1.3), or `TLS_ECDHE_{ECDSA,RSA}_WITH_AES_{128_GCM_SHA256,256_GCM_SHA384}` (TLS 1.2).

## 4. Trust anchor and client certificate

1. **Prepare the files.**
   - **Option A:** the files are already on the device (`Download/niap-lab-ca.der`, `Download/niap-lab-client.p12`). Host copies are in `tools/tls-lab-repro/out/pki/` (`ca.der`, `client.p12`).
   - **Option B, trust anchor:** export the root CA certificate of your server chain as PEM or DER. Put exactly one certificate in the file; only the first certificate in a file is used.
   - **Option B, client certificate (mutual authentication):** create a PKCS#12 that holds the client private key and certificate (and its chain). OpenSSL 3 default settings work, for example:
     ```bash
     openssl pkcs12 -export -inkey client.key -in client.crt -certfile client-ca.crt -out client.p12
     ```
     Copy both files to the device:
     ```bash
     adb push ca.der client.p12 /sdcard/Download/
     ```
2. **Import the trust anchor.** Tap **IMPORT CA (PEM/DER)**, open **Downloads** in the system file picker, and select the file. *Trust anchor (CA)* changes to `Imported: <file name>`.
3. **Import the client certificate** (only needed from check 15 on). Tap **IMPORT PKCS#12**, select the `.p12`, and enter its password in **PKCS#12 password**. The default is `changeit`.
   - Alternatively, use a client certificate from Android KeyChain: install the `.p12` through Settings (**Encryption & credentials** → **Install a certificate** → **VPN & app user certificate**), then tap **CHOOSE FROM KEYCHAIN** in the app and select it. The client-certificate line changes to `KeyChain: <alias>`. PKCS#12 and KeyChain are mutually exclusive; **CLEAR** removes both.

Notes:
- Imported files are copied into app-private storage. They stay until **CLEAR** is tapped or the app data is cleared.
- Installing the CA through Android Settings (the user CA store) has no effect. `cert-lib` does not trust user-installed CAs, so always import the trust anchor in the app.

## 5. Running a check in the UI

1. Choose a client stack under **HTTP Client API**: `HttpsURLConnection` or `OkHttp`.
2. Under **Preset**, select **Custom URL** (or **Local TLS repro (localhost:9443)**) and enter `https://localhost:<port>/`.
3. Set **Repeat count** to `1` (or `2` for the resumption checks).
4. Tap **RUN TEST**. For each request the app shows the HTTP status, or the exact TLS/X.509/OCSP error, plus the negotiated protocol, cipher suite, session ID and `resumed` flag.

The full error text and stack trace are always in `adb logcat -s NetworkWorker`.

## 6. Checks

### 6.1 Procedure and expected results (Android 17)

Run the checks in this order. Check 1 needs the trust anchor to be absent, and check 14 needs the client certificate to be absent.

| # | Port | Server configuration | Action | Expected result | Finding (§0) |
|---|---|---|---|---|---|
| 1 | 9443 | valid staple | trust anchor **not** imported | Fails: `Trust anchor for certification path not found.` | — |
| 2 | 9443 | valid staple | import the trust anchor (§4) | HTTP 200, `TLSv1.3`, `TLS_AES_128_GCM_SHA256` | — |
| 3 | 9453 | TLS 1.3, AES-256-GCM only | — | HTTP 200, `TLSv1.3`, `TLS_AES_256_GCM_SHA384` | 1 |
| 4 | 9451 | TLS 1.2, ECDHE-ECDSA-AES256-GCM-SHA384 only | — | HTTP 200, `TLSv1.2`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` | 1 |
| 5 | 9452 | TLS 1.2, ECDHE-ECDSA-AES128-GCM-SHA256 only | — | HTTP 200, `TLSv1.2`, `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` | 1 |
| 6 | 9449 | TLS 1.3, ChaCha20-Poly1305 only | — | Fails: `Server selected cipher suite 0x1303 (TLS_CHACHA20_POLY1305_SHA256), which is not in the NIAP allowlist` | 1 |
| 7 | 9450 | TLS 1.2, ChaCha20-Poly1305 only | — | Fails: `SSLV3_ALERT_HANDSHAKE_FAILURE` (the client does not offer TLS 1.2 ChaCha20 suites) | 1 |
| 8 | 9454 | TLS 1.2, Extended Master Secret disabled | — | Fails: `TLS ServerHello (0x303) omitted mandatory extended_master_secret (EMS) extension` | — |
| 9 | 9444 | staple says *revoked* | — | Fails: `Chain validation failed` / `CertificateRevokedException: Certificate has been revoked, ...` | 2 |
| 10 | 9445 | no staple | — | Fails: `Revocation status unavailable: server did not staple an OCSP response (OCSP stapling is required)` | 3 |
| 11 | 9446 | staple signed with SHA-256 | — | Fails: `OCSP response signature algorithm OID 1.2.840.10045.4.3.2 is not permitted by FIA_X509_EXT.1.1 ...` | 2 |
| 12 | 9447 | staple signed by an unauthorized responder | — | Fails: `Responder's certificate is not authorized to sign OCSP responses` | 2 |
| 13 | 9455 | staple with a corrupted signature | — | Fails: `Error verifying OCSP Response's signature` | 2 |
| 14 | 9448 | client certificate required | client certificate **not** imported | Fails: `TLSV1_ALERT_CERTIFICATE_REQUIRED` | 4 |
| 15 | 9448 | client certificate required | import the client PKCS#12 (§4) | HTTP 200. The server log shows the verified client chain. | 4 |
| 16 | 9451 | TLS 1.2 | Repeat count `2` | Request 2: `resumed=true (TLS 1.2 session ID)` | 5 |
| 17 | 9443 | TLS 1.2/1.3 (negotiates TLS 1.3) | Repeat count `2` | Request 2: `resumed=true (TLS 1.3 PSK)` | 5 |
| 18 | — | — | switch to `OkHttp` and repeat checks 2, 6, 10 and 17 | Same results as with `HttpsURLConnection` | — |

Notes:
- The imported client certificate is sent only when a server asks for one, so it does not affect the other checks.
- The `resumed` flag is derived from the handshake on the wire. TLS 1.3 sessions have no session ID (RFC 8446), so a TLS 1.3 resumption is shown when the server accepts the pre-shared key (`pre_shared_key` extension in the ServerHello). A TLS 1.2 resumption is shown when the server echoes the session ID offered by the client. The log line carries the same information, for example `resumed=true resumption=psk`.
- The TLS session cache lives as long as the app process. If the same server was already contacted earlier in the same app session, request 1 can also show `resumed=true`; this is expected. Intent-driven runs (§7) restart the app (`am start -S`), so their request 1 is always a full handshake.
- The public-site presets (`csrc.nist.gov` and others) usually fail. Most public servers do not staple OCSP, or do not meet the NIAP certificate profile.

### 6.2 What a packet capture shows

Traffic forwarded with `adb reverse` reaches the servers over the host loopback interface. Capture it there (for example `tshark -i lo0 -f "tcp port 9443"`), or read the decoded handshakes in `tools/tls-lab-repro/out/manual/logs/9443-*.log`.

ClientHello sent by `cert-lib` on Android 17:

| Field | Value |
|---|---|
| `cipher_suites` | `0x1301`, `0x1302`, `0x1303` (TLS 1.3), `0xC02B`, `0xC02F`, `0xC02C`, `0xC030` (TLS 1.2) |
| `supported_versions` | TLS 1.3, TLS 1.2 |
| `supported_groups` | `secp256r1`, `secp384r1` (`x25519` is not offered) |
| `key_share` | `secp256r1` |
| `signature_algorithms` | Platform (Conscrypt) defaults: `ecdsa_secp256r1_sha256`, `rsa_pss_rsae_sha256`, `rsa_pkcs1_sha256`, `ecdsa_secp384r1_sha384`, `rsa_pss_rsae_sha384`, `rsa_pkcs1_sha384`, `rsa_pss_rsae_sha512`, `rsa_pkcs1_sha512`, `rsa_pkcs1_sha1` |
| Other extensions | `status_request` (OCSP stapling), `extended_master_secret`, `session_ticket`, `psk_key_exchange_modes`, ... |

- The platform TLS stack always offers its three TLS 1.3 suites, and an app cannot remove them through public APIs. This is why `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) still appears.
- If a server selects `0x1303`, `cert-lib` aborts the handshake at the ServerHello (check 6).
- For TLS 1.2, only the four allowlisted suites are offered; the TLS 1.2 ChaCha20 suites are not (check 7).
- `cert-lib` sets the supported groups with the public `SSLParameters.setNamedGroups()` API (Android 17 and later), so the key exchange uses P-256 or P-384, never `x25519`.
- The signature algorithms are the platform (Conscrypt) defaults. Conscrypt provides no API to change them, so `rsa_pkcs1_sha1` (`0x0201`) still appears.

### 6.3 Differences on Android 16 (API 36)

Android 16 has no public API for reading stapled OCSP responses, so `cert-lib` pins every connection to TLS 1.2 and reads the staple from the TLS 1.2 `CertificateStatus` message. Compared with §6.1:

| # | Android 16 result |
|---|---|
| 2 | HTTP 200, `TLSv1.2`, `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` |
| 3, 6 | Fail: `TLSV1_ALERT_PROTOCOL_VERSION` (the server only speaks TLS 1.3) |
| 14 | Fails: `SSLV3_ALERT_HANDSHAKE_FAILURE` |
| 17 | Request 2: `resumed=true (TLS 1.2 session ID)` |

All other checks give the same results as on Android 17. The ClientHello offers only the four TLS 1.2 suites and no TLS 1.3. Its `supported_groups` are the platform defaults (`x25519`, `secp256r1`, `secp384r1`), because Android 16 has no public API to change them.

## 7. Shortcut: the same checks with Intents (no file import)

Every check in §6.1 can also be run without touching the UI. The app accepts the URL and the credentials as Intent extras: the trust anchor and the client certificate are passed inline as base64, so no file copy or import is needed. The screen shows the result and the per-request summary (protocol, cipher suite, `resumed`). The full error text and stack trace go to logcat (tag `NetworkWorker`).

```bash
PKI=tools/tls-lab-repro/out/pki
CA_B64="$(tr -d '\r\n' < "$PKI/ca.b64")"
P12_B64="$(tr -d '\r\n' < "$PKI/client.p12.b64")"

check() {   # usage: check <port> [extra am-start arguments...]
  local port=$1; shift
  adb logcat -c
  adb shell am start -S -W -n com.example.niap.cert.ext.testapp/.MainActivity \
    -e openurl "https://localhost:$port/" -e ca_b64 "$CA_B64" "$@" >/dev/null
  sleep 8
  adb logcat -d -s NetworkWorker | grep -E "Request [0-9]+/|Exception|ALERT"
}
```

| Check | Command |
|---|---|
| 1 | `adb shell am start -S -W -n com.example.niap.cert.ext.testapp/.MainActivity -e openurl https://localhost:9443/` (no `ca_b64`) |
| 2–13 | `check 9443`, `check 9453`, `check 9451`, `check 9452`, `check 9449`, `check 9450`, `check 9454`, `check 9444`, `check 9445`, `check 9446`, `check 9447`, `check 9455` |
| 14 | `check 9448` |
| 15 | `check 9448 -e client_p12_b64 "$P12_B64" -e client_p12_pass changeit`, or with a KeyChain certificate (§4 step 3): `check 9448 -e client_keychain_alias <alias>` |
| 16 | `check 9451 -e repeat 2` |
| 17 | `check 9443 -e repeat 2` |
| 18 | add `-e type okhttp3` to any command |

Supported extras: `openurl` (target URL; switches the app to automation mode), `type` (`http` or `okhttp3`), `ca_b64`, `client_p12_b64`, `client_p12_pass` (default `changeit`), `client_keychain_alias` (alias of a KeyChain client certificate; the app must have been granted access once through **CHOOSE FROM KEYCHAIN**), and `repeat` (number of sequential requests sharing one session cache).

To run every case for both client stacks and compare against the expected tables automatically, use `./tools/tls-lab-repro/run_matrix.sh` ([AGD §7.2](AGD-TLS-guidance.md)). Stop the manual servers first, because the harness uses port 9443 itself.

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Failed to connect to localhost/127.0.0.1:<port>` | The `adb reverse` forward is missing, for example after an adb server restart. `manual_servers.sh` re-applies it within 5 seconds; check with `adb reverse --list`. |
| `Trust anchor for certification path not found` on every port | The trust anchor is not imported, or the wrong certificate was imported. It must be the root of the server chain, and only the first certificate in the file is used. |
| The file picker does not list the copied file | Open the picker menu, then the device storage, then the `Download` folder. Or copy the file again with `adb push`. |
| A check still shows the previous trust anchor or client certificate | Tap **CLEAR** next to it, or clear the app data: `adb shell pm clear com.example.niap.cert.ext.testapp` |

## 9. Cleanup

```bash
./tools/tls-lab-repro/manual_servers.sh stop
adb uninstall com.example.niap.cert.ext.testapp     # optional
```

If a client certificate was installed into KeyChain (§4 step 3), remove it in Settings (**Encryption & credentials** → **User credentials**).
