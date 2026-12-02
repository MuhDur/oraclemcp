# Synthetic Oracle wallet fixtures — B2.1 doctor wallet-posture probe (C1 matrix)

**Lab-only, synthetic.** Fictional subject `CN=oracle-test.invalid, O=Oracle
Synthetic Test, C=US`. No real hostnames, OCIDs, or customer identifiers.
**Do not use in production.**

These fixtures drive `tests/doctor_wallet_posture.rs`, which asserts that
`oraclemcp doctor` infers the correct Oracle-wallet posture from a static offline
probe (never a live DB connection) and never leaks a secret.

PKCS#12 / SSO containers are NOT byte-deterministic (salt/IV vary per
generation), so the committed **bytes are authoritative**: the test reads them,
it never regenerates them.

## Scenarios (one resolved wallet directory each)

| Directory                    | Files                          | Doctor posture (probed) |
|------------------------------|--------------------------------|-------------------------|
| `good_sso/`                  | `cwallet.sso`                  | `auto_login_usable` — "auto-login (cwallet.sso) usable" |
| `undecryptable_with_sso/`    | `ewallet.pem` + `cwallet.sso`  | `ewallet_undecryptable_sso_fallthrough` — "ewallet undecryptable (WrongPassword) — would fall through to cwallet.sso" |
| `undecryptable_without_sso/` | `ewallet.pem`                  | `wallet_load_would_fail` — "wallet load would fail: WrongPassword, no auto-login fallback" |
| `expired_cert/`              | `ewallet.pem` (cert only)      | `primary_usable`, but the K1 cert-expiry probe escalates the TNS/wallet check to a WARN — the certificate has expired |
| `legacy_3des_p12/`           | `ewallet.p12` (legacy 3DES)    | `primary_usable` — decrypts through the driver's `parse_ewallet_p12` |
| `unsupported_rc2_p12/`       | `ewallet.p12` (RC2-40)         | `wallet_load_would_fail` with `UnsupportedPbe` for both a directory and an explicit file |

The RC2 fixture comes from `crates/oracledb/tests/fixtures/tls/synthetic/ewallet_rc2_40.p12`
at driver revision `e308c463a3c27a5f01488472515e65ededc14ab9`.
Its SHA-256 is `fdd55d66336f089b8c9777f22ac999edddb605b54c2f17c676cd9ccf714c3b5a`.
OpenSSL identifies the certificate-bag cipher as `pbeWithSHA1And40BitRC2-CBC`
and the key-bag cipher as `pbeWithSHA1And3-KeyTripleDES-CBC`.

The `undecryptable_*` postures arise because the test probes the encrypted
`ewallet.pem` with the **wrong** wallet password, so the driver's
`parse_ewallet_pem` returns `WalletError::WrongPassword`.

The `expired_cert/` fixture (K1; iec3.6.6) is a **cert-only** `ewallet.pem`
(no private key, so no secret material) whose self-signed certificate was minted
with an explicitly EXPIRED validity window (`notBefore=2020-01-01`,
`notAfter=2020-02-01` UTC → `notAfter` epoch `1580515200`). The wallet parses as
usable (`primary_usable`), but `doctor`'s offline cert-expiry probe — reading the
cert through the `oraclemcp-db` seam over the driver's
`WalletContents::certificate_metadata()` — reports a negative `days_until_expiry`
and escalates the check to a WARN. An explicitly-past window keeps the test
deterministic (never flakes on the run date):

```bash
SUBJ="/CN=oracle-test.invalid/O=Oracle Synthetic Test/C=US"
openssl genrsa -out tmp.key 2048
# Cert only (no key) with an EXPIRED validity window.
openssl req -new -x509 -key tmp.key -out ewallet.pem -subj "$SUBJ" \
  -not_before 20200101000000Z -not_after 20200201000000Z
```

## Passwords

* `ewallet.pem` encrypted-key password (correct): `oracle-test-wallet-16`.
* The doctor/test probes with the WRONG password `WrongWalletPwZ9` to synthesize
  the `WrongPassword` posture. (Both constants live in `doctor_wallet_posture.rs`.)

## How the bytes were generated (OpenSSL 3.5.5)

```bash
SUBJ="/CN=oracle-test.invalid/O=Oracle Synthetic Test/C=US"
openssl genrsa -out ca.key 2048
openssl req -new -x509 -days 3650 -key ca.key -out ca.pem -subj "$SUBJ"
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr -subj "$SUBJ"
openssl x509 -req -days 3650 -in server.csr -CA ca.pem -CAkey ca.key \
  -CAcreateserial -out server.pem

# Encrypted PKCS#8 (PBES2 / PBKDF2 / AES-256-CBC) private key.
openssl pkcs8 -topk8 -in server.key -out server_enc_pk8.key \
  -passout pass:oracle-test-wallet-16

# ewallet.pem = leaf cert + ENCRYPTED PRIVATE KEY block. Probing it with a wrong
# password fails PKCS#8 PBES2 padding -> WalletError::WrongPassword.
cat server.pem server_enc_pk8.key > ewallet.pem
```

`cwallet.sso` is an auto-login SSO container that `orapki` produces; `orapki` is
not available here, so the committed `cwallet.sso` is copied verbatim from the
`oracledb` driver's proven synthetic fixture
`crates/oracledb/tests/fixtures/tls/cwallet_orapki.sso` (a real `orapki wallet
create -auto_login`, synthetic self-signed `CN=oracle-test.invalid`). It parses
end to end through `oraclemcp_driver_cx_protocol::tls::sso::parse_cwallet_sso`, which is
exactly the usability condition the driver's wallet loader requires before it
will fall through to auto-login.

## Driver API exercised (from the pinned `oraclemcp-driver-cx-protocol` API)

* `oraclemcp_driver_cx_protocol::tls::wallet::{resolve_wallet_dir, pem_wallet_path,
  p12_wallet_path, sso_wallet_path, parse_ewallet_pem, parse_ewallet_p12,
  SSO_WALLET_FILE_NAME}`
* `oraclemcp_driver_cx_protocol::tls::sso::parse_cwallet_sso`

## `legacy_3des_p12/` — P-U4 (D6 rider)

Oracle wallets in the field are still frequently sealed with PKCS#12's **legacy**
`pbeWithSHA1And3-KeyTripleDES-CBC` (OID `1.2.840.113549.1.12.1.3`). OpenSSL 3
will not produce it without `-legacy`, so a loader that quietly handled only
modern PBES2 would pass every other fixture here. This fixture exists so the
server wallet path is proven against the legacy shape, not just the modern one.

Note `oci::classify_wallet` only observes that a file named `ewallet.p12`
*exists* (`has_p12`); the decryption that matters happens in the doctor probe
over the driver's `parse_ewallet_p12`, which is what
`doctor_wallet_posture.rs::legacy_3des_p12_decrypts_through_the_server_wallet_path`
asserts. Its sibling control re-probes the SAME bytes with the wrong password and
requires failure — without that, a probe that merely noticed the filename would
report `primary_usable` regardless of the bytes.

Sealed with the shared fixture password `oracle-test-wallet-16`. Cert + key only;
no `cwallet.sso`, so the p12 is unambiguously the primary.

```bash
SUBJ="/CN=oracle-test.invalid/O=Oracle Synthetic Test/C=US"
openssl genrsa -out s.key 2048
openssl req -new -x509 -days 3650 -key s.key -out s.pem -subj "$SUBJ"
openssl pkcs12 -export -legacy \
  -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
  -inkey s.key -in s.pem -out ewallet.p12 \
  -passout pass:oracle-test-wallet-16 -name oracle-test-invalid
```

Verify the committed bytes really are legacy (both bags must say TripleDES):

```bash
openssl pkcs12 -info -in ewallet.p12 -passin pass:oracle-test-wallet-16 -nodes -legacy
#   PKCS7 Encrypted data: pbeWithSHA1And3-KeyTripleDES-CBC, Iteration 2048
#   Shrouded Keybag:      pbeWithSHA1And3-KeyTripleDES-CBC, Iteration 2048
```
