//! iec3.2.35 — driver-adoption cross-check: the doctor's offline wallet-posture
//! inference (`probe_wallet_posture`) must not drift from the driver's now-public
//! authoritative precedence resolver (the driver's `resolve_wallet`, exposed
//! through the `oraclemcp-db` adapter seam as `resolve_wallet_choice`).
//!
//! The doctor keeps its OWN posture logic on purpose (option (b)): the driver's
//! `resolve_wallet` deliberately DISCARDS the specific `WalletError` class on a
//! successful fallthrough (it returns `chosen == Sso`, not "the pem failed with
//! WrongPassword"), and it reports "no wallet files" as an `Err`, whereas the doctor
//! must surface the exact error class + a distinct `NoWalletFiles` posture and
//! keep its audited secret-free output shape stable. This test pins the two
//! decisions together so the precedence / fallthrough-eligibility inference can
//! never silently drift from the driver.

use std::path::{Path, PathBuf};

use asupersync::{Cx, runtime::RuntimeBuilder};
use oraclemcp_core::doctor::{
    CheckStatus, DoctorContext, DoctorWalletErrorKind, DoctorWalletPosture, probe_wallet_posture,
    run_doctor,
};
use oraclemcp_db::{WalletFileChoice, WalletResolveError, resolve_wallet_choice};

/// Same wrong wallet password the C1 posture fixtures are probed with, so the
/// encrypted `ewallet.pem` fails `WrongPassword` in both the doctor probe and the
/// driver resolver.
const WRONG_WALLET_PASSWORD: &str = "WrongWalletPwZ9";
const FIXTURE_PASSWORD: &str = "oracle-test-wallet-16";

fn wallet_fixture_dir(scenario: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests");
    p.push("fixtures");
    p.push("wallet");
    p.push(scenario);
    p
}

fn assert_p12_outcome(
    path: &Path,
    password: &str,
    failure: Option<(DoctorWalletErrorKind, WalletResolveError)>,
) {
    let resolved = resolve_wallet_choice(path, Some(password));
    let posture = probe_wallet_posture(path, Some(password));
    let ctx = DoctorContext {
        wallet_location: Some(path.to_str().unwrap().to_owned()),
        wallet_password: Some(password.to_owned()),
        ..DoctorContext::default()
    };
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let doctor = runtime.block_on(async { run_doctor(&Cx::current().unwrap(), &ctx).await });
    let check = doctor.checks.iter().find(|c| c.id == 2).unwrap();
    let json = serde_json::to_string(check).unwrap();
    assert!(!json.contains("selected-client"));
    assert!(!json.contains(password));
    assert!(!posture.fallthrough);
    match failure {
        None => {
            let choice = resolved.expect("the resolver must load the selected PKCS#12");
            assert_eq!(choice.chosen, WalletFileChoice::P12);
            assert_eq!(choice.attempted_primary, Some(WalletFileChoice::P12));
            assert!(!choice.fell_through);
            assert_eq!(posture.posture, DoctorWalletPosture::PrimaryUsable);
            assert_eq!(posture.usable_file, Some(choice.chosen.file_name()));
            assert_eq!(posture.error_kind, None);
            let expiry = check
                .wallet_cert_expiry
                .expect("selected certificate expiry");
            let dir = wallet_fixture_dir("legacy_3des_p12");
            let expected = oraclemcp_db::wallet_certificate_validity(&dir, Some(password)).unwrap();
            assert_eq!(
                Some(expiry.expires_at),
                expected.iter().map(|cert| cert.not_after).min()
            );
            let status = if expiry.days_until_expiry < 30 {
                CheckStatus::Warn
            } else {
                CheckStatus::Pass
            };
            assert_eq!(check.status, status);
        }
        Some((kind, driver_error)) => {
            assert_eq!(resolved, Err(driver_error));
            assert_eq!(posture.posture, DoctorWalletPosture::WalletLoadWouldFail);
            assert_eq!(posture.error_kind, Some(kind));
            assert_eq!(posture.failed_file, Some(WalletFileChoice::P12.file_name()));
            assert_eq!(posture.usable_file, None);
            assert_eq!(check.status, CheckStatus::Fail);
            assert_eq!(check.wallet_cert_expiry, None);
        }
    }
    assert_eq!(
        check.wallet_posture.as_ref(),
        Some(&posture),
        "{}",
        check.detail
    );
}

fn with_explicit_p12(fixture: &str, check: impl FnOnce(&Path)) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("selected-client.P12");
    std::fs::copy(
        wallet_fixture_dir("good_sso").join("cwallet.sso"),
        tmp.path().join("cwallet.sso"),
    )
    .unwrap();
    std::fs::copy(wallet_fixture_dir(fixture).join("ewallet.p12"), &path).unwrap();
    check(&path);
}

#[test]
fn explicit_p12_loads_selected_file_beside_usable_sso() {
    with_explicit_p12("legacy_3des_p12", |path| {
        assert_p12_outcome(path, FIXTURE_PASSWORD, None)
    });
}

#[test]
fn explicit_p12_wrong_password_beside_usable_sso() {
    with_explicit_p12("legacy_3des_p12", |path| {
        assert_p12_outcome(
            path,
            WRONG_WALLET_PASSWORD,
            Some((
                DoctorWalletErrorKind::WrongPassword,
                WalletResolveError::WrongPassword,
            )),
        )
    });
}

#[test]
fn explicit_p12_rc2_beside_usable_sso() {
    with_explicit_p12("unsupported_rc2_p12", |path| {
        assert_p12_outcome(
            path,
            FIXTURE_PASSWORD,
            Some((
                DoctorWalletErrorKind::UnsupportedPbe,
                WalletResolveError::UnsupportedPbe,
            )),
        )
    });
}

#[test]
fn directory_named_p12_with_rc2_wallet_reports_unsupported_pbe() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("directory.p12");
    std::fs::create_dir(&path).unwrap();
    std::fs::copy(
        wallet_fixture_dir("unsupported_rc2_p12").join("ewallet.p12"),
        path.join("ewallet.p12"),
    )
    .unwrap();
    assert_p12_outcome(
        &path,
        FIXTURE_PASSWORD,
        Some((
            DoctorWalletErrorKind::UnsupportedPbe,
            WalletResolveError::UnsupportedPbe,
        )),
    );
}

/// For every C1 fixture, the doctor's posture and the driver's authoritative
/// `resolve_wallet` outcome must AGREE on precedence and fallthrough.
#[test]
fn doctor_posture_agrees_with_driver_resolve_wallet() {
    // good_sso: only an auto-login cwallet.sso → chosen directly, no primary,
    // no fallthrough.
    {
        let dir = wallet_fixture_dir("good_sso");
        let report = probe_wallet_posture(&dir, Some(WRONG_WALLET_PASSWORD));
        let resolved =
            resolve_wallet_choice(&dir, Some(WRONG_WALLET_PASSWORD)).expect("good_sso resolves");
        assert_eq!(report.posture, DoctorWalletPosture::AutoLoginUsable);
        assert_eq!(resolved.chosen, WalletFileChoice::Sso);
        assert_eq!(resolved.attempted_primary, None);
        assert!(!resolved.fell_through);
        assert_eq!(report.fallthrough, resolved.fell_through);
    }

    // undecryptable_with_sso: encrypted ewallet.pem (wrong password ⇒ WrongPassword,
    // a fallthrough-eligible class) + a usable cwallet.sso → the driver falls
    // through, and the doctor must classify the SAME fallthrough.
    {
        let dir = wallet_fixture_dir("undecryptable_with_sso");
        let report = probe_wallet_posture(&dir, Some(WRONG_WALLET_PASSWORD));
        let resolved = resolve_wallet_choice(&dir, Some(WRONG_WALLET_PASSWORD))
            .expect("with_sso falls through to a usable sso");
        assert_eq!(
            report.posture,
            DoctorWalletPosture::EwalletUndecryptableSsoFallthrough
        );
        assert_eq!(resolved.chosen, WalletFileChoice::Sso);
        assert_eq!(resolved.attempted_primary, Some(WalletFileChoice::Pem));
        assert!(resolved.fell_through);
        assert!(resolved.fallthrough_eligible);
        // The doctor agrees a fallthrough occurred, and its named failed file
        // matches the driver's attempted primary.
        assert!(report.fallthrough);
        assert_eq!(
            report.failed_file,
            resolved.attempted_primary.map(|f| f.file_name()),
            "doctor's failed_file must match the driver's attempted primary"
        );
    }

    // undecryptable_without_sso: the same encrypted ewallet.pem, no sso → the
    // driver surfaces the typed WrongPassword error verbatim (no fallthrough), and
    // the doctor must classify a hard load failure with the SAME error class.
    {
        let dir = wallet_fixture_dir("undecryptable_without_sso");
        let report = probe_wallet_posture(&dir, Some(WRONG_WALLET_PASSWORD));
        let resolved = resolve_wallet_choice(&dir, Some(WRONG_WALLET_PASSWORD));
        assert_eq!(report.posture, DoctorWalletPosture::WalletLoadWouldFail);
        assert_eq!(
            report.error_kind,
            Some(DoctorWalletErrorKind::WrongPassword)
        );
        assert!(!report.fallthrough);
        assert_eq!(
            resolved,
            Err(WalletResolveError::WrongPassword),
            "the driver surfaces the primary's WrongPassword verbatim with no sso fallback"
        );
    }
}
