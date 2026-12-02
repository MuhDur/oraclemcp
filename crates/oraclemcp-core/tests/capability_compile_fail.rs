//! A9 release gate: compile-fail proofs that the read-path capability narrowing
//! is enforced by the type system, not merely by convention.
//!
//! Four fixtures (`tests/ui/*.rs`) must FAIL to compile:
//!
//! 1. `read_handler_cannot_spawn_or_remote.rs` — a read handler holding a
//!    `Cx<ReadPathCaps>` cannot perform a remote / ambient-randomness effect:
//!    the asupersync effect accessors are gated on the `HasRemote` / `HasRandom`
//!    markers, which `ReadPathCaps` does not implement, and the crate's
//!    `requires_privileged_effect` bound rejects the read row outright.
//!
//! 2. `widen_narrowed_cx_rejected.rs` — an attempt to WIDEN a narrowed
//!    `Cx<ReadPathCaps>` back to a row that re-adds SPAWN/REMOTE is rejected by
//!    `Cx::restrict`'s `SubsetOf` bound (SubsetOf monotonicity — the
//!    load-bearing safety property).
//!
//! 3. `lane_context_cannot_spawn_or_remote.rs` — the lane shell's `Cx<LaneCaps>`
//!    has the same structural no-REMOTE/no-privileged-effect guarantee.
//!
//! 4. `lane_context_cannot_widen.rs` — a lane-narrowed context cannot widen back
//!    to full authority.
//!
//! These run only on the host toolchain (trybuild invokes `rustc`), so the test
//! is a single entry point that lets trybuild discover the fixtures and compare
//! their stderr against the checked-in expectations.

use std::{fs, path::Path};

#[test]
fn capability_narrowing_is_compile_time_enforced() {
    // trybuild requires the expected stderr next to its input. Stage the 1.100
    // rendering under Cargo's test target so concurrent runs share no files.
    let staged = rustversion::cfg!(since(1.100))
        .then(|| tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap());
    let t = trybuild::TestCases::new();
    for case in [
        "tests/ui/read_handler_cannot_spawn_or_remote.rs",
        "tests/ui/widen_narrowed_cx_rejected.rs",
        "tests/ui/lane_context_cannot_spawn_or_remote.rs",
        "tests/ui/lane_context_cannot_widen.rs",
    ] {
        if let Some(dir) = &staged {
            let source = Path::new(case);
            let input = dir.path().join(source.file_name().unwrap());
            fs::copy(source, &input).unwrap();
            let expected = fs::read_to_string(source.with_extension("stderr")).unwrap();
            let expected = rust_1_100_notes(&expected.replace("\r\n", "\n"))
                .replace(case, &input.to_string_lossy().replace('\\', "/"));
            fs::write(input.with_extension("stderr"), expected).unwrap();
            t.compile_fail(input);
        } else {
            t.compile_fail(case);
        }
    }
}

// rustc 1.100 shows the enclosing impl in these two method-definition notes
// and omits the secondary underline of the function name in all three notes.
// Keep the E0277s, primary spans, bound declarations and bound labels verbatim.
fn rust_1_100_notes(expected: &str) -> String {
    let mut rendered = expected.to_owned();
    for (signature, underline, method) in [
        (
            "   | pub fn requires_privileged_effect<Caps>(_cx: &Cx<Caps>)",
            "   |        -------------------------- required by a bound in this function",
            false,
        ),
        (
            "   |     pub fn remote(&self) -> Option<&RemoteCap>",
            "   |            ------ required by a bound in this associated function",
            true,
        ),
        (
            "   |     pub fn restrict<NewCaps>(&self) -> Cx<NewCaps>",
            "   |            -------- required by a bound in this associated function",
            true,
        ),
    ] {
        let context = if method {
            "   | impl<Caps> Cx<Caps> {\n...\n"
        } else {
            ""
        };
        rendered = rendered.replace(
            &format!("{signature}\n{underline}\n"),
            &format!("{context}{signature}\n"),
        );
    }
    rendered
}
