//! R1 release gate: `OracleRoutineArg` is adapter-internal routine plumbing and
//! must not become an agent-facing serde input type.

use std::{fs, path::Path};

#[test]
fn routine_arg_is_not_deserialize() {
    const CASE: &str = "tests/ui/routine_arg_is_not_deserialize.rs";
    let staged = rustversion::cfg!(since(1.100))
        .then(|| tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap());
    let t = trybuild::TestCases::new();
    if let Some(dir) = &staged {
        // rustc 1.100 omits only the secondary underline of assert_deserialize.
        // Match the exact definition span so the E0277, both locations and
        // the Deserialize bound still have to match the checked-in snapshot.
        let source = Path::new(CASE);
        let input = dir.path().join(source.file_name().unwrap());
        fs::copy(source, &input).unwrap();
        let expected = fs::read_to_string(source.with_extension("stderr")).unwrap()
            .replace("\r\n", "\n")
            .replace(
                " 6 | fn assert_deserialize<'de, T>()\n   |    ------------------ required by a bound in this function\n",
                " 6 | fn assert_deserialize<'de, T>()\n",
            )
            .replace(CASE, &input.to_string_lossy().replace('\\', "/"));
        fs::write(input.with_extension("stderr"), expected).unwrap();
        t.compile_fail(input);
    } else {
        t.compile_fail(CASE);
    }
}
