//! Pattern: Test support - the NAMED skip of the oracle rows (`sign_oracle.rs`) on a system without the `rpm` tool: the rows run on Linux
//! only, because `rpmkeys` is the oracle there; elsewhere this test says so in the log instead of a silent gap.
#![cfg(not(target_os = "linux"))]

#[test]
fn the_oracle_rows_run_on_linux_only() {
    eprintln!(
        "SKIPPED sign_oracle.rs: the oracle `rpmkeys` of the rpm tool exists on Linux only (the refusal rows in sign_refusals.rs run here)"
    );
}
