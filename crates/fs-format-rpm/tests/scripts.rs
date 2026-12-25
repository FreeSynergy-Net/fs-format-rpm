//! Pattern: none (test). The scripts a package carries run as root, so which of them are there is reported as data: the kind and the
//! interpreters. The text of a script is never read, kept or run.

mod common;

use common::{Files, Tag, rpm_tagged, run};
use fs_format_rpm::{Limits, Refusal, ScriptKind};

fn read_with(more: &[Tag]) -> Result<Vec<(ScriptKind, Vec<String>)>, Refusal> {
    let bytes = rpm_tagged("identity", more, &Files::of(&[]), b"");
    run(&bytes, Limits::default()).map(|r| {
        r.scripts
            .into_iter()
            .map(|s| (s.kind, s.interpreters))
            .collect()
    })
}

#[test]
fn a_package_without_scripts_reports_none() {
    assert_eq!(read_with(&[]).unwrap(), []);
}

#[test]
fn each_scriptlet_kind_is_reported_with_its_interpreter() {
    let kinds = [
        (1023, 1085, ScriptKind::PreInstall),
        (1024, 1086, ScriptKind::PostInstall),
        (1025, 1087, ScriptKind::PreUninstall),
        (1026, 1088, ScriptKind::PostUninstall),
        (1151, 1153, ScriptKind::PreTransaction),
        (1152, 1154, ScriptKind::PostTransaction),
        (1079, 1091, ScriptKind::Verify),
    ];
    for (script, interpreter, kind) in kinds {
        let got = read_with(&[
            Tag::Text(script, "echo hi"),
            Tag::Text(interpreter, "/bin/sh"),
        ])
        .unwrap();
        assert_eq!(got, [(kind, vec!["/bin/sh".to_owned()])], "{kind:?}");
        // an interpreter alone is a script too (`%post -p /sbin/ldconfig` has no text)
        let got = read_with(&[Tag::Text(interpreter, "/sbin/ldconfig")]).unwrap();
        assert_eq!(got, [(kind, vec!["/sbin/ldconfig".to_owned()])], "{kind:?}");
    }
}

#[test]
fn a_trigger_and_a_file_trigger_are_reported_with_every_interpreter() {
    let got = read_with(&[
        Tag::Texts(1065, &["one", "two"]),
        Tag::Texts(1092, &["/bin/sh", "<lua>"]),
        Tag::Texts(5066, &["x"]),
        Tag::Texts(5067, &["/bin/sh"]),
        Tag::Texts(5076, &["x"]),
        Tag::Texts(5077, &["/bin/bash"]),
    ])
    .unwrap();
    assert_eq!(
        got,
        [
            (
                ScriptKind::Trigger,
                vec!["/bin/sh".to_owned(), "<lua>".to_owned()]
            ),
            (ScriptKind::FileTrigger, vec!["/bin/sh".to_owned()]),
            (
                ScriptKind::TransactionFileTrigger,
                vec!["/bin/bash".to_owned()]
            ),
        ]
    );
}

#[test]
fn the_text_of_a_script_is_never_read() {
    // a script text over `max_text`, with a control character: reported as present, no refusal (it is not looked at)
    let text = format!("\u{1}{}", "x".repeat(200_000));
    let got = read_with(&[Tag::Text(1024, &text)]).unwrap();
    assert_eq!(got, [(ScriptKind::PostInstall, Vec::new())]);
}

#[test]
fn a_hostile_or_overlong_interpreter_is_refused() {
    assert_eq!(
        read_with(&[Tag::Text(1086, "/bin/sh\n-c")]).unwrap_err(),
        Refusal::BadName
    );
    let long = "x".repeat(300);
    assert!(matches!(
        read_with(&[Tag::Text(1086, &long)]).unwrap_err(),
        Refusal::TooLarge(fs_format_rpm::Bound::Text)
    ));
}
