use kinbase::time::{proof_clock, receipt_clock_skew};
use std::{env, process::Command, thread};

const NOON: &str = "2026-01-01T12:00:00.000Z";

// The offset is process-wide. Give each case its own clock, even when the
// caller already has an offset set, without changing any sibling's clock.
fn with_receiver_offset(seconds: &str, check: impl FnOnce(&str)) {
    if env::var_os("KINBASE_RECEIPT_CLOCK_CHILD").is_some() {
        check(&proof_clock().as_of);
        return;
    }

    let home = tempfile::tempdir().unwrap();
    let test = thread::current();
    let name = test.name().expect("test name");
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", name])
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_STATE_HOME", home.path().join("state"))
        .env("KINBASE_RECEIPT_CLOCK_CHILD", "1")
        .env("KINBASE_PROOF_CLOCK", NOON)
        .env("KINBASE_PROOF_CLOCK_OFFSET_SECONDS", seconds)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(name),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_receipt_may_lead_by_exactly_five_minutes() {
    with_receiver_offset("0", |clock| {
        assert_eq!(clock, NOON);
        let skew = |claim| receipt_clock_skew(claim, clock);
        assert_eq!(skew("2026-01-01T12:04:59.999Z"), None);
        assert_eq!(skew("2026-01-01T12:05:00.000Z"), None);
        assert_eq!(skew("2026-01-01T12:05:00.001Z"), Some(("ahead", 300)));
    });
}

#[test]
fn a_receipt_may_trail_by_exactly_five_minutes() {
    with_receiver_offset("0", |clock| {
        assert_eq!(clock, NOON);
        let skew = |claim| receipt_clock_skew(claim, clock);
        assert_eq!(skew("2026-01-01T11:55:00.001Z"), None);
        assert_eq!(skew("2026-01-01T11:55:00.000Z"), None);
        assert_eq!(skew("2026-01-01T11:54:59.999Z"), Some(("behind", -300)));
    });
}

#[test]
fn advancing_the_receiver_only_extends_the_behind_bound() {
    with_receiver_offset("60", |clock| {
        assert_eq!(clock, "2026-01-01T12:01:00.000Z");
        let skew = |claim| receipt_clock_skew(claim, clock);
        assert_eq!(skew("2026-01-01T11:55:00.000Z"), None);
        assert_eq!(skew("2026-01-01T11:54:59.999Z"), Some(("behind", -360)));
        assert_eq!(skew("2026-01-01T12:06:00.001Z"), Some(("ahead", 300)));
    });
}
