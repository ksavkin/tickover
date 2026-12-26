//! Process-level regressions for `tickover stats`.

#![cfg(all(target_os = "macos", feature = "history"))]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tmp_home() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tickover-stats-cli-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn stats_json_fails_when_the_history_store_cannot_commit() {
    let home = tmp_home();
    let transcript = home.join(".claude/projects/example-a/demo.jsonl");
    fs::create_dir_all(transcript.parent().unwrap()).unwrap();
    fs::write(
        transcript,
        concat!(
            r#"{"type":"assistant","timestamp":"2026-01-01T00:00:00.000Z","sessionId":"sess-1","cwd":"/work/demo","message":{"id":"msg-1","model":"claude-opus-4","usage":{"input_tokens":1,"output_tokens":1}}}"#,
            "\n",
        ),
    )
    .unwrap();

    // A new store folds its first state write through `state.json.tmp`;
    // the hot-file obstruction keeps the fixture faithful to both possible
    // commit paths without touching any real application directory.
    let history = home.join("Library/Application Support/tickover/history");
    fs::create_dir_all(history.join("state.json.tmp")).unwrap();
    fs::create_dir_all(history.join("state-hot.json.tmp")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_tickover"))
        .args(["stats", "--json"])
        .env_clear()
        .env("HOME", &home)
        .output()
        .expect("run tickover stats under its isolated home");

    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        output.stdout.is_empty(),
        "a failed commit must not emit success JSON: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("tickover stats: could not commit history store:"),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let days = fs::read_to_string(history.join("days.jsonl"))
        .expect("the complete fixture usage must be ingested before the commit failure");
    assert!(!days.is_empty(), "the history day log must not be empty");
    assert!(
        days.contains("\"input\":1"),
        "the fixture usage record must reach the history day log: {days}"
    );

    let _ = fs::remove_dir_all(&home);
}
