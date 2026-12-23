// SPDX-License-Identifier: BSD-3-Clause

//! `zerg install` as it is run, up to where Docker would be needed.

#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

/// What it says when it is run with these words and answers.
fn install(dir: &std::path::Path, words: &[&str], answers: &str) -> (Option<i32>, String) {
    let mut run = Command::new(env!("CARGO_BIN_EXE_zerg"))
        .arg("install")
        .args(words)
        .arg("--dir")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may end before it read them.
    let _ = run.stdin.take().unwrap().write_all(answers.as_bytes());
    let out = run.wait_with_output().unwrap();
    (out.status.code(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn an_install_stays_the_edition_it_is() {
    let dir = std::env::temp_dir().join(format!("zerg-editions-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let kept = dir.join("answers.yaml");
    let home = include_str!("../answers.home.example.yaml");
    fs::write(&kept, home).unwrap();
    let (code, said) = install(&dir, &["company"], "");
    assert_ne!(code, Some(0));
    assert!(
        said.contains("has an install of the home edition"),
        "{said}"
    );
    assert_eq!(fs::read_to_string(&kept).unwrap(), home);
    // Unasked, it is the one that is there: the first question is a home's.
    let (_, said) = install(&dir, &[], "");
    assert!(
        said.contains("Your name, as the others at home know it [Ana]"),
        "{said}"
    );

    // Where there is none, it asks which.
    fs::remove_file(&kept).unwrap();
    let (code, said) = install(&dir, &[], "neither\n");
    assert_ne!(code, Some(0));
    assert!(said.contains("home") && said.contains("company"), "{said}");
    assert!(!kept.exists());
    let (code, said) = install(&dir, &["cluster"], "");
    assert_ne!(code, Some(0));
    assert!(said.contains("home") && said.contains("company"), "{said}");
    fs::remove_dir_all(&dir).unwrap();
}
