// SPDX-License-Identifier: BSD-3-Clause

//! The forge and GitHub each read their own CI workflow. They must run the
//! same checks: this fails `cargo test`, and so both CIs, when they drift.

use std::fs;
use std::path::Path;

use serde_norway::Value;

/// The only step allowed to differ: the forge's runner may lack rustup, so
/// its run may install it first. It must still end with GitHub's lines.
const TOOLCHAIN: &str = "Toolchain from rust-toolchain.toml";

fn workflow(rel: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(rel);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_norway::from_str(&text).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

#[test]
fn both_ci_workflows_run_the_same_checks() {
    let github = workflow(".github/workflows/ci.yml");
    let forge = workflow(".forgejo/workflows/ci.yml");
    assert_eq!(
        github.get("on"),
        forge.get("on"),
        "the two run on different events"
    );

    let jobs = |w: &Value| -> Vec<String> {
        w["jobs"]
            .as_mapping()
            .expect("jobs")
            .keys()
            .map(|k| k.as_str().expect("job name").to_string())
            .collect()
    };
    assert_eq!(jobs(&github), jobs(&forge), "the two have different jobs");

    for job in jobs(&github) {
        let (g, f) = (&github["jobs"][job.as_str()], &forge["jobs"][job.as_str()]);
        // Everything of a job but where it runs and its shell must match.
        let rest = |j: &Value| {
            let mut j = j.as_mapping().expect("job").clone();
            for key in ["runs-on", "defaults", "steps"] {
                j.remove(key);
            }
            j
        };
        assert_eq!(rest(g), rest(f), "{job}: different settings");
        let steps = |j: &Value| j["steps"].as_sequence().expect("steps").clone();
        let (gs, fs) = (steps(g), steps(f));
        assert_eq!(gs.len(), fs.len(), "{job}: different number of steps");
        for (a, b) in gs.iter().zip(&fs) {
            let name = text(a, "name").or(text(a, "uses")).unwrap_or("");
            if name != TOOLCHAIN {
                assert_eq!(a, b, "{job}/{name}: different step");
                continue;
            }
            // The whole step but its run matches; GitHub's run is the
            // forge's last lines, whole.
            let without_run = |x: &Value| {
                let mut x = x.as_mapping().expect("step").clone();
                x.remove("run");
                x
            };
            assert_eq!(
                without_run(a),
                without_run(b),
                "{job}/{name}: different step"
            );
            let ra: Vec<&str> = text(a, "run").unwrap_or("").lines().collect();
            let rb: Vec<&str> = text(b, "run").unwrap_or("").lines().collect();
            assert!(
                !ra.is_empty() && rb.ends_with(&ra),
                "{job}/{name}: the forge's run must end with GitHub's lines"
            );
        }
    }
}
