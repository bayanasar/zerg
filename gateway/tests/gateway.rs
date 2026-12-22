// SPDX-License-Identifier: BSD-3-Clause

//! The gateway from outside, as people, programs and administrators meet it.
//! Each test runs the program itself, with a database of its own and
//! stand-ins for the suppliers and the login. They need PostgreSQL:
//! `harness/postgres.rs` says where it is looked for.

#![cfg(unix)]

mod harness;
mod stand_in;

use std::collections::BTreeMap;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::json;

use harness::program::{Answer, Program, Way, WAYS};
use harness::{run, until, Config, World, KEY_ONE, KEY_TWO, LOGIN_SECRET, PUBLIC};
use stand_in::supplier::{CACHED, INPUT};

type Row = BTreeMap<String, String>;

/// Everything secret that must be nowhere but where it belongs.
async fn assert_no_secret(w: &World, keys: &[&str]) {
    let (log, database) = (w.log(), w.database.everything().await);
    assert!(log.contains("serves on") && database.contains("mem_ada"));
    for secret in [KEY_ONE, KEY_TWO, LOGIN_SECRET].iter().chain(keys) {
        let hex: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
        assert!(!log.contains(secret), "in the log: {secret}");
        assert!(!database.contains(secret), "in the database: {secret}");
        assert!(!database.contains(&hex), "in the database: {secret}");
    }
}

fn tokens(row: &Row) -> i64 {
    let n = |name: &str| row[name].parse::<i64>().unwrap();
    n("input_tokens") + n("output_tokens")
}

/// Waits until the audit has `count` calls and none is running.
async fn settled(w: &World, count: usize) -> Vec<Row> {
    until("every call has ended in the audit", || async {
        let audit = w.audit().await;
        let ended = audit.iter().all(|call| call["result"] != "running");
        (audit.len() >= count && ended).then_some(audit)
    })
    .await
}

#[test]
fn from_signing_in_to_the_audit() {
    run(async {
        let mut w = World::new().await;

        // Bo signs in with the company's login and makes a key. It is shown
        // once.
        let mut bo = w.browser();
        let home = bo.sign_in("mem_bo").await;
        assert!(home.text.contains("You have none yet."), "{}", home.text);
        let shown = bo.press(&home, "/key").await;
        let key = shown.key();
        assert_eq!(shown.headers["cache-control"], "no-store");
        let home = bo.get("/").await;
        assert!(home.text.contains(&key[..12]) && !home.text.contains(&key));

        // Every alias answers by both protocols, whole and streamed, and the
        // call goes to the model it stands for, with the supplier's key.
        let program = w.program(&key);
        let mut used = 0;
        for (alias, supplier, model) in w.config.aliases.clone() {
            for way in WAYS {
                for stream in [false, true] {
                    let say = format!("Hello from {alias}");
                    let answer = program.call(way, alias, &say, stream).await;
                    assert_eq!(answer.status, 200, "{}", answer.text);
                    assert_eq!(answer.said(way), format!("You said: {say}"));
                    let supplier = if supplier == "one" { &w.one } else { &w.two };
                    let got = supplier.requests().pop().unwrap();
                    assert_eq!(got.body["model"], model);
                    let headers = format!("{:?}", got.headers);
                    assert!(
                        !headers.contains(&key),
                        "a person's key goes to no supplier"
                    );
                    used += INPUT + 3 + 5;
                    assert_eq!(w.used("dep_sales").await, used, "{alias} {way:?} {stream}");
                }
            }
        }

        // Another model behind an alias, without a restart.
        let pid = w.pid();
        w.reconfigure(|c| c.aliases[2] = ("cheap", "two", "two-tiny"))
            .await;
        let answer = program.call(Way::Chat, "cheap", "Hello", false).await;
        assert_eq!(answer.status, 200);
        assert_eq!(w.two.requests().pop().unwrap().body["model"], "two-tiny");
        assert_eq!(w.pid(), pid);

        // Over the department's quota, nothing goes to a supplier any more.
        // Another department has its own.
        w.reconfigure(|c| {
            c.departments.insert("dep_sales", "10".into());
        })
        .await;
        let before = w.one.requests().len();
        for way in WAYS {
            let refused = program.call(way, "default", "Hello", true).await;
            assert_eq!(refused.status, 429);
            let (kind, message) = refused.error(way);
            let expected = match way {
                Way::Messages => "rate_limit_error",
                _ => "insufficient_quota",
            };
            assert_eq!(kind, expected);
            assert!(
                message.contains("The quota of dep_sales is used up")
                    && message.contains("of 10 tokens"),
                "{message}"
            );
            assert_eq!(refused.headers["x-should-retry"], "false");
        }
        assert_eq!(w.one.requests().len(), before);
        let adas = w.key("mem_ada").await;
        let answer = w
            .program(&adas)
            .call(Way::Chat, "default", "Hi", false)
            .await;
        assert_eq!(answer.status, 200);

        // With the quota raised it works again, until the key is revoked.
        w.reconfigure(|c| {
            c.departments.insert("dep_sales", "unlimited".into());
        })
        .await;
        let answer = program.call(Way::Messages, "code", "Hello", false).await;
        assert_eq!(answer.status, 200);
        let home = bo.get("/").await;
        bo.press(&home, "/key/revoke").await;
        for way in WAYS {
            let refused = program.call(way, "default", "Hello", false).await;
            assert_eq!(refused.status, 401);
            let (_, message) = refused.error(way);
            assert!(message.contains("revoked"), "{message}");
        }

        // An administrator finds each of these in the audit.
        let audit = w.audit().await;
        let find = |of: &[(&str, &str)]| {
            let all = |row: &&Row| of.iter().all(|(name, value)| row[*name] == *value);
            audit.iter().filter(all).cloned().collect::<Vec<Row>>()
        };
        for (alias, supplier, model) in Config::default().aliases {
            for way in WAYS {
                for streamed in ["false", "true"] {
                    let found = find(&[
                        ("name", "Bo"),
                        ("alias", alias),
                        ("supplier", supplier),
                        ("model", model),
                        ("operation", way.word()),
                        ("streamed", streamed),
                        ("result", "ok"),
                        ("estimated", "false"),
                    ]);
                    let least = usize::from((alias, way) == ("code", Way::Messages)) + 1;
                    assert!((1..=least).contains(&found.len()), "{alias} {way:?}");
                    assert_eq!(found[0]["input_tokens"], (INPUT + 3).to_string());
                    assert_eq!(found[0]["cached_tokens"], CACHED.to_string());
                    assert_eq!(found[0]["output_tokens"], "5");
                    assert_eq!(found[0]["key"], key[..12]);
                    assert!(found[0]["when"].starts_with("20"));
                }
            }
            for (reason, status) in [("over_quota", "429"), ("key_revoked", "401")] {
                if alias != "default" {
                    continue;
                }
                for way in WAYS {
                    let found = find(&[
                        ("name", "Bo"),
                        ("department", "dep_sales"),
                        ("operation", way.word()),
                        ("result", "refused"),
                        ("reason", reason),
                        ("status", status),
                    ]);
                    assert_eq!(found.len(), 1, "{reason} {way:?}");
                    assert_eq!(tokens(&found[0]), 0);
                }
            }
        }
        assert_eq!(find(&[("model", "two-tiny"), ("result", "ok")]).len(), 1);
        assert_eq!(find(&[("name", "Ada"), ("result", "ok")]).len(), 1);

        assert_no_secret(&w, &[&key, &adas]).await;
    });
}

/// Reads a stream until `word` was in it `times` times.
async fn read_until(answer: &mut reqwest::Response, word: &str, times: usize) -> String {
    let mut got = String::new();
    while got.matches(word).count() < times {
        let piece = answer.chunk().await.unwrap().expect("it goes on");
        got += &String::from_utf8_lossy(&piece);
    }
    got
}

#[test]
fn a_stream_that_is_cut_is_counted() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        // In the middle of a word, or while the model says nothing.
        for (n, say) in ["again [endless]", "again [pause]"].iter().enumerate() {
            for (m, way) in WAYS.into_iter().enumerate() {
                let mut answer = program.ask(way, "default", say, true).await;
                read_until(&mut answer, "again", 1).await;
                drop(answer);
                // The supplier is told at once, so that it stops too.
                until("the supplier's stream is cut", || async {
                    (w.one.cut() == n * 3 + m + 1).then_some(())
                })
                .await;
            }
        }
        let audit = settled(&w, 6).await;
        for (call, way) in audit.iter().zip(WAYS.into_iter().cycle()) {
            assert_eq!(call["operation"], way.word());
            assert_eq!(call["result"], "cut", "{call:?}");
            assert_eq!(call["estimated"], "true");
            assert!(call["output_tokens"].parse::<i64>().unwrap() >= 3);
            assert!(call["input_tokens"].parse::<i64>().unwrap() >= 5);
        }
        // Anthropic's protocol says the input at the beginning of a stream.
        for call in [&audit[2], &audit[5]] {
            assert_eq!(call["input_tokens"], (INPUT + 2).to_string());
        }
        let sum: i64 = audit.iter().map(tokens).sum();
        assert_eq!(w.used("dep_sales").await, sum);
    });
}

#[test]
fn a_whole_answer_nobody_waits_for_is_counted() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let call = program.call(Way::Chat, "default", "be [slow]", false);
        let gave_up = tokio::time::timeout(Duration::from_millis(300), call).await;
        assert!(gave_up.is_err());
        let audit = settled(&w, 1).await;
        assert_eq!(audit[0]["result"], "cut");
        assert_eq!(audit[0]["estimated"], "false", "its supplier counted it");
        assert_eq!(tokens(&audit[0]), INPUT + 2 + 4);
        assert_eq!(w.used("dep_sales").await, INPUT + 2 + 4);
    });
}

#[test]
fn a_revoked_key_stops_what_is_running() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let mut answer = program
            .ask(Way::Messages, "default", "again [endless]", true)
            .await;
        read_until(&mut answer, "again", 1).await;

        let mut ada = w.browser();
        let people = ada.sign_in_for("/admin/people", "mem_ada").await;
        let id: i64 = w
            .database
            .query("select id from people where subject = 'mem_bo'")
            .await[0]
            .get(0);
        let people = ada
            .press(&people, &format!("/admin/people/{id}/revoke"))
            .await;
        assert!(people.text.contains("was revoked by an administrator"));

        let rest = tokio::time::timeout(Duration::from_secs(20), answer.text());
        let rest = rest.await.expect("the stream ends").unwrap();
        let last = rest.trim_end().rsplit("\n\n").next().unwrap();
        assert!(last.starts_with("event: error\n"), "{last}");
        assert!(last.contains("revoked while it ran"), "{last}");
        let audit = settled(&w, 1).await;
        assert_eq!(audit[0]["result"], "failed");
        assert_eq!(audit[0]["reason"], "key_revoked");
        assert!(tokens(&audit[0]) > INPUT);
        assert!(ada
            .get("/admin/acts")
            .await
            .text
            .contains("revoked the key of Bo"));
    });
}

#[test]
fn a_stream_its_supplier_breaks_says_so() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        for way in WAYS {
            let broken = program.call(way, "default", "one two [break]", true).await;
            assert_eq!(broken.status, 200);
            assert!(broken.said(way).starts_with("You said: one two"));
            let last = broken.events().pop().unwrap();
            assert!(last.to_string().contains("broke off"), "{last}");

            let ended = program
                .call(way, "default", "one two [error event]", true)
                .await;
            let last = ended.events().pop().unwrap();
            assert!(last.to_string().contains("Overloaded"), "{last}");
        }
        let audit = settled(&w, 6).await;
        for pair in audit.chunks(2) {
            assert_eq!(
                (&*pair[0]["result"], &*pair[0]["reason"]),
                ("failed", "stream_broken")
            );
            assert_eq!(
                (&*pair[1]["result"], &*pair[1]["reason"]),
                ("failed", "supplier_failed")
            );
            assert_eq!(pair[0]["estimated"], "true");
            assert!(tokens(&pair[0]) > 5);
        }
    });
}

#[test]
fn a_stream_without_usage_is_estimated() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        for way in WAYS {
            for stream in [false, true] {
                let answer = program.call(way, "default", "[no usage]", stream).await;
                assert_eq!(answer.said(way), "You said: [no usage]");
            }
        }
        for call in settled(&w, 6).await {
            assert_eq!(
                (&*call["result"], &*call["estimated"]),
                ("ok", "true"),
                "{call:?}"
            );
            assert!((6..100).contains(&tokens(&call)), "{call:?}");
        }
    });
}

#[test]
fn what_a_supplier_says_of_the_key_stays_here() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let clean = |answer: &Answer| {
            let all = format!("{:?} {}", answer.headers, answer.text);
            assert!(!all.contains(KEY_ONE), "{all}");
            assert!(!all.contains("x-supplier-says"), "{all}");
        };
        for way in WAYS {
            for stream in [false, true] {
                let answer = program.call(way, "default", "[echo key]", stream).await;
                clean(&answer);
                let said = answer.said(way);
                assert!(said.ends_with("The key is [removed]."), "{said}");
            }
            // About the program's own request: passed on, without the key.
            let answer = program.call(way, "default", "[status 400]", false).await;
            clean(&answer);
            assert_eq!(answer.status, 400);
            assert!(answer.text.contains("The key [removed] of org-1"));
            // About the company's account: said in the gateway's words.
            for (say, status, retry) in [
                ("[status 429]", 429, Some("7")),
                ("[status 503]", 502, Some("7")),
                ("[status 403]", 502, None),
                ("[out of credit]", 502, None),
            ] {
                let answer = program.call(way, "default", say, true).await;
                clean(&answer);
                assert_eq!(answer.status, status, "{say}");
                assert!(!answer.text.contains("org-1"), "{}", answer.text);
                assert!(answer.error(way).1.contains("model supplier one"));
                let after = answer
                    .headers
                    .get("retry-after")
                    .map(|v| v.to_str().unwrap());
                assert_eq!(after, retry, "{say}");
            }
        }

        // Nobody is followed with the key to where they point.
        let before = w.one.requests().len();
        let answer = program
            .call(Way::Chat, "default", "[elsewhere]", false)
            .await;
        assert_eq!(answer.status, 502);
        assert_eq!(w.one.requests().len(), before + 1);

        // The key is changed at the supplier, then here, without a restart.
        w.one.change_key("sk-supplier-one-new-77aa");
        let answer = program.call(Way::Chat, "default", "Hello", false).await;
        clean(&answer);
        assert_eq!(answer.status, 502);
        assert!(answer
            .text
            .contains("does not accept the gateway's own key"));
        w.write("one.key", "sk-supplier-one-new-77aa");
        until("the new key is in use", || async {
            let answer = program.call(Way::Chat, "default", "Hello", false).await;
            (answer.status == 200).then_some(())
        })
        .await;

        let audit = w.audit().await;
        for reason in [
            "supplier_rejected",
            "supplier_busy",
            "supplier_failed",
            "supplier_refused_key",
            "supplier_no_credit",
        ] {
            assert!(
                audit.iter().any(|call| call["reason"] == reason),
                "{reason}"
            );
        }
        assert_no_secret(&w, &["sk-supplier-one-new-77aa", &program.key]).await;
    });
}

#[test]
fn an_error_that_comes_with_status_200_is_told_as_one() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let errors = [
            (1000, 502, "failed (error 1000)", "supplier_failed"),
            (1002, 429, "takes no more calls", "supplier_busy"),
            (1004, 502, "the gateway's own key", "supplier_refused_key"),
            (1008, 502, "has run out", "supplier_no_credit"),
            // About the program's own request: passed on, without the key.
            (2013, 400, "The key [removed] of org-1", "supplier_rejected"),
        ];
        for (number, status, told, _) in errors {
            let say = format!("[error {number}]");
            let whole = program.call(Way::Chat, "default", &say, false).await;
            assert_eq!(whole.status, status, "{say}");
            let message = whole.error(Way::Chat).1;
            assert!(message.contains(told), "{message}");
            assert_eq!(message.contains("org-1"), number == 2013, "{message}");

            let stream = program.call(Way::Chat, "default", &say, true).await;
            let events = stream.events();
            assert_eq!(events.len(), 1, "{}", stream.text);
            assert_eq!(events[0]["error"]["message"], message);
        }

        // Responses has a form for it, which is passed on.
        let failed = program
            .call(Way::Responses, "default", "[failed]", false)
            .await;
        assert_eq!(failed.status, 200);
        assert_eq!(failed.json()["error"]["message"], "It failed.");

        let audit = settled(&w, 11).await;
        let reasons = errors.iter().flat_map(|error| [error.3; 2]);
        for (call, reason) in audit.iter().zip(reasons.chain(["supplier_failed"])) {
            let ended = (&*call["result"], &*call["reason"], &*call["estimated"]);
            assert_eq!(ended, ("failed", reason, "false"));
            assert_eq!(tokens(call), 0, "nothing was done: {call:?}");
        }
        assert_no_secret(&w, &[&program.key]).await;
    });
}

#[test]
fn a_silent_supplier_is_given_up() {
    run(async {
        let w = World::with(Config {
            quiet_seconds: 1,
            ..Config::default()
        })
        .await;
        let program = w.program(&w.key("mem_bo").await);
        for (way, stream) in [(Way::Chat, false), (Way::Messages, true)] {
            let answer = program.call(way, "default", "[silent]", stream).await;
            assert_eq!(answer.status, 504);
            assert!(answer.error(way).1.contains("sent nothing for 1 seconds"));
        }
        for call in w.audit().await {
            assert_eq!(call["reason"], "supplier_silent");
            assert_eq!(call["estimated"], "true");
            assert!(tokens(&call) > 0, "it most likely did work");
        }
    });
}

#[test]
fn content_is_kept_only_when_asked_for() {
    run(async {
        let mut w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let mut ada = w.browser();
        ada.sign_in("mem_ada").await;

        program
            .call(Way::Chat, "default", "a private matter", true)
            .await;
        assert!(!w.database.everything().await.contains("private"));
        assert!(w.database.query("select from contents").await.is_empty());
        let home = ada.get("/").await;
        assert!(home.text.contains("Prompts and answers are not kept."));

        w.reconfigure(|c| c.keep_content = true).await;
        let home = ada.get("/").await;
        assert!(home.text.contains("Prompts and answers are kept too"));
        for stream in [false, true] {
            let say = "a matter <b>for</b> the record [echo key]";
            program.call(Way::Messages, "default", say, stream).await;
        }
        let kept = until("both are kept", || async {
            let rows = w
                .database
                .query("select call from contents order by call")
                .await;
            (rows.len() == 2).then(|| rows.iter().map(|r| r.get(0)).collect::<Vec<i64>>())
        })
        .await;
        for call in kept {
            let page = ada.get(&format!("/admin/calls/{call}")).await;
            assert!(page
                .text
                .contains("a matter &lt;b&gt;for&lt;/b&gt; the record"));
            assert!(page.text.contains("You said:") || page.text.contains("You "));
            assert!(page.text.contains("[removed]"), "{}", page.text);
        }
        let acts = ada.get("/admin/acts").await;
        assert!(acts.text.contains("read the content of a call of Bo"));
        assert_no_secret(&w, &[&program.key]).await;
    });
}

#[test]
fn a_mistake_in_the_configuration_changes_nothing() {
    run(async {
        let mut w = World::unstarted(Config::default()).await;
        w.write("gateway.yaml", "suppliers: {}");
        w.start().await;
        // Nothing can be served yet, and everyone is told so.
        let program = w.program(&w.key("mem_bo").await);
        let answer = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(answer.status, 503);
        assert_eq!(program.get("/healthz").await.status, 503);
        let health = |at: &str| {
            Command::new(env!("CARGO_BIN_EXE_zerg-gateway"))
                .args(["health", "--listen", at.strip_prefix("http://").unwrap()])
                .output()
                .unwrap()
        };
        let sick = health(&w.at);
        assert!(!sick.status.success());
        assert!(String::from_utf8_lossy(&sick.stderr).contains("gateway.yaml is not right"));

        w.reconfigure(|_| {}).await;
        let answer = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(answer.status, 200);
        assert_eq!(program.get("/healthz").await.text, "ok\n");
        assert!(health(&w.at).status.success());

        // A mistake now leaves what was right in use, and shows.
        w.write("gateway.yaml", &format!("aliases: {KEY_ONE}"));
        until("the mistake is logged", || async {
            w.log()
                .contains("the configuration read before stays in use")
                .then_some(())
        })
        .await;
        let answer = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(answer.status, 200);
        assert_eq!(program.get("/healthz").await.status, 200);
        let page = w.browser().sign_in_for("/admin", "mem_ada").await;
        assert!(page.text.contains("gateway.yaml has a mistake"));
        assert!(!page.text.contains(KEY_ONE));
        assert_no_secret(&w, &[&program.key]).await;

        let checked = |w: &World| {
            Command::new(env!("CARGO_BIN_EXE_zerg-gateway"))
                .args(["check", "--config"])
                .arg(w.dir.join("gateway.yaml"))
                .output()
                .unwrap()
        };
        assert!(!checked(&w).status.success());
        w.reconfigure(|_| {}).await;
        let checked = checked(&w);
        let says = String::from_utf8(checked.stdout).unwrap();
        assert!(checked.status.success() && says.contains("alias code: two two-code"));
        assert!(!says.contains(KEY_ONE));
    });
}

#[test]
fn only_administrators_see_what_others_do() {
    run(async {
        let w = World::new().await;
        let pages = [
            "/admin",
            "/admin/people",
            "/admin/calls",
            "/admin/calls.csv",
            "/admin/calls/1",
            "/admin/acts",
        ];
        let mut bo = w.browser();
        let home = bo.sign_in("mem_bo").await;
        assert!(!home.text.contains("/admin"));
        for page in pages {
            assert_eq!(bo.get(page).await.status, 403, "{page}");
            let asked = w.browser().get(page).await;
            assert!(asked.text.contains("Who are you?"), "{page}");
        }
        let form = [("form", home.form_word())];
        let act = "/admin/people/1/stop";
        assert_eq!(bo.post(act, &form).await.status, 403);
        assert_eq!(w.browser().post(act, &form).await.status, 400);

        // An administrator's own browser does nothing another site asks: the
        // form has to come from a page.
        let mut ada = w.browser();
        let people = ada.sign_in_for("/admin/people", "mem_ada").await;
        assert_eq!(people.status, 200);
        assert_eq!(ada.post(act, &[("form", "guess")]).await.status, 400);
        assert_eq!(ada.post(act, &form).await.status, 400);
        let stopped = w
            .database
            .query("select from people where stopped_at is not null")
            .await;
        assert!(stopped.is_empty());

        // Whoever is no longer one at the login is none here at the next
        // sign-in.
        w.login.change("mem_ada", "roles", json!([]));
        let mut ada = w.browser();
        assert_eq!(ada.sign_in_for("/admin", "mem_ada").await.status, 403);
    });
}

#[test]
fn a_person_can_be_stopped_and_let_in_again() {
    run(async {
        let w = World::new().await;
        let key = w.key("mem_bo").await;
        let program = w.program(&key);
        let mut ada = w.browser();
        ada.sign_in("mem_ada").await;
        let people = ada.get("/admin/people?q=bo@").await;
        assert!(people.text.contains("Bo") && !people.text.contains("ada@"));
        let id: i64 = w
            .database
            .query("select id from people where subject = 'mem_bo'")
            .await[0]
            .get(0);
        let people = ada
            .press(&people, &format!("/admin/people/{id}/stop"))
            .await;
        assert!(people.text.contains("stopped"));

        for way in WAYS {
            let refused = program.call(way, "default", "Hello", false).await;
            assert_eq!(refused.status, 403);
            assert!(refused.error(way).1.contains("stopped this account"));
        }
        assert_eq!(program.get("/v1/models").await.status, 403);
        // Signing in again does not help.
        let mut bo = w.browser();
        let home = bo.sign_in("mem_bo").await;
        assert!(home.text.contains("has stopped your account"));
        assert!(!home.has_button("/key"));

        ada.press(&people, &format!("/admin/people/{id}/start"))
            .await;
        let answer = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(answer.status, 200);
        let acts = ada.get("/admin/acts").await.text;
        assert!(acts.contains("stopped Bo") && acts.contains("let in again Bo"));
    });
}

#[test]
fn a_person_has_one_key() {
    run(async {
        let w = World::new().await;
        let mut bo = w.browser();
        let home = bo.sign_in("mem_bo").await;
        let first = bo.press(&home, "/key").await.key();
        // The same button again, as when the page is loaded anew: nothing.
        let again = bo.press(&home, "/key").await;
        assert_eq!(again.status, 400);
        let call = |key: &str| {
            let program = w.program(key);
            async move { program.call(Way::Chat, "default", "Hi", false).await }
        };
        assert_eq!(call(&first).await.status, 200);

        let home = bo.get("/").await;
        let second = bo.press(&home, "/key").await.key();
        assert_ne!(first, second);
        let refused = call(&first).await;
        assert_eq!(refused.status, 401);
        assert!(refused.text.contains("revoked"));
        assert_eq!(call(&second).await.status, 200);

        // One that has ended is refused, and says so.
        w.database
            .query("update keys set ends_at = now() - interval '1 day' returning id")
            .await;
        let ended = call(&second).await;
        assert_eq!(ended.status, 401);
        assert!(ended.text.contains("This key ended on"), "{}", ended.text);

        // Two at once: one is left.
        let (mut a, mut b) = (w.browser(), w.browser());
        let (at_a, at_b) = (a.sign_in("mem_bo").await, b.sign_in("mem_bo").await);
        tokio::join!(a.press(&at_a, "/key"), b.press(&at_b, "/key"));
        let left = w
            .database
            .query("select from keys where revoked_at is null")
            .await;
        assert_eq!(left.len(), 1);
    });
}

#[test]
fn a_sign_in_that_is_not_right_is_refused() {
    run(async {
        let w = World::new().await;
        let nobody = |page: &harness::browser::Page| {
            assert!(!page.text.contains("Your key</h1>"), "{}", page.text);
        };
        // Without having begun here, or with an answer meant for another.
        let mut browser = w.browser();
        let page = browser.get("/login/callback?code=a&state=b").await;
        assert_eq!(page.status, 400);
        browser.get("/login").await;
        let page = browser.get("/login/callback?code=a&state=b").await;
        assert_eq!(page.status, 400);
        nobody(&page);

        // A code works once, and only in the browser that asked for it.
        let people = browser.get("/login").await;
        let mut other = w.browser();
        let chosen = format!("{}&person=mem_ada", people.url);
        assert_eq!(other.get(&chosen).await.status, 400);
        assert_eq!(browser.get(&chosen).await.status, 200);

        // Tokens that are not right, however well signed.
        for (claims, says) in [
            (json!({ "nonce": "another" }), "another sign-in"),
            (json!({ "aud": "another" }), "another client"),
            (json!({ "iss": "https://login.example" }), "another issuer"),
            (json!({ "exp": 1000 }), "it is over"),
            (json!({ "sub": "" }), "it names nobody"),
        ] {
            w.login.spoil(claims);
            let page = w.browser().sign_in("mem_ada").await;
            assert_eq!(page.status, 502, "{says}");
            nobody(&page);
            assert!(w.log().contains(says), "{says}");
        }
        w.login.spoil(json!({}));

        // A key the login has only now begun to sign with is fetched.
        w.login.rotate();
        let mut ada = w.browser();
        assert_eq!(ada.sign_in("mem_ada").await.status, 200);
        let session = ada.set.iter().find(|c| c.contains("session=")).unwrap();
        assert!(session.starts_with("__Host-zerg-session="), "{session}");
        for attribute in ["; Path=/;", "; HttpOnly", "; SameSite=Lax", "; Secure"] {
            assert!(session.contains(attribute), "{session}");
        }
        let page = ada.get("/").await;
        let policy = page.headers["content-security-policy"].to_str().unwrap();
        assert!(policy.starts_with("default-src 'none'"), "{policy}");
    });
}

#[test]
fn a_gateway_told_to_stop_ends_its_calls() {
    run(async {
        let mut w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let mut answer = program
            .ask(Way::Chat, "default", "again [endless]", true)
            .await;
        read_until(&mut answer, "again", 1).await;
        let waits = tokio::spawn({
            let program = program.clone();
            async move { program.call(Way::Chat, "default", "[silent]", false).await }
        });
        until("both calls run", || async {
            let sql = "select from calls where result = 'running'";
            (w.database.query(sql).await.len() == 2).then_some(())
        })
        .await;

        w.signal("-TERM");
        let rest = answer.text().await.unwrap();
        assert!(rest.contains("The gateway is being restarted"), "{rest}");
        assert_eq!(waits.await.unwrap().status, 503);
        assert!(w.ended().await.success());
        w.start().await;
        for call in w.audit().await {
            assert_eq!(
                (&*call["result"], &*call["reason"]),
                ("interrupted", "gateway_stopping")
            );
            assert!(tokens(&call) > 0);
        }
    });
}

#[test]
fn what_a_killed_gateway_leaves_is_ended_and_counted() {
    run(async {
        let mut w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let mut answer = program
            .ask(Way::Chat, "default", "again [endless]", true)
            .await;
        read_until(&mut answer, "again", 1).await;
        w.signal("-KILL");
        assert!(!w.ended().await.success());
        assert_eq!(w.used("dep_sales").await, 0);
        // The time a call may take passes.
        w.database
            .query("update calls set at = at - interval '3 hours' returning id")
            .await;
        w.start().await;
        let audit = settled(&w, 1).await;
        assert_eq!(audit[0]["result"], "interrupted");
        assert_eq!(audit[0]["reason"], "gateway_died");
        assert_eq!(audit[0]["estimated"], "true");
        assert!(tokens(&audit[0]) > 0);
        assert_eq!(w.used("dep_sales").await, tokens(&audit[0]));
    });
}

#[test]
fn a_program_that_goes_on_trying_does_not_fill_the_audit() {
    run(async {
        let w = World::new().await;
        w.key("mem_bo").await;
        let program = w.program("sk-zerg-not-one-of-the-gateways");
        for _ in 0..5 {
            let refused = program.call(Way::Chat, "default", "Hello", false).await;
            assert_eq!(refused.status, 401);
            assert!(refused.text.contains(&format!("Get one at {PUBLIC}")));
        }
        let none = Program::new(&w.at, "");
        let refused = none.call(Way::Messages, "default", "Hello", false).await;
        assert_eq!(refused.error(Way::Messages).0, "authentication_error");
        let audit = w.audit().await;
        let counted: Vec<(&str, i64)> = audit
            .iter()
            .map(|call| (&*call["reason"], call["times"].parse().unwrap()))
            .collect();
        // Were the minute to pass in between, there would be a row more.
        let times: i64 = counted.iter().map(|(_, times)| times).sum();
        assert_eq!(times, 6);
        assert!(audit.len() <= 3, "{counted:?}");
        assert!(audit.iter().all(|call| call["name"].is_empty()));
    });
}

#[test]
fn calls_at_the_same_time_are_all_counted() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let calls: Vec<_> = (0..40)
            .map(|n| {
                let program = program.clone();
                tokio::spawn(async move {
                    let way = WAYS[n % 3];
                    program.call(way, "default", "Hello", n % 2 == 0).await
                })
            })
            .collect();
        for call in calls {
            assert_eq!(call.await.unwrap().status, 200);
        }
        assert_eq!(w.used("dep_sales").await, 40 * (INPUT + 1 + 3));
    });
}

#[test]
fn a_call_is_counted_before_its_end_is_sent() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        // While it cannot be counted its end is held back, though not for
        // longer than three seconds.
        let held = w.database.hold("used").await;
        for stream in [false, true] {
            let since = Instant::now();
            let answer = program.call(Way::Chat, "default", "Hello", stream).await;
            assert_eq!(answer.said(Way::Chat), "You said: Hello");
            assert!(since.elapsed() >= Duration::from_secs(3), "{stream}");
        }
        assert_eq!(w.used("dep_sales").await, 0);
        drop(held);
        settled(&w, 2).await;
        assert_eq!(w.used("dep_sales").await, 2 * (INPUT + 1 + 3));
    });
}

#[test]
fn what_programs_send_and_get_besides() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_cy").await);

        // What changes the protocol's meaning goes along, the rest does not.
        let body = Way::Messages.body("code", "Hello", false);
        let request = program
            .request(Way::Messages, &body)
            .header("anthropic-beta", "one-2026-01-01,two-2026-01-01")
            .header("cookie", "a=b")
            .header("x-forwarded-for", "10.1.2.3");
        let answer = Answer::read(request.send().await.unwrap()).await;
        assert_eq!(answer.status, 200);
        assert!(answer.headers["request-id"]
            .to_str()
            .unwrap()
            .starts_with("call_"));
        let got = w.two.requests().pop().unwrap();
        assert_eq!(got.path, "/anthropic/v1/messages");
        assert_eq!(
            got.headers["anthropic-beta"],
            "one-2026-01-01,two-2026-01-01"
        );
        assert_eq!(got.headers["anthropic-version"], "2023-06-01");
        for name in ["cookie", "x-forwarded-for", "x-api-key"] {
            assert!(!got.headers.contains_key(name), "{name}");
        }

        // A chat stream's usage comes only to a program that asks for it.
        let answer = program.call(Way::Chat, "default", "Hello", true).await;
        assert!(!answer.text.contains("prompt_tokens"), "{}", answer.text);
        assert!(answer.text.ends_with("data: [DONE]\n\n"));
        let mut body = Way::Chat.body("default", "Hello", true);
        body["stream_options"] = json!({ "include_usage": true });
        let request = program.request(Way::Chat, &body);
        let answer = Answer::read(request.send().await.unwrap()).await;
        assert!(answer.text.contains("prompt_tokens"), "{}", answer.text);

        // A name that is no alias is refused with those that are.
        for way in WAYS {
            let refused = program.call(way, "one-large", "Hello", false).await;
            assert_eq!(refused.status, 404);
            let (_, message) = refused.error(way);
            assert!(message.contains("cheap, code, default"), "{message}");
        }

        // The models a program may ask for, for either protocol's clients.
        let models = program.get("/v1/models?limit=1000").await.json();
        let ids: Vec<&str> = models["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["cheap", "code", "default"]);
        assert_eq!(program.get("/v1/models/code").await.json()["id"], "code");
        assert_eq!(program.get("/v1/models/gpt").await.status, 404);
        assert_eq!(w.program("x").get("/v1/models").await.status, 401);
        assert_eq!(program.get("/v1/embeddings").await.status, 404);

        // Someone in no department counts for the one without a name.
        assert!(w.used("").await > 0);
        let page = w.browser().sign_in_for("/admin", "mem_ada").await;
        assert!(page.text.contains("no department"), "{}", page.text);
    });
}

#[test]
fn a_long_request_goes_through_and_a_senseless_one_does_not() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        // A coding agent sends its whole conversation each time.
        let long = "word ".repeat(800_000);
        let answer = program.call(Way::Messages, "code", &long, false).await;
        assert_eq!(answer.status, 200);

        let body = Way::Messages.body("code", &"x".repeat(33 * 1024 * 1024), false);
        let refused = program.request(Way::Messages, &body).send().await;
        // It is told before it has sent everything, and may then find the
        // connection closed.
        if let Ok(refused) = refused {
            assert_eq!(refused.status(), 413);
        }
        let audit = settled(&w, 2).await;
        assert_eq!(audit[1]["reason"], "too_large");
        assert_eq!(w.two.requests().len(), 1);
    });
}

#[test]
fn a_model_of_ones_own_is_one_more_supplier() {
    run(async {
        let mut w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        w.reconfigure(|c| c.aliases[0] = ("default", "house", "our-own"))
            .await;
        for way in [Way::Chat, Way::Responses] {
            let answer = program.call(way, "default", "Hello", true).await;
            assert_eq!(answer.said(way), "You said: Hello");
            let got = w.house.requests().pop().unwrap();
            assert_eq!(got.body["model"], "our-own");
            assert!(!got.headers.contains_key("authorization"));
        }
        let refused = program.call(Way::Messages, "default", "Hello", true).await;
        assert_eq!(refused.status, 400);
        let (_, message) = refused.error(Way::Messages);
        assert!(message.contains("only OpenAI's"), "{message}");
        let audit = w.audit().await;
        assert_eq!(audit[1]["supplier"], "house");
        assert_eq!(audit[2]["reason"], "not_offered");
    });
}

#[test]
fn a_key_is_revoked_on_the_command_line() {
    run(async {
        let w = World::new().await;
        let key = w.key("mem_bo").await;
        let revoke = |key: &str| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_zerg-gateway"));
            command.args(["revoke", key]).env_clear();
            w.database.tell(&mut command, &w.dir);
            command.output().unwrap()
        };
        let nothing = revoke("sk-zerg-0000");
        assert!(!nothing.status.success());
        let done = revoke(&key);
        assert!(done.status.success(), "{done:?}");
        let says = String::from_utf8(done.stdout).unwrap();
        assert!(says.contains("Bo") && !says.contains(&key), "{says}");
        let program = w.program(&key);
        let refused = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(refused.status, 401);
        let acts = w.browser().sign_in_for("/admin/acts", "mem_ada").await;
        assert!(acts.text.contains("the command line"));
    });
}

#[test]
fn the_image_is_built_with_the_pinned_rust() {
    let pinned = include_str!("../../rust-toolchain.toml");
    let version = pinned
        .lines()
        .find_map(|l| l.strip_prefix("channel = \"")?.strip_suffix('"'))
        .expect("a version");
    let image = include_str!("../Dockerfile");
    assert!(image.contains(&format!("library/rust:{version}-")));
}

#[test]
fn a_gateway_waits_for_its_database() {
    run(async {
        let mut w = World::unstarted(Config::default()).await;
        w.database.open(false).await;
        w.spawn();
        until("it says that it waits", || async {
            w.log().contains("trying again").then_some(())
        })
        .await;
        // It can be told to stop meanwhile.
        w.signal("-TERM");
        assert!(w.ended().await.success());
        w.spawn();
        w.database.open(true).await;
        until("it serves", || async {
            w.log().contains("serves on").then_some(())
        })
        .await;
    });
}

#[test]
fn an_older_gateway_does_not_touch_newer_tables() {
    run(async {
        let mut w = World::new().await;
        w.signal("-TERM");
        assert!(w.ended().await.success());
        let newer = "insert into migrations (number) values (1000)";
        w.database.query(newer).await;
        w.spawn();
        until("it says why it does not serve", || async {
            w.log().contains("from a newer version").then_some(())
        })
        .await;
        assert_eq!(w.log().matches("serves on").count(), 1);
    });
}

#[test]
fn without_its_database_no_call_goes_unrecorded() {
    run(async {
        let w = World::new().await;
        let program = w.program(&w.key("mem_bo").await);
        let first = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(first.status, 200);
        let before = w.one.requests().len();

        // One stream is running when the database goes away.
        let mut answer = program
            .ask(Way::Messages, "default", "again [endless]", true)
            .await;
        read_until(&mut answer, "again", 1).await;
        w.database.open(false).await;
        for way in WAYS {
            let refused = program.call(way, "default", "Hello", false).await;
            assert_eq!(refused.status, 503);
            assert!(refused.error(way).1.contains("cannot reach its database"));
        }
        assert_eq!(w.one.requests().len(), before + 1);
        assert_eq!(program.get("/healthz").await.status, 503);

        // Its end is recorded when the database is back.
        drop(answer);
        tokio::time::sleep(Duration::from_millis(500)).await;
        w.database.open(true).await;
        let audit = settled(&w, 2).await;
        assert_eq!(audit[1]["result"], "cut");
        let sum: i64 = audit.iter().map(tokens).sum();
        assert_eq!(w.used("dep_sales").await, sum);
        let again = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(again.status, 200);

        // One that hangs is not waited for either.
        let _held = w.database.hold("calls").await;
        let before = w.one.requests().len();
        let refused = program.call(Way::Chat, "default", "Hello", false).await;
        assert_eq!(refused.status, 503);
        assert_eq!(w.one.requests().len(), before);
    });
}
