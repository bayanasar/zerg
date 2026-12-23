// SPDX-License-Identifier: BSD-3-Clause
//! The service with the engine itself.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};
use zerg_search::access::Access;
use zerg_search::id::DocId;
use zerg_search::index::{Batch, Head};
use zerg_search::passage::Passage;
use zerg_search::source::Source;

use crate::support::{groups, until, within, Engine, Shelf, World};

/// Made-up documents of a company, in Simplified and Traditional Chinese,
/// English and mixtures, with searches and questions about them.
#[derive(Deserialize)]
pub struct Paper {
    pub id: String,
    pub title: String,
    pub text: String,
}

#[derive(Deserialize)]
pub struct Golden {
    pub queries: Vec<Asked>,
    pub questions: Vec<Asked>,
    /// Questions that none of the documents answers.
    pub unanswerable: Vec<String>,
}

#[derive(Deserialize)]
pub struct Asked {
    pub q: String,
    /// The document that answers it.
    pub doc: String,
    /// What the right passage says.
    pub want: String,
}

pub fn papers() -> Vec<Paper> {
    serde_json::from_str(include_str!("golden/documents.json")).unwrap()
}

pub fn golden() -> Golden {
    serde_json::from_str(include_str!("golden/questions.json")).unwrap()
}

fn texts(answer: &Value, list: &str, field: &str) -> Vec<String> {
    let entries = answer[list].as_array().unwrap();
    entries
        .iter()
        .map(|entry| entry[field].as_str().unwrap().to_string())
        .collect()
}

fn many(answer: &Value) -> usize {
    answer["results"].as_array().unwrap().len()
}

fn urls(answer: &Value, list: &str) -> Vec<String> {
    let entries = answer[list].as_array().unwrap();
    let id = |entry: &Value| {
        let url = entry["source"]["url"].as_str().unwrap();
        url.rsplit('/').next().unwrap().to_string()
    };
    entries.iter().map(id).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn chinese_in_both_scripts_english_and_mixtures_are_found() {
    let shelf = Shelf::default();
    let papers = papers();
    for paper in &papers {
        shelf.put(&paper.id, &paper.title, &paper.text, groups(&["staff"]));
    }
    let world = World::start(shelf).await;
    world.until_indexed(papers.len()).await;
    let golden = golden();
    let (mut missed, mut unanswered) = (Vec::new(), Vec::new());
    for asked in &golden.queries {
        let answer = world.search(&["staff"], &asked.q).await;
        if !urls(&answer, "results")
            .iter()
            .take(3)
            .any(|id| *id == asked.doc)
        {
            missed.push(&asked.q);
        }
    }
    for asked in &golden.questions {
        let answer = world.ask(&["staff"], &asked.q).await;
        let right = |text: &String| text.contains(&asked.want);
        if !texts(&answer, "passages", "text").iter().any(right) {
            unanswered.push(&asked.q);
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    // Two of the questions share no telling word with the text that answers
    // them: it takes someone who knows what they mean.
    println!("{unanswered:#?}");
    assert!(unanswered.len() <= 2 && golden.questions.len() > 40);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn someone_without_access_finds_nothing_anywhere() {
    let shelf = Shelf::default();
    let secret = "# 裁员名单\n\n2027年第一季度裁员名单 severance zebra-4711，补偿金为六个月工资。";
    shelf.put("secret", "裁员计划 Layoffs", secret, groups(&["hr"]));
    shelf.put(
        "open",
        "工资发放",
        "工资每月十日发放。severance is explained elsewhere.",
        groups(&["staff"]),
    );
    // Lets in staff, except those who are also temps, unless they lead.
    let mixed = Access {
        grant: groups(&["lead"]).allow,
        deny: groups(&["temp"]).allow,
        allow: groups(&["staff"]).allow,
    };
    shelf.put("mixed", "年会 Party", "年会 quokka 安排", mixed);
    let world = World::start(shelf).await;
    world.until_indexed(3).await;

    // It is there.
    assert_eq!(many(&world.search(&["hr"], "裁员计划").await), 1);
    assert_eq!(
        texts(
            &world.ask(&["hr"], "补偿金是多少？").await,
            "passages",
            "text"
        )
        .len(),
        1
    );

    let id = DocId::new("shelf", "secret").to_string();
    for (who, theirs) in [(&["staff"][..], 1), (&[][..], 0), (&["HR", "hr "][..], 0)] {
        for query in [
            "裁员计划 Layoffs",
            "裁員計劃",
            "layoffs",
            "zebra-4711",
            "zebr",
            "\"裁员名单\"",
            "名单 补偿金",
            "severance",
            "六个月 工资",
            "2027",
            &id,
            "-walrus 裁员",
        ] {
            let found = world.search(who, query).await;
            // "severance" and 工资 are also in a document that staff may read.
            let shared = ["severance", "六个月 工资"].contains(&query);
            let expected = if shared { theirs } else { 0 };
            assert_eq!(found["more"], false);
            assert_eq!(many(&found), expected, "{who:?} {query}: {found:#}");
            let asked = world.ask(who, query).await;
            let passages = asked["passages"].as_array().unwrap().len();
            assert_eq!(passages, expected, "{who:?} {query}: {asked:#}");
            assert!(
                expected > 0 || asked["answerable"] == false,
                "{who:?} {query}"
            );
            // Not the query, which comes back as it was sent.
            for part in [&found["results"], &asked["passages"]] {
                let part = part.to_string();
                for word in ["裁员", "Layoffs", "zebra", "补偿金", &id, "secret"] {
                    assert!(!part.contains(word), "{who:?} {query}: {part}");
                }
            }
        }
    }

    for (who, sees) in [
        (&["staff"][..], 1),
        (&["temp"][..], 0),
        (&["staff", "temp"][..], 0),
        (&["staff", "temp", "lead"][..], 1),
        (&["lead"][..], 1),
    ] {
        assert_eq!(many(&world.search(who, "quokka").await), sees, "{who:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn groups_that_look_alike_are_not_alike() {
    let shelf = Shelf::default();
    shelf.put(
        "a",
        "Salaries",
        "The salaries of everyone.",
        groups(&["HR"]),
    );
    let world = World::start(shelf).await;
    world.until_indexed(1).await;
    assert_eq!(many(&world.search(&["HR"], "salaries").await), 1);
    // The engine itself takes all of these for the same.
    for alike in ["hr", "Hr", "ＨＲ", " HR", "HR ", "H\u{200D}R"] {
        assert_eq!(
            many(&world.search(&[alike], "salaries").await),
            0,
            "{alike:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn edits_deletions_and_permissions_follow_the_source() {
    let shelf = Shelf::default();
    let long: String = (0..60)
        .map(|i| format!("第{i}条，关于宽带的规定。\n\n{}\n\n", "内容".repeat(60)))
        .collect();
    shelf.put(
        "a",
        "Alpha",
        &format!("{long}The last word is walrus."),
        groups(&["staff"]),
    );
    shelf.put("b", "Beta", "A page about walrus food.", groups(&["staff"]));
    let world = World::start(shelf.clone()).await;
    world.until_indexed(2).await;
    world.until_found(&["staff"], "walrus", 2).await;

    // Shorter now: nothing of the old end is left.
    shelf.put("a", "Alpha", "Only this about otters.", groups(&["staff"]));
    world.until_found(&["staff"], "otters", 1).await;
    world.until_found(&["staff"], "walrus", 1).await;
    let stored = world.engine.index().await.stored().await.unwrap();
    let id = DocId::new("shelf", "a");
    assert_eq!(
        stored
            .iter()
            .find(|doc| doc.id == id)
            .unwrap()
            .head
            .passages,
        1
    );

    // Another reader, both ways, without reading the document again.
    shelf.read_since();
    shelf.set_access("b", groups(&["hr"]));
    world.until_found(&["staff"], "walrus", 0).await;
    world.until_found(&["hr"], "walrus", 1).await;
    shelf.set_access("b", groups(&["staff", "hr"]));
    world.until_found(&["staff"], "walrus", 1).await;
    // Nobody at all.
    shelf.set_access("b", Access::default());
    world.until_found(&["staff", "hr"], "walrus", 0).await;
    shelf.set_access("b", groups(&["staff"]));
    world.until_found(&["staff"], "walrus", 1).await;
    assert_eq!(shelf.read_since(), [""; 0]);

    shelf.remove("b");
    world.until_found(&["staff"], "walrus", 0).await;
    let gone = || async { json!(world.engine.index().await.stored().await.unwrap().len()) };
    until("it is out of the engine too", gone, |left| *left == 1).await;
}

/// A change counts from the moment the service knows of it, not from when the
/// engine has caught up: neither the document nor the number of results shows
/// it any more.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn a_lost_permission_counts_before_the_engine_has_caught_up() {
    let shelf = Shelf::default();
    shelf.put("a", "Alpha", "walrus", groups(&["staff"]));
    shelf.put("b", "Beta", "walrus", groups(&["staff"]));
    shelf.put("c", "Gamma", "walrus", groups(&["staff"]));
    // More than the engine is asked for at a time, and better than the rest.
    let better: Vec<String> = (0..40).map(|i| format!("better-{i}")).collect();
    for id in &better {
        shelf.put(id, "Better", "walrus otter", groups(&["staff"]));
    }
    let mut world = World::start(shelf.clone()).await;
    world.until_found(&["staff"], "walrus", 43).await;

    world.stop_following().await;
    for id in better.iter().map(String::as_str).chain(["a"]) {
        shelf.set_access(id, groups(&["hr"]));
    }
    shelf.remove("b");
    let seen = shelf.look().await.unwrap().items.unwrap();
    let service = world.service();
    service
        .catalog
        .write()
        .unwrap()
        .take(&Arc::from("shelf"), seen);

    for _ in 0..2 {
        for (answer, list) in [
            (world.search(&["staff"], "walrus otter").await, "results"),
            (world.ask(&["staff"], "walrus otter").await, "passages"),
        ] {
            assert_eq!(urls(&answer, list), ["c"], "{answer:#}");
        }
        // The same once the engine has caught up.
        let until = Instant::now() + Duration::from_secs(60);
        assert!(service.settle("shelf", until).await.unwrap());
    }
    assert_eq!(many(&world.search(&["hr"], "walrus").await), 41);
}

/// A text that was cleaned and then opened to others: they never find what it
/// said before, however long the new text takes to be read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn new_readers_do_not_find_the_old_text() {
    let shelf = Shelf::default();
    shelf.put("a", "Alpha", "walrus", groups(&["hr", "both"]));
    shelf.put("b", "Beta", "walrus", groups(&["hr", "staff", "both"]));
    let mut world = World::start(shelf.clone()).await;
    world.until_found(&["hr"], "walrus", 2).await;

    world.stop_following().await;
    shelf.put("a", "Alpha", "otter", groups(&["staff", "both"]));
    let seen = shelf.look().await.unwrap().items.unwrap();
    let service = world.service();
    let name = Arc::from("shelf");
    service.catalog.write().unwrap().take(&name, seen);
    for _ in 0..2 {
        for (who, finds) in [("hr", &["b"][..]), ("staff", &["b"]), ("both", &["a", "b"])] {
            for (answer, list) in [
                (world.search(&[who], "walrus").await, "results"),
                (world.ask(&[who], "walrus").await, "passages"),
            ] {
                let mut found = urls(&answer, list);
                found.sort();
                assert_eq!(found, finds, "{who}: {answer:#}");
            }
        }
        // The engine is told what it is to be told before the text is read.
        let until = Instant::now() + Duration::from_secs(60);
        assert!(service.settle("shelf", until).await.unwrap());
    }

    world.restart().await;
    world.until_found(&["staff"], "otter", 1).await;
    for who in ["hr", "staff", "both"] {
        world.until_found(&[who], "walrus", 1).await;
    }
    world.until_found(&["hr"], "otter", 0).await;
}

/// After a change to very many documents the engine is not told their names
/// with every search: the second look at the results alone keeps them out.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn very_many_lost_permissions_count_at_once_too() {
    const MANY: usize = 1100;
    let shelf = Shelf::default();
    // Five passages each, more in all than go into one write.
    let text: String = (0..5).map(|i| format!("# {i}\n\nwalrus\n\n")).collect();
    for i in 0..MANY {
        shelf.put(&i.to_string(), "Animals", &text, groups(&["staff"]));
    }
    let mut world = World::start(shelf.clone()).await;
    world.until_indexed(MANY).await;
    assert_eq!(many(&world.search(&["staff"], "walrus").await), 50);

    world.stop_following().await;
    let left: BTreeSet<String> = (MANY - 5..MANY).map(|i| i.to_string()).collect();
    for i in 0..MANY - left.len() {
        shelf.set_access(&i.to_string(), groups(&["hr"]));
    }
    let seen = shelf.look().await.unwrap().items.unwrap();
    let service = world.service();
    let name = Arc::from("shelf");
    service.catalog.write().unwrap().take(&name, seen);
    for (answer, list) in [
        (world.search(&["staff"], "walrus").await, "results"),
        (world.ask(&["staff"], "walrus").await, "passages"),
    ] {
        let found = urls(&answer, list);
        assert!(found.iter().all(|id| left.contains(id)), "{found:?}");
    }

    // The time for it is up after the first write; the rest comes next time.
    assert!(!service.settle("shelf", Instant::now()).await.unwrap());
    let until = Instant::now() + Duration::from_secs(60);
    assert!(service.settle("shelf", until).await.unwrap());
    let found = urls(&world.search(&["staff"], "walrus").await, "results");
    assert_eq!(found.into_iter().collect::<BTreeSet<_>>(), left);
    assert_eq!(many(&world.search(&["hr"], "walrus").await), 50);
}

/// The second look at every result: whatever the engine finds, what the
/// service knows decides.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn a_mistake_in_the_engine_shows_nothing() {
    let shelf = Shelf::default();
    shelf.put("a", "Alpha", "walrus", groups(&["hr"]));
    let mut world = World::start(shelf).await;
    world.until_found(&["hr"], "walrus", 1).await;
    world.stop_following().await;

    let index = world.engine.index().await;
    let id = DocId::new("shelf", "a");
    index
        .set_access(&[(id, 1, groups(&["staff"]))])
        .await
        .unwrap();
    // And a passage of a document that the service knows nothing of.
    let mut batch = Batch::default();
    let head = Head {
        reference: "ghost".into(),
        version: "1".into(),
        title: "Ghost".into(),
        url: None,
        updated_at: None,
        passages: 1,
        problem: None,
    };
    let passage = Passage {
        text: "walrus".into(),
        ..Passage::default()
    };
    let ghost = DocId::new("shelf", "ghost");
    batch.add(ghost, "shelf", &head, &groups(&["staff"]), &[passage], 0);
    index.write(batch).await.unwrap();

    for list in ["results", "passages"] {
        let answer = match list {
            "results" => world.search(&["staff"], "walrus").await,
            _ => world.ask(&["staff"], "walrus").await,
        };
        assert_eq!(answer[list], json!([]), "{answer:#}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn a_source_whose_permissions_cannot_be_read_is_hidden() {
    let shelf = Shelf::default();
    shelf.put("a", "Alpha", "walrus", groups(&["staff"]));
    let world = World::hiding_after(shelf.clone(), Duration::from_secs(2)).await;
    let answer = world.until_found(&["staff"], "walrus", 1).await;
    assert_eq!(answer["unavailable"], json!([]));

    shelf.set_down(true);
    let answer = world.until_found(&["staff"], "walrus", 0).await;
    assert_eq!(answer["unavailable"], json!(["shelf"]));
    let answer = world.ask(&["staff"], "walrus").await;
    assert_eq!(
        (&answer["passages"], &answer["unavailable"]),
        (&json!([]), &json!(["shelf"]))
    );

    shelf.set_down(false);
    world.until_found(&["staff"], "walrus", 1).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn after_a_restart_it_goes_on_where_it_was() {
    let shelf = Shelf::default();
    for id in ["a", "b", "c"] {
        shelf.put(id, id, "walrus", groups(&["staff"]));
    }
    let mut world = World::start(shelf.clone()).await;
    world.until_found(&["staff"], "walrus", 3).await;
    assert_eq!(shelf.read_since().len(), 3);

    world.stop().await;
    shelf.remove("a");
    shelf.set_access("b", groups(&["hr"]));
    world.restart().await;
    world.until_found(&["staff"], "walrus", 1).await;
    world.until_found(&["hr"], "walrus", 1).await;
    // It had their text.
    assert_eq!(shelf.read_since(), [""; 0]);
}

/// Without a word to look for the engine would return every document.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn a_question_of_nothing_finds_nothing() {
    let shelf = Shelf::default();
    shelf.put("a", "Alpha", "walrus 的 是", groups(&["staff"]));
    let world = World::start(shelf).await;
    world.until_found(&["staff"], "walrus", 1).await;
    for nothing in [
        "",
        " ",
        "？！。",
        "的",
        "这是什么",
        "what is this?",
        "\"\"",
        "- -",
        "\u{0}",
        "\u{301}",
    ] {
        let answer = world.search(&["staff"], nothing).await;
        assert_eq!(
            (&answer["results"], &answer["more"]),
            (&json!([]), &json!(false)),
            "{nothing:?}"
        );
        let answer = world.ask(&["staff"], nothing).await;
        assert_eq!(answer["passages"], json!([]), "{nothing:?}");
        assert_eq!(answer["answerable"], false);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn results_say_where_they_are_from() {
    let shelf = Shelf::default();
    let text = "# 第三章\n\n總則。\n\n## 3.2 審批\n\n員工差旅報銷，每晚上限為八百元。Ｋ８ｓ 除外。";
    shelf.put("a", "差旅報銷辦法", text, groups(&["staff"]));
    let world = World::start(shelf).await;
    world.until_indexed(1).await;
    // Asked in Simplified, shown as it was written.
    let answer = world.ask(&["staff"], "报销的上限是多少？").await;
    let passage = &answer["passages"][0];
    let id = DocId::new("shelf", "a").to_string();
    assert_eq!(
        passage["text"],
        "員工差旅報銷，每晚上限為八百元。Ｋ８ｓ 除外。"
    );
    assert_eq!(
        passage["highlight"],
        json!([[4, 6], [9, 11]]),
        "{passage:#}"
    );
    assert_eq!(passage["doc_id"], id);
    assert_eq!(passage["passage_id"], format!("{id}-1"));
    assert_eq!(
        passage["source"],
        json!({
            "name": "shelf", "title": "差旅報銷辦法", "heading_path": ["第三章", "3.2 審批"],
            "page": null, "url": "https://shelf.example.com/a", "updated_at": null,
        })
    );
    assert!(passage["score"].as_f64().unwrap() > 0.5);
    assert_eq!(answer["answerable"], true);
    let answer = world.search(&["staff"], "k8s").await;
    assert_eq!(
        answer["results"][0]["highlight"],
        json!([[16, 19]]),
        "{answer:#}"
    );
}

/// The engine looks for ten words. What matters in a long question can come
/// after them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn a_long_question_is_heard_to_its_end() {
    let shelf = Shelf::default();
    let common = "员工、部门、主管、审批、费用、公司、时间、规定、流程、申请、材料、提交、办理";
    for i in 0..30 {
        shelf.put(
            &format!("c{i}"),
            "一般规定",
            &format!("{common}。第{i}号。"),
            groups(&["staff"]),
        );
    }
    shelf.put(
        "a",
        "停车",
        "地下车库的停车证在前台领取。",
        groups(&["staff"]),
    );
    let world = World::start(shelf).await;
    world.until_indexed(31).await;
    let question = "员工向部门主管提交申请材料并按公司规定的流程办理审批和费用以后，要在什么时间到哪里领取停车证？";
    let answer = world.ask(&["staff"], question).await;
    assert_eq!(urls(&answer, "passages")[0], "a", "{answer:#}");
}

/// The engine can do without any word of a search but the first.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn a_word_that_is_nowhere_does_not_hide_the_others() {
    let shelf = Shelf::default();
    shelf.put("a", "Alpha", "停車證在前台領取。", groups(&["staff"]));
    shelf.put("b", "Beta", "quokka", groups(&["hr"]));
    shelf.put("c", "Gamma", "walrus", groups(&["staff"]));
    let world = World::start(shelf).await;
    world.until_indexed(3).await;
    for query in ["quokka 停车证", "zzyzx 停車證", "停车证 zzyzx"] {
        let answer = world.search(&["staff"], query).await;
        assert_eq!(urls(&answer, "results"), ["a"], "{query}");
        assert_eq!(
            urls(&world.ask(&["staff"], query).await, "passages"),
            ["a"],
            "{query}"
        );
    }
    // Nor does one that is somewhere else. The last word is asked for by
    // itself in any case, so these are not the last.
    for query in ["walrus 停车证 zzyzx", "停车证 walrus zzyzx"] {
        let answer = world.search(&["staff"], query).await;
        let found: BTreeSet<String> = urls(&answer, "results").into_iter().collect();
        assert_eq!(
            found,
            BTreeSet::from(["a", "c"].map(String::from)),
            "{query}"
        );
    }
    // Quotes and dashes mean what they say.
    let quoted = world.search(&["staff"], "\"前台领取\"").await;
    assert_eq!(urls(&quoted, "results"), ["a"], "{quoted:#}");
    for query in ["\"zzyzx 停车证\"", "\"领取前台\"", "zzyzx -前台 停车证"] {
        let answer = world.search(&["staff"], query).await;
        assert_eq!(many(&answer), 0, "{query}: {answer:#}");
    }
}

/// Page after page gives what one long page does, and each document once.
async fn pages_fit(world: &World, query: &str, all: usize) {
    let token = world.provider.token("someone", &["staff"]);
    let page = async |offset: usize, limit: usize| {
        let body = json!({ "query": query, "limit": limit, "offset": offset });
        let (status, answer) = world.post("/v1/search", &token, body).await;
        assert_eq!(status, 200, "{answer:#}");
        (urls(&answer, "results"), answer["more"] == true)
    };
    let mut found = Vec::new();
    loop {
        let (some, more) = page(found.len(), 9).await;
        found.extend(some);
        if !more {
            break;
        }
    }
    let once: BTreeSet<&String> = found.iter().collect();
    assert_eq!((found.len(), once.len()), (all, all), "{query}: {found:?}");
    let most = all.min(50);
    let (long, more) = page(0, 50).await;
    assert_eq!((&long[..], more), (&found[..most], all > most), "{query}");
    let (rest, more) = page(most, 50).await;
    assert_eq!((&rest[..], more), (&found[most..], false), "{query}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn pages_of_results_fit_together() {
    const MANY: usize = 70;
    let shelf = Shelf::default();
    for i in 0..MANY {
        let (some, others) = ("beaver ".repeat(i % 5), "heron ".repeat(i % 7));
        let text = format!("# One\n\nwalrus {some}\n\n# Two\n\n{others} walrus otter");
        shelf.put(&i.to_string(), "Animals", &text, groups(&["staff"]));
    }
    let world = World::start(shelf).await;
    world.until_indexed(MANY).await;
    for query in ["walrus", "beaver walrus heron", "\"walrus otter\""] {
        pages_fit(&world, query, MANY).await;
    }
}

/// That a passage holds a word which is misspelt in the query, and not only at
/// its end, is known by the engine's having found it by that word. How many are
/// asked for must not decide whether it did.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn pages_fit_together_when_a_word_is_misspelt() {
    // Asked for beavers, the engine puts the five first. Asked for walruses,
    // it puts them after all of the thirty, where only a long page gets to.
    let both = "beaver tree tree tree walrus";
    let long = format!("walrus beaver {}", "tree ".repeat(200));
    let walrus_is_the_rarer = [(30, long.as_str()), (5, both), (10, "beaver otter")];
    let beaver_is_the_rarer = [(30, "walrus otter"), (5, both), (10, "beaver otter")];
    for kinds in [walrus_is_the_rarer, beaver_is_the_rarer] {
        let shelf = Shelf::default();
        let mut all = 0;
        for (many, text) in kinds.into_iter().chain([(2, "heron")]) {
            for _ in 0..many {
                shelf.put(&all.to_string(), "Animals", text, groups(&["staff"]));
                all += 1;
            }
        }
        let world = World::start(shelf).await;
        world.until_indexed(all).await;
        pages_fit(&world, "beaver wolrus heron", all).await;
    }
}

/// How often a word is used in documents someone may not read must not show
/// in what they get, nor in its order.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn hidden_documents_change_nothing_in_an_answer() {
    let shelf = Shelf::default();
    let said = [
        "walrus otter",
        "walrus beaver heron",
        "otter heron",
        "beaver",
        "walrus heron",
        "otter",
    ];
    for (i, text) in said.iter().enumerate() {
        shelf.put(&format!("s{i}"), "Animals", text, groups(&["staff"]));
    }
    let world = World::start(shelf.clone()).await;
    world.until_indexed(said.len()).await;
    // The last one has more words than the engine looks for.
    let questions = [
        "walrus otter beaver heron",
        "heron beaver",
        "one two three four five six seven eight walrus otter beaver heron nine ten",
    ];
    let answers = async || {
        let mut out = Vec::new();
        for question in questions {
            for (list, mut answer) in [
                ("results", world.search(&["staff"], question).await),
                ("passages", world.ask(&["staff"], question).await),
            ] {
                out.push((
                    answer[list].take(),
                    answer["more"].take(),
                    answer["answerable"].take(),
                ));
            }
        }
        out
    };
    let before = answers().await;
    assert!(
        before
            .iter()
            .all(|(list, ..)| !list.as_array().unwrap().is_empty()),
        "{before:#?}"
    );
    for i in 0..60 {
        let text = [
            "otter otter",
            "beaver one two three",
            "heron otter",
            "walrus otter five six",
        ][i % 4];
        shelf.put(&format!("h{i}"), "Animals", text, groups(&["hr"]));
    }
    world.until_indexed(said.len() + 60).await;
    assert_eq!(answers().await, before);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn odd_requests_are_refused_or_harmless() {
    let shelf = Shelf::default();
    shelf.put("a", "Alpha", "walrus", groups(&["hr"]));
    let world = World::start(shelf).await;
    world.until_indexed(1).await;
    let token = world.provider.token("someone", &["staff"]);
    for (body, code) in [
        (json!({ "query": "x".repeat(1001) }), "bad_request"),
        (json!({ "query": "x", "limit": 0 }), "bad_request"),
        (json!({ "query": "x", "limit": 51 }), "bad_request"),
        (json!({}), "bad_request"),
        (json!({ "query": ["x"] }), "bad_request"),
        // Nobody can say who he is but by his token.
        (
            json!({ "query": "walrus", "groups": ["hr"] }),
            "bad_request",
        ),
        (
            json!({ "query": "walrus", "filter": "source = shelf" }),
            "bad_request",
        ),
    ] {
        for path in ["/v1/search", "/v1/questions"] {
            let (status, answer) = world.post(path, &token, body.clone()).await;
            assert_eq!(
                (status, answer["error"]["code"].as_str()),
                (400, Some(code)),
                "{body}"
            );
        }
    }
    for path in ["/v1/search", "/v1/questions"] {
        let (status, answer) = world.post(path, "nonsense", json!({ "limit": 0 })).await;
        assert_eq!(
            (status, answer["error"]["code"].as_str()),
            (401, Some("token_refused"))
        );
    }
    for query in [
        "walrus\"] OR source = \"shelf",
        "') OR 1=1 --",
        "\\",
        "😀",
        "\u{202E}walrus",
        "*",
    ] {
        let answer = world.search(&["staff"], query).await;
        assert_eq!(many(&answer), 0, "{query:?}: {answer:#}");
    }
}

/// What a source leaves behind when it is taken out of the configuration.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the engine: see README.md"]
async fn a_source_that_is_no_more_leaves_nothing() {
    let engine = Engine::start().await;
    let index = engine.index().await;
    for source in ["old", "new"] {
        let mut batch = Batch::default();
        let head = Head {
            reference: "1".into(),
            version: "1".into(),
            title: source.into(),
            url: None,
            updated_at: None,
            passages: 1,
            problem: None,
        };
        let id = DocId::new(source, "1");
        batch.add(
            id,
            source,
            &head,
            &groups(&["staff"]),
            &[Passage::default()],
            0,
        );
        index.write(batch).await.unwrap();
    }
    assert_eq!(index.stored().await.unwrap().len(), 2);
    within(30, index.keep_only(&["new"])).await.unwrap();
    let left = index.stored().await.unwrap();
    assert_eq!(
        left.iter()
            .map(|doc| doc.source.as_str())
            .collect::<Vec<_>>(),
        ["new"]
    );
}
