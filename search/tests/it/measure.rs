// SPDX-License-Identifier: BSD-3-Clause
//! Measurements. They assert nothing and print numbers, with the machine's
//! load beside each. `README.md` says how to repeat them, and what they gave.

use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use serde::Deserialize;
use serde_json::Value;
use zerg_search::access::list;
use zerg_search::fold::fold;
use zerg_search::id::DocId;
use zerg_search::index::Query;
use zerg_search::words;

use crate::engine::{golden, papers};
use crate::support::{free_port, groups, http, Engine, Shelf, World, KEY};

#[derive(Deserialize)]
struct Article {
    title: String,
    text: String,
}

/// The documents to measure with: a file with one JSON object a line, each
/// with a `title` and a `text` in Markdown.
fn articles() -> Vec<Article> {
    let path = std::env::var("ZERG_SEARCH_DOCUMENTS").expect("ZERG_SEARCH_DOCUMENTS names a file");
    let many = std::env::var("ZERG_SEARCH_MANY").map_or(usize::MAX, |many| many.parse().unwrap());
    let file = std::fs::File::open(path).unwrap();
    let lines = std::io::BufReader::new(file).lines();
    lines
        .take(many)
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect()
}

fn load() -> String {
    let load = std::fs::read_to_string("/proc/loadavg").unwrap();
    format!("[load {}]", load.split(' ').next().unwrap())
}

/// What a process takes, in MiB: all of it, and the part that is not a view of
/// its files.
fn memory(process: u32) -> String {
    let status = std::fs::read_to_string(format!("/proc/{process}/status")).unwrap();
    let field = |name: &str| {
        let line = status.lines().find(|line| line.starts_with(name)).unwrap();
        line.split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u64>()
            .unwrap()
            / 1024
    };
    format!(
        "{} MiB resident, {} MiB of it its own, at most {} MiB resident",
        field("VmRSS:"),
        field("RssAnon:"),
        field("VmHWM:"),
    )
}

/// What a process has used so far: processor time in milliseconds, and how
/// often it had to wait for a page of its files. Unlike the time that passes,
/// neither depends much on what else the machine does.
struct Used(f64, u64);

impl Used {
    fn by(process: u32) -> Used {
        let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).unwrap();
        // What follows the name, which is in brackets, begins with field 3.
        let fields = stat.rsplit(')').next().unwrap().split_whitespace();
        let fields: Vec<u64> = fields.skip(1).map(|n| n.parse().unwrap_or(0)).collect();
        let field = |n: usize| fields[n - 4];
        // The kernel counts time in hundredths of a second for everyone.
        Used((field(14) + field(15)) as f64 * 10.0, field(12))
    }

    /// Since then, for each of so many requests.
    fn since(&self, process: u32, many: usize) -> String {
        let now = Used::by(process);
        format!(
            "each {:.1} ms of the engine's processor time and {:.1} waits for its disk",
            (now.0 - self.0) / many as f64,
            (now.1 - self.1) as f64 / many as f64
        )
    }
}

fn disk(path: &std::path::Path) -> u64 {
    std::fs::read_dir(path).map_or(0, |entries| {
        entries
            .flatten()
            .map(|entry| match entry.metadata() {
                Ok(it) if it.is_dir() => disk(&entry.path()),
                Ok(it) => std::os::unix::fs::MetadataExt::blocks(&it) * 512,
                Err(_) => 0,
            })
            .sum()
    })
}

fn spread(mut times: Vec<Duration>) -> String {
    times.sort_unstable();
    let at = |share: f64| times[((times.len() - 1) as f64 * share) as usize].as_secs_f64() * 1000.0;
    format!(
        "half {:.1} ms, 95 % {:.1} ms, 99 % {:.1} ms",
        at(0.5),
        at(0.95),
        at(0.99)
    )
}

/// The other way round: some Traditional character for each Simplified one.
fn traditional() -> HashMap<char, char> {
    let table = include_str!("../../data/opencc/TSCharacters.txt");
    let pairs = table
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (from, to) = line.split_once('\t')?;
            Some((to.chars().next()?, from.chars().next()?))
        });
    let mut out = HashMap::new();
    for (simplified, traditional) in pairs {
        if simplified != traditional {
            out.entry(simplified).or_insert(traditional);
        }
    }
    out
}

fn is_han(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
}

struct Script(HashMap<char, char>);

impl Script {
    /// What a text is written in, by the characters only one script has.
    fn of(&self, text: &str) -> &'static str {
        let (mut simplified, mut traditional) = (0, 0);
        for c in text.chars().filter(|c| is_han(*c)).take(300) {
            if !fold(c.encode_utf8(&mut [0; 4])).starts_with(c) {
                traditional += 1;
            } else if self.0.contains_key(&c) {
                simplified += 1;
            }
        }
        match (simplified, traditional) {
            (s, t) if s > 4 * t => "Simplified",
            (s, t) if t > 4 * s => "Traditional",
            _ => "mixed",
        }
    }

    fn traditional(&self, text: &str) -> String {
        text.chars()
            .map(|c| self.0.get(&c).copied().unwrap_or(c))
            .collect()
    }
}

/// How often the right document came first, and was among the first so many.
#[derive(Default)]
struct Hits {
    asked: usize,
    first: usize,
    among: usize,
}

impl Hits {
    /// Of each result, whether it is right.
    fn add(&mut self, results: impl Iterator<Item = bool>) {
        let right: Vec<bool> = results.collect();
        self.asked += 1;
        self.first += usize::from(right.first() == Some(&true));
        self.among += usize::from(right.contains(&true));
    }

    fn say(&self, what: &str, many: usize) {
        let share = |n: usize| n as f64 / self.asked.max(1) as f64 * 100.0;
        println!(
            "  {what}: first {:.1} %, among the first {many} {:.1} % (n = {})",
            share(self.first),
            share(self.among),
            self.asked
        );
    }
}

fn found(answer: &Value, list: &str) -> Vec<DocId> {
    let entries = answer[list].as_array().unwrap();
    let id = |entry: &Value| DocId::parse(entry["doc_id"].as_str().unwrap()).unwrap();
    entries.iter().map(id).collect()
}

const GROUPS: usize = 1000;
/// How often the source is looked at: as often as a wiki, by default.
const EVERY: Duration = Duration::from_secs(15);

/// Very many documents, all of them indexed.
struct Large {
    articles: Vec<Article>,
    shelf: Shelf,
    world: World,
}

fn id(i: usize) -> String {
    i.to_string()
}

impl Large {
    async fn index() -> Large {
        let articles = articles();
        let many = articles.len();
        let characters: usize = articles
            .iter()
            .map(|article| article.text.chars().count())
            .sum();
        let shelf = Shelf::default();
        for (i, article) in articles.iter().enumerate() {
            // Each document is read by all staff and by one group of a thousand.
            let group = format!("group-{}", i % GROUPS);
            // The title is in the text, too. As a title it would make it easy.
            shelf.put(
                &id(i),
                &format!("#{i}"),
                &article.text,
                groups(&["staff", &group]),
            );
        }
        println!(
            "{many} documents, {} million characters {}",
            characters / 1_000_000,
            load()
        );

        let begun = Instant::now();
        let engine = match std::env::var_os("ZERG_SEARCH_INDEX") {
            Some(directory) => Engine::over(directory.into(), None).await,
            None => Engine::start().await,
        };
        let world = World::with(engine, EVERY, shelf.clone(), 20 * EVERY).await;
        let mut said = Instant::now();
        loop {
            let known = world.service().catalog.read().unwrap().len();
            // An index that was there already may not be like the shelf yet.
            let looked = world.service().sources[0].is_open(20 * EVERY);
            if known == many && looked && unsettled(&world) == 0 {
                break;
            }
            if said.elapsed() > Duration::from_secs(60) {
                println!("  {known} indexed after {:.0?} {}", begun.elapsed(), load());
                said = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let passages: u32 = {
            let service = world.service();
            let catalog = service.catalog.read().unwrap();
            (0..many)
                .map(|i| catalog.passages(DocId::new("shelf", &id(i))))
                .sum()
        };
        println!(
            "indexed in {:.0?}: {passages} passages {}",
            begun.elapsed(),
            load()
        );
        println!("  the engine: {}", memory(world.engine.process()));
        println!("  disk: {} MiB", disk(world.engine.data()) >> 20);
        Large {
            articles,
            shelf,
            world,
        }
    }
}

/// Documents whose other readers the engine has yet to be told of.
fn unsettled(world: &World) -> usize {
    let service = world.service();
    let catalog = service.catalog.read().unwrap();
    catalog.unsettled("shelf").access.len()
}

/// Documents that begin with their title, with the title in either script.
fn titles(articles: &[Article], script: &Script) -> Vec<(usize, String, String)> {
    let mut titles = Vec::new();
    for (i, article) in articles.iter().enumerate() {
        let length = article.title.chars().count();
        let start: String = article.text.chars().take(200).collect();
        if (3..=8).contains(&length)
            && article.title.chars().all(is_han)
            && start.contains(&article.title)
        {
            let simplified = fold(&article.title);
            let traditional = script.traditional(&simplified);
            if simplified != traditional {
                titles.push((i, simplified, traditional));
            }
        }
    }
    let step = (titles.len() / 500).max(1);
    titles.into_iter().step_by(step).take(500).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes long: see README.md"]
async fn measure_a_large_index() {
    let large = Large::index().await;
    let (articles, world) = (&large.articles, &large.world);
    let script = Script(traditional());
    let titles = titles(articles, &script);

    let mut hits: BTreeMap<String, Hits> = BTreeMap::new();
    let mut times = Vec::new();
    let engine = world.engine.process();
    let used = Used::by(engine);
    for (i, simplified, traditional) in &titles {
        let right = DocId::new("shelf", &id(*i));
        let written = script.of(&articles[*i].text);
        for (typed, query) in [("Simplified", simplified), ("Traditional", traditional)] {
            let begun = Instant::now();
            let answer = world.search(&["staff"], query).await;
            times.push(begun.elapsed());
            let found = found(&answer, "results").into_iter().take(10);
            hits.entry(format!("{written} documents, typed in {typed}"))
                .or_default()
                .add(found.map(|doc| doc == right));
        }
    }
    println!("titles, found in the text {}", load());
    for (what, hits) in &hits {
        hits.say(what, 10);
    }
    println!("  {}", used.since(engine, times.len()));
    println!("searches one after another: {} {}", spread(times), load());

    // As many groups as a person may be in.
    let words: Vec<&str> = titles
        .iter()
        .map(|(_, simplified, _)| simplified.as_str())
        .collect();
    for in_groups in [1, 20, 200] {
        let names: Vec<String> = (0..in_groups).map(|i| format!("group-{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut times = Vec::new();
        let used = Used::by(engine);
        for word in words.iter().take(200) {
            let begun = Instant::now();
            world.search(&names, word).await;
            times.push(begun.elapsed());
        }
        println!("  {}", used.since(engine, times.len()));
        println!(
            "a person in {in_groups} groups: {} {}",
            spread(times),
            load()
        );
    }

    // Several at once.
    for at_once in [4, 16] {
        let mut times = Vec::new();
        let begun = Instant::now();
        for some in words.chunks(at_once) {
            let answers = some.iter().map(|word| async move {
                let begun = Instant::now();
                world.search(&["staff"], word).await;
                begun.elapsed()
            });
            times.extend(join_all(answers).await);
        }
        let rate = times.len() as f64 / begun.elapsed().as_secs_f64();
        println!(
            "{at_once} at once: {}, {rate:.0} a second {}",
            spread(times),
            load()
        );
    }

    long_questions(world, articles).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes long: see README.md"]
async fn measure_changes_in_a_large_index() {
    let Large {
        articles,
        shelf,
        mut world,
    } = Large::index().await;

    // From an edit to its being found, wherever it falls between two looks.
    let mut edits = Vec::new();
    let mut losses = Vec::new();
    for i in 0..10 {
        let pause = EVERY * i as u32 / 10;
        let marker = format!("zq{}marker", ["a", "b", "c", "d", "e"][i % 5].repeat(i + 1));
        let text = format!("{}\n\n{marker}", articles[i].text);
        tokio::time::sleep(pause).await;
        let begun = Instant::now();
        shelf.put(&id(i), "edited", &text, groups(&["staff"]));
        world.until_found(&["staff"], &marker, 1).await;
        edits.push(begun.elapsed());
        tokio::time::sleep(pause).await;
        let begun = Instant::now();
        shelf.set_access(&id(i), groups(&["board"]));
        world.until_found(&["staff"], &marker, 0).await;
        losses.push(begun.elapsed());
    }
    println!("an edit is found after: {} {}", spread(edits), load());
    println!(
        "a lost permission counts after: {} {}",
        spread(losses),
        load()
    );

    // A change that reaches a fifth of all documents. Not before the last of
    // the others has reached the engine.
    while unsettled(&world) > 0 {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let titles = titles(&articles, &Script(traditional()));
    let changed = articles.len() / 5;
    let begun = Instant::now();
    shelf.set_access_of((0..changed).map(id), groups(&["board"]));
    while unsettled(&world) == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let known = begun.elapsed();
    let mut times = Vec::new();
    while unsettled(&world) > 0 {
        let (_, title, _) = &titles[times.len() % titles.len()];
        let begun = Instant::now();
        world.search(&["staff"], title).await;
        times.push(begun.elapsed());
    }
    println!(
        "{changed} documents lose readers: known after {:.1?}, in the engine after {:.1?}; searches meanwhile: {} {}",
        known,
        begun.elapsed(),
        spread(times),
        load()
    );

    let begun = Instant::now();
    world.restart().await;
    println!(
        "ready after a restart in {:.1?} {}",
        begun.elapsed(),
        load()
    );
    println!("  the engine: {}", memory(world.engine.process()));
    world.stop().await;
    println!("  the service: {}", memory_of_the_program(&world).await);
}

/// The program itself over the same index. Its source does not answer, so all
/// it has is what it reads back at the start, which is what it always holds.
async fn memory_of_the_program(world: &World) -> String {
    let files = tempfile::tempdir().unwrap();
    let file = |name: &str, text: &str| {
        let path = files.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    };
    let (key, engine, issuer) = (file("key", KEY), &world.engine.url, &world.provider.issuer);
    let (port, nobody) = (free_port(), free_port());
    let config = format!(
        "listen: 127.0.0.1:{port}\n\
         engine: {{ url: '{engine}', key_file: '{key}', index: documents }}\n\
         login: {{ issuer: '{issuer}', audience: [portal] }}\n\
         sources:\n\
         - {{ kind: s3, name: shelf, endpoint: 'http://127.0.0.1:{nobody}', bucket: none, \
         access_key_file: '{key}', secret_key_file: '{key}', readers_file: '{key}' }}\n"
    );
    let mut program = std::process::Command::new(env!("CARGO_BIN_EXE_zerg-search"))
        .args(["serve", "--config", &file("config.yaml", &config)])
        .spawn()
        .unwrap();
    let health = format!("http://127.0.0.1:{port}/healthz");
    let begun = Instant::now();
    let http = http();
    let mut ready = false;
    while !ready && begun.elapsed() < Duration::from_secs(120) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let answer = http.get(&health).send().await;
        ready = answer.is_ok_and(|answer| answer.status().is_success());
    }
    let takes = memory(program.id());
    program.kill().unwrap();
    program.wait().unwrap();
    assert!(ready, "the program did not start");
    takes
}

/// What the engine answers by itself, for comparison: the passages with their
/// documents.
async fn engine_alone(
    world: &World,
    question: &str,
    strategy: &'static str,
) -> Vec<(DocId, String)> {
    let staff = groups(&["staff"]).allow;
    let query = Query {
        q: &format!("{} ", fold(&words::plain(question))),
        filter: &format!("source = \"shelf\" AND allow IN {}", list(&staff)),
        limit: 5,
        distinct: None,
        matching_strategy: strategy,
    };
    let mut answers = world.service().index.search(&[query]).await.unwrap();
    let hits = answers.remove(0).hits;
    hits.iter()
        .map(|hit| (hit.doc, hit.text().to_string()))
        .collect()
}

/// The same from the service.
async fn passages(world: &World, question: &str) -> Vec<(DocId, String)> {
    let answer = world.ask(&["staff"], question).await;
    let texts = answer["passages"].as_array().unwrap().iter();
    let texts = texts.map(|passage| passage["text"].as_str().unwrap().to_string());
    found(&answer, "passages").into_iter().zip(texts).collect()
}

/// Whole sentences as questions: does the passage they are from come back?
async fn long_questions(world: &World, articles: &[Article]) {
    let mut ours = Hits::default();
    let mut engines = Hits::default();
    let mut times = Vec::new();
    let mut lengths = Vec::new();
    let step = (articles.len() / 300).max(1);
    for (i, article) in articles.iter().enumerate().step_by(step) {
        let sentences = article.text.split(['。', '\n']);
        let Some(sentence) = sentences
            .filter(|sentence| (40..=80).contains(&sentence.chars().count()))
            .nth(2)
        else {
            continue;
        };
        let words = words::cut(&fold(sentence)).len();
        if words <= words::MOST {
            continue;
        }
        lengths.push(words);
        let right = DocId::new("shelf", &i.to_string());
        let begun = Instant::now();
        let answer = passages(world, sentence).await;
        times.push(begun.elapsed());
        ours.add(answer.iter().map(|(doc, _)| *doc == right));
        let answer = engine_alone(world, sentence, "frequency").await;
        engines.add(answer.iter().map(|(doc, _)| *doc == right));
    }
    let words = lengths.iter().sum::<usize>() as f64 / lengths.len().max(1) as f64;
    println!(
        "sentences of {words:.0} words on average, as questions {}",
        load()
    );
    engines.say("the engine alone", 5);
    ours.say("this service", 5);
    println!("  {} {}", spread(times), load());
}

/// The made-up company's documents, among others if there are any, and what
/// is asked about them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes long: see README.md"]
async fn measure_questions() {
    let shelf = Shelf::default();
    let papers = papers();
    for paper in &papers {
        shelf.put(&paper.id, &paper.title, &paper.text, groups(&["staff"]));
    }
    // For the words to be rare or common in.
    let others = match std::env::var("ZERG_SEARCH_DOCUMENTS") {
        Ok(_) => articles(),
        Err(_) => Vec::new(),
    };
    for (i, article) in others.iter().enumerate() {
        let id = format!("other-{i}");
        shelf.put(&id, &article.title, &article.text, groups(&["staff"]));
    }
    let world = World::start(shelf).await;
    let all = papers.len() + others.len();
    while world.service().catalog.read().unwrap().len() < all {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("among {} other documents {}", others.len(), load());

    let golden = golden();
    let greeting = "你好，我是上個月剛入職的新同事，想請問一下關於公司的規定：";
    for (what, before, list) in [
        ("searches", "", &golden.queries),
        ("questions", "", &golden.questions),
        ("questions after a greeting", greeting, &golden.questions),
    ] {
        println!("{what}");
        for way in ["last", "frequency", ""] {
            let mut hits = Hits::default();
            let mut times = Vec::new();
            for asked in list {
                let question = format!("{before}{}", asked.q);
                let begun = Instant::now();
                let answer = match way {
                    "" => passages(&world, &question).await,
                    strategy => engine_alone(&world, &question, strategy).await,
                };
                times.push(begun.elapsed());
                // The right document is not enough: the passage must say it.
                let right = DocId::new("shelf", &asked.doc);
                let says = |text: &String| text.contains(&asked.want);
                hits.add(answer.iter().map(|(doc, text)| *doc == right && says(text)));
            }
            let name = match way {
                "last" => "the engine alone, dropping words from the end",
                "frequency" => "the engine alone, dropping frequent words",
                _ => "this service",
            };
            hits.say(name, 5);
            println!("    {} {}", spread(times), load());
        }
    }

    // What tells a question that has an answer from one that has none?
    let score = async |question: &String| {
        let answer = world.ask(&["staff"], question).await;
        answer["passages"][0]["score"].as_f64().unwrap_or(0.0)
    };
    let (mut with, mut without) = (Vec::new(), Vec::new());
    for asked in &golden.questions {
        with.push(score(&asked.q).await);
    }
    for question in &golden.unanswerable {
        without.push(score(question).await);
    }
    for at in 1..=20 {
        let cut = f64::from(at) * 0.02;
        println!(
            "answerable from {cut:.2}: {} of {} with an answer, {} of {} without",
            with.iter().filter(|score| **score >= cut).count(),
            with.len(),
            without.iter().filter(|score| **score >= cut).count(),
            without.len()
        );
    }
}
