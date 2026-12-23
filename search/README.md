# Search

One search over a company's internal documents: the wiki, and files in
object storage. Everyone finds what they may read there and nothing else,
in Traditional or Simplified Chinese, English, or a mixture.

`zerg-search` is a service in front of
[Meilisearch](https://github.com/meilisearch/meilisearch), community
edition, which runs unmodified beside it. The service follows the sources,
keeps the index up to date with their text and their permissions, and
answers two kinds of request over HTTP:

- **search**: which documents match these words;
- **questions**: which passages say most about this question. It returns the
  passages, where they are from and how well they match. It writes no answer
  and calls no model: a model of your own can take it from there.

There is no page to look at; a portal, a chat assistant or a script calls
the API.

## Run it

You need Linux, the engine, a wiki or a bucket, and the company's login (any
OpenID Connect provider).

1. The engine, version 1.60.2, community edition, from
   [its releases](https://github.com/meilisearch/meilisearch/releases/tag/v1.60.2)
   or as the image `docker.io/getmeili/meilisearch:v1.60.2`. Give it a master
   key, turn its usage reports off, and let nothing but the service reach
   it: whoever holds the key can read every document.

   ```
   head -c 24 /dev/urandom | base64 | tr '+/' '-_' > engine-key
   docker run -d --name engine --memory 4g -p 127.0.0.1:7700:7700 \
     -e MEILI_ENV=production -e MEILI_MASTER_KEY="$(cat engine-key)" \
     -v engine-data:/meili_data \
     docker.io/getmeili/meilisearch:v1.60.2 /bin/meilisearch --no-analytics \
     --max-indexing-memory 1GiB --max-indexing-threads 2
   ```

   The last two keep indexing modest: by itself the engine plans with two
   thirds of the memory it may use and half of the machine's cores. It is
   quickest when its index fits into its memory: about 70 MB for a thousand
   documents of 2000 characters. With less it works, but
   [reads from the disk](#100000-documents).

2. The configuration: copy [`config.example.yaml`](config.example.yaml),
   which explains every field, and keep the sources you have.

   - For the wiki it needs an API token of a user with the admin role: who
     may read what is shown to nobody else.
   - For a bucket it needs a key that can list and read it, and a file that
     says who may read what: copy
     [`readers.example.yaml`](readers.example.yaml).

3. The service:

   ```
   cargo build --release -p zerg-search
   target/release/zerg-search serve --config config.yaml
   ```

   It builds the index by itself. `GET /healthz` says `ok` once searches are
   answered; a large wiki goes on being read for a while after that, the
   latest pages first. `RUST_LOG=debug` makes it say more.

4. Put it behind the reverse proxy that holds your certificate: it speaks
   plain HTTP.

It keeps nothing on disk of its own. What it knows is in the engine's index,
which can be thrown away at any time: it is built again from the sources.

## Who finds what

**Who is asking** is read from the login's token that comes with every
request, after its signature, issuer, audience and time have been checked.
No field of a request can name a person or a group; unknown fields are
refused. What a token says counts until it expires: someone who is taken out of
a group goes on finding the group's files until then, so let the login give out
tokens for minutes, not for days.

**Who may read a document** is what its source says:

- *Wiki.* The permissions set on the page, its chapter and its book, the
  roles and the owner, by the wiki's own rule. A person is matched to their
  account there by the id the login gave it (`external_auth_id`), so someone
  who has never opened the wiki finds nothing of it yet. Both must go by the
  same claim: `login.person_claim` here, `OIDC_EXTERNAL_ID_CLAIM` there; both
  are `sub` unless set. The admin role reads everything, as in the wiki.
- *Bucket.* The rules file on the server, by the login's groups and people.
  A file without a rule is found by nobody.

To someone who may not read a document it does not exist: no title, no
snippet, no link, it is not counted, and it does not change the order or the
score of what they do find. This is decided three times: in the engine's
filter; in a list of documents whose permissions have just changed and that the
engine has not caught up with, which are left out by name; and once more for
every result, against what the service knows at that moment. (After a change to
more than a thousand documents only the last of the three knows of it, until
the engine has caught up, which takes it a minute or two: such a document is not
shown, but there can be fewer results than there should be.)

A text and its readers go together. When both have changed, the new readers
count once the new text has been read; until then the old one is found only by
those who may read both. So what was taken out of a document before it was
opened to more people is not found by them, and who is no longer let in stops
finding it at once.

**When permissions cannot be read**, the document is hidden:

- of one page: that page, until they can be. The same goes for a page that is
  edited at the moment the wiki is asked, until it is asked again;
- of a source as a whole, because the wiki, the bucket or the rules file
  cannot be read: after `hide_after_seconds` nothing of that source is
  found, and answers name it in `unavailable`.

**Changes** are found by asking, not by being told:

| | asked every | then |
|---|---|---|
| wiki | 15 s | the audit log says what changed; only that is read |
| bucket | 60 s | the listing is compared; the rules file is read again |

The wiki does not log everything: permissions copied from a shelf to its
books are not there. The service therefore also goes round all books and
pages, a few at every look, and lists the wiki again every hour. In a wiki of
a thousand books such a change is noticed within an hour or so.

A look waits until the engine is done with what it is writing. That is a few
seconds, but while very much is read for the first time it can be minutes. A
source that has not been looked at for `hide_after_seconds` is then hidden, too,
until it has been: if that happens, the engine needs more memory.

## The API

Both requests are `POST` with a JSON body and answer with JSON. Every request
carries `Authorization: Bearer TOKEN`, an ID token of the company's login
issued for one of the clients in `login.audience` (or an access token, if the
provider's are JWTs).

### Search

```
POST /v1/search
{ "query": "差旅報銷 上限", "limit": 20, "offset": 0 }
```

`query` is up to 1000 characters. `limit` is 1 to 50, 20 if left out; `offset`
is 0 if left out, and both together are at most 200. `"exact words"` in quotes
must appear just so, and `-word` leaves out what contains it.

```json
{
  "query": "差旅報銷 上限",
  "results": [
    {
      "doc_id": "0b6a3d0c6f8f4f0f8f0c5d7c9f1e2a3b",
      "snippet": "員工出差的住宿費，每晚上限為八百元，超過部分須經部門主管批准。",
      "highlight": [[11, 13]],
      "score": 0.79,
      "source": {
        "name": "wiki",
        "title": "差旅報銷辦法",
        "heading_path": ["第三章 費用標準", "3.1 住宿"],
        "page": null,
        "url": "https://wiki.example.com/link/42",
        "updated_at": "2026-12-01T08:30:00Z"
      }
    }
  ],
  "more": false,
  "unavailable": [],
  "took_ms": 9
}
```

A document appears once, with its best passage. `more` says whether others
follow, from `offset` + `limit` on. Every page is found anew: if a document or
someone's permissions change between two pages, a document can be on both, or on
neither. The fields are those of
[questions](#questions); with quotes or dashes in the query, `score` is the
engine's own ranking score instead, also 0 to 1.

### Questions

This is the interface for a model, or anything else, that wants to answer
from the company's documents.

```
POST /v1/questions
{ "query": "出差住宿費超過上限以後需要誰批准？", "limit": 5 }
```

`query` is up to 1000 characters, `limit` 1 to 50, 5 if left out. The question
is taken as plain words; quotes and dashes mean nothing in it.

```json
{
  "query": "出差住宿費超過上限以後需要誰批准？",
  "passages": [
    {
      "passage_id": "0b6a3d0c6f8f4f0f8f0c5d7c9f1e2a3b-2",
      "doc_id": "0b6a3d0c6f8f4f0f8f0c5d7c9f1e2a3b",
      "text": "員工出差的住宿費，每晚上限為八百元，超過部分須經部門主管批准。",
      "highlight": [[2, 4], [5, 8], [11, 13], [18, 20], [28, 30]],
      "score": 0.52,
      "source": {
        "name": "wiki",
        "title": "差旅報銷辦法",
        "heading_path": ["第三章 費用標準", "3.1 住宿"],
        "page": null,
        "url": "https://wiki.example.com/link/42",
        "updated_at": "2026-12-01T08:30:00Z"
      }
    }
  ],
  "answerable": true,
  "unavailable": [],
  "took_ms": 14
}
```

| field | |
|---|---|
| `query` | the question as it was sent |
| `passages` | the best first; empty when nothing was found that this person may read |
| `passage_id` | names the passage in this version of the document; for quoting |
| `doc_id` | 32 hexadecimal digits; a document keeps its id for as long as it exists |
| `text` | the passage as it was written, in its own script; at most 1500 bytes of UTF-8, which is 500 Chinese characters or some 250 English words |
| `highlight` | where words of the question are in `text`: pairs of first and last-plus-one, counted in characters (Unicode code points), in order |
| `score` | 0 to 1: how much of the question the passage holds. A word counts for more the rarer it is among what this person may read, the more often it is there, and the shorter the passage. Passages are in this order. It is not a probability: a passage that answers a long question well may have 0.2, and scores of different questions do not compare |
| `source.name` | the source, as it is named in the configuration |
| `source.title` | the document's title; a file's name |
| `source.heading_path` | the headings the passage is under, the outermost first; for a file also its folder |
| `source.page` | the page of a PDF or the slide of a presentation, from 1; otherwise `null` |
| `source.url` | where a person opens the document, or `null` |
| `source.updated_at` | when the source last changed it, UTC, RFC 3339, or `null` |
| `answerable` | whether the first passage scores at least 0.1; when it is `false`, say that nothing was found rather than have a model make something up. It is a hint, not a judgement: [how well it works](#questions-and-searches) |
| `unavailable` | sources that could not be searched just now: say that the answer may be missing something |
| `took_ms` | milliseconds |

Fields may be added; those here keep their meaning.

### Errors

Anything but `200` has the body
`{"error": {"code": "token_expired", "message": "..."}}`.

| status | code | |
|---|---|---|
| 400 | `bad_request` | the message says what is wrong with the body |
| 401 | `not_signed_in` | no token |
| 401 | `token_expired` | sign in again |
| 401 | `token_refused` | not from this login, or not issued for one of ours |
| 503 | `starting` | the index is still being read; `/healthz` says when it is ready |
| 503 | `busy` | too many requests at once |
| 503 | `login_unavailable` | the login's keys could not be read |
| 503 | `engine_unavailable` | the engine does not answer |

`GET /healthz` needs no token and is `200` when the service can answer.

## Chinese

The engine cuts Chinese into words with a dictionary of Simplified words,
and turns Traditional characters into Simplified ones only afterwards. So a
Traditional sentence is cut in other places than the same sentence in
Simplified, or into single characters, and one does not find the other.
The service turns everything into one form before the engine sees it,
documents and questions alike: Traditional to Simplified, by
[OpenCC](https://github.com/BYVoid/OpenCC)'s tables, phrases first, and
full-width letters and compatibility forms to the plain ones. The form has
exactly as many characters as the original, so the original is what is shown,
and what was found is marked in the right place.

The engine looks for ten words of a question and drops the rest, and it never
does without the first. A question in Chinese easily has twenty words, does not
begin with the one that matters, and uses several that the answer does not. So
the service cuts the question with the engine's own tokenizer, leaves out words
that say nothing (的, 請問, 什麼), and asks how many passages each of the others is
in, among those this person may read. Then it asks for the ten rarest, each of
them once in the first place, and compares what comes back itself, by
[BM25](https://en.wikipedia.org/wiki/Okapi_BM25), which the engine does not have.

Words that mean the same but are written with other words are not found by
each other: 軟體 finds 软体, not 软件.

## Measurements

Taken in December 2026 on a machine with an AMD Ryzen 9 9900X (20 threads for
this system, 47 GB of memory) that was busy with other work the whole time. The
load average is beside each number; over 20 there is more to do than the
machine can. Everything measured ran at the lowest priority, so the times are
upper limits. The engine was held to 3 GB of memory, page cache included, unless
it says otherwise, and to two indexing threads.

The texts are articles of the Chinese Wikipedia in the order of its dump of
2026-12-01, which are written in Simplified, in Traditional and in both.

### Traditional and Simplified

Fed as it is, the engine misses across the scripts. Of 15 everyday words in
Traditional and in Simplified, over 8 documents, 6 found nothing in the other
script. On a larger scale, 1,500 titles were looked for in the text of the
first 20,000 passages, each typed in both scripts; the share found in the first
place, and among the first ten (load 55 to 67):

| text in | typed in | engine alone | with one form for both |
|---|---|---|---|
| Simplified | Simplified | 94.6 %, 98.9 % | 96.6 %, 99.7 % |
| Simplified | Traditional | **37.9 %, 62.6 %** | 96.6 %, 99.7 % |
| Traditional | Simplified | **55.8 %, 76.2 %** | 96.0 %, 100 % |
| Traditional | Traditional | 87.2 %, 95.8 % | 96.0 %, 100 % |
| both | Simplified | 86.1 %, 97.5 % | 96.2 %, 100 % |
| both | Traditional | 67.5 %, 86.9 % | 95.8 %, 99.6 % |

### Questions and searches

[`tests/it/golden`](tests/it/golden) holds 20 documents of a made-up company, 34
searches and 42 questions whose answer is in a known passage, and 22 questions
that no document answers. Right means that the passage with the answer came,
not only its document. The engine alone got the same normalised text and can
drop words from the end of a question (its default) or the frequent ones first.
"After a greeting" are the same questions behind
「你好，我是上個月剛入職的新同事，想請問一下關於公司的規定：」.

Share in the first place, and among the first five:

| | engine, from the end | engine, frequent first | this service |
|---|---|---|---|
| *only the 20 documents (load 148 to 153)* | | | |
| searches | 91 %, 97 % | 88 %, 94 % | 94 %, 100 % |
| questions | 21 %, 26 % | 31 %, 31 % | 88 %, 95 % |
| after a greeting | 0 %, 0 % | 2 %, 2 % | 62 %, 88 % |
| *among 5,000 articles more (load 160 to 167)* | | | |
| searches | 88 %, 97 % | 88 %, 97 % | 97 %, 100 % |
| questions | 10 %, 12 % | 17 %, 33 % | 76 %, 93 % |
| after a greeting | 0 %, 0 % | 0 %, 0 % | 74 %, 83 % |

The ten-word limit is what the engine fails by: a greeting uses it up.

`answerable` was `true` for 40 of the 42 questions with an answer, and for 8 of
the 22 without one. Among 5,000 articles more it was `true` for all of either
kind: where there is a text about everything, some passage always holds words
of the question. So `false` is mostly right, and `true` only says that there is
something to read. Whether it answers the question is for the reader, or the
model, to tell.

### 100,000 documents

The first 100,000 articles have 208 million characters and make 878,000 passages.
Each could be read by all staff and by one of a thousand groups.

| time within which half, and 95 %, were answered (load) | engine in 3 GB | engine and test together in 6 GB |
|---|---|---|
| a search, words not asked for before | 178 ms, 923 ms (55) | 121 ms, 523 ms (94) |
| by a person in 1 group | 78 ms, 247 ms (49) | 56 ms, 160 ms (92) |
| by a person in 20 groups | 228 ms, 493 ms (52) | 104 ms, 285 ms (82) |
| by a person in 200 groups | 417 ms, 894 ms (75) | 225 ms, 492 ms (94) |
| 4 searches at once | 1.1 s, 2.3 s; 3 a second (56) | 0.5 s, 0.9 s; 6 a second (96) |
| 16 searches at once | 2.7 s, 3.8 s; 5 a second (69) | 1.5 s, 2.7 s; 8 a second (101) |
| a question of 23 words on average | 0.8 s, 1.5 s (65) | 0.7 s, 1.1 s (76) |

With 6 GB it was quicker although more ran beside it. What a search costs the
engine says more than how long it took here: one with new words 104 ms of
processor time and 25 waits for the disk in 6 GB, 283 ms and 97 waits in 3 GB. The
index is 7 GB, in a file of 15 GB.

- *Filling the index* took 95 minutes in 3 GB (load 80 to 207). A write took
  longer the larger the index was, up to 218 s towards the end.
- *The service* holds who may read what in memory: 129 MiB, at most 151. After a
  restart it answers in 4 to 7 s (load 49 to 86).
- *Titles*, 500 of them typed in each script, looked for in the text only: the
  article itself was among the first ten for 95 % of those in Simplified, 95 % in
  Traditional and 90 % in both, exactly the same whichever script was typed. It
  came first for 44 to 54 %, as other articles use the word more.
- *Long questions*, 198 sentences out of the articles: the article came first for
  96.5 %, among five for 99.5 %. The engine alone, dropping frequent words, has
  97.5 % and 99 %: ten words are enough where the question uses the very words of
  the text. Questions people ask, above, do not.
- *Edits*, in 6 GB, looked at every 15 s: found after 14 s for half of ten, 20 s
  at most; lost permissions counted after 8 s for half, 14 s at most (load 50).
- *20,000 documents that lose readers at once*: known at the next look and hidden
  from then on; the engine had caught up after 104 s, and searches meanwhile
  took 215 ms for half, 566 ms for 95 % (load 51).

### From an edit to finding it

In a real BookStack of 97 pages, looked at every 15 s as it is by default, 12
edits and 12 pages closed to everyone, at random moments (load 103): half of
the edits were found within 15.5 s, all within 18.9 s; half of the pages were
gone from the results within 14.6 s, all within 22.1 s. Most of that is waiting
for the next look.

What the engine needs for a change grows with what changes far more than with
the index. In an index of 190,000 passages (load 127 to 132): 0.3 to 1.2 s for
the text of one passage, 3.4 s for that of a hundred, 1.1 s for the readers of a
thousand.

### Reading everything for the first time

What counts is the engine, and how often it is written to, because each larger
write touches the lists of all common words. The same 190,000 passages took 740 s
in writes of 4 MiB (load 97 to 143), 223 s in writes of 24 MiB (load 115),
and 202 s in writes of 64 MiB (load 160), of which one took up to 55 s. The
service writes 24 MiB at a time. With `proximityPrecision: byAttribute` it would
have been 79 s (load 98), but then `"exact words"` finds those words in any
order.

### Measuring again

```
export ZERG_SEARCH_ENGINE=/path/to/meilisearch
cargo test --release -p zerg-search --test it measure_questions -- --ignored --nocapture
export ZERG_SEARCH_DOCUMENTS=articles.jsonl ZERG_SEARCH_MANY=100000
mkdir index && export ZERG_SEARCH_INDEX=$PWD/index
cargo test --release -p zerg-search --test it measure_a_large_index -- --ignored --nocapture
cargo test --release -p zerg-search --test it measure_changes -- --ignored --nocapture
```

`articles.jsonl` has one JSON object a line, with a `title` and a `text` in
Markdown; with it, `measure_questions` asks among those documents. The second
measurement goes on with the index the first has filled; without
`ZERG_SEARCH_INDEX` each fills one of its own. To hold the engine to 3 GB, let
`ZERG_SEARCH_ENGINE` name a script with
`exec systemd-run --user --scope -p MemoryMax=3G /path/to/meilisearch "$@"`.

## What it does not do

- It reads text. Scanned pages without text are found by their name; there is
  no reading of pictures. Office files, PDF, HTML, Markdown, CSV and plain
  text are read; other kinds, and files that need a password to open, are found
  by name.
- Of the wiki it reads pages, not attachments, comments or drafts. Text a page
  includes from another page (`{{@12}}`) is found in that other page, whose
  readers may be others.
- Japanese is cut as if it were Chinese.
- One service per index: two would undo each other's work.
- How long an answer takes can depend on documents the person may not read.
- The forge, mail and chat are not sources yet. A source is one trait,
  [`Source`](src/source/mod.rs): what is there with its readers, what does this
  document say, and who is this person here.

## Hostile files

Whoever can write to the bucket decides what the libraries for Office files and
PDF have to read. Each file is therefore read in a process of its own, with an
empty environment and limits on its memory and time (`files` in the
configuration), and it may open no other file. The service kills it when the
time is up; the file is then found by its name only, and the log says why. It
is read again when it changes and when the service starts, so a file that was
too large is found in full after `largest_mib` has been raised.

That bounds what a file can cost. It is no wall against a file that manages to
take a library over: such a file could read what the service's user can read,
and that includes the service's keys. The libraries are written in Rust, which
makes that unlikely; still, give the service keys that can only read.

## As part of the stack

`stack/base.yaml` starts the engine and nothing else of this yet. To add the
service, the stack needs:

- **The service** in a container beside `meilisearch`, from the
  [`Dockerfile`](Dockerfile), with `search-master-key` as the engine's key, a
  `config.yaml`, and `/tmp` writable. It keeps no data. Only it needs to reach
  the engine.
- **A token for the wiki** of a user with the admin role, `ID:SECRET` in a file.
  By hand: My Account, Access & Security, API Tokens. Without a hand, with
  BookStack 26.12.1, inside its container:

  ```
  php /app/www/artisan bookstack:create-admin --email=search@example.com \
    --name=Search --external-auth-id="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  TOKEN_ID=... TOKEN_SECRET=... php <<'PHP'
  <?php
  require '/app/www/vendor/autoload.php';
  $app = require '/app/www/bootstrap/app.php';
  $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
  (new BookStack\Api\ApiToken())->forceFill([
      'name' => 'search',
      'token_id' => getenv('TOKEN_ID'),
      'secret' => Illuminate\Support\Facades\Hash::make(getenv('TOKEN_SECRET')),
      'user_id' => BookStack\Users\Models\User::query()
          ->where('email', 'search@example.com')->firstOrFail()->id,
      'expires_at' => BookStack\Api\ApiToken::defaultExpiry(),
  ])->save();
  PHP
  ```

- **More requests a minute from the wiki**: `API_REQUESTS_PER_MIN: "2000"` in
  BookStack's environment. It allows 180 by default, of which the service uses
  what is not needed for following changes: a wiki of 10,000 pages then takes
  over two hours to read the first time.
- **A way in for everyone.** The entry's oauth2-proxy lets only administrators
  through. Search is for everyone who can sign in, and the request must arrive
  with the person's ID token as `Authorization: Bearer`. `login.audience` names
  the client that token is issued for, and the token must carry `groups` for
  the bucket's rules to work.
- **`login.jwks_url`** set to the login's address inside the stack.
- **The health check** `zerg-search health --config /etc/zerg-search/config.yaml`.

The workspace now holds two programs, so `cargo run -- render ...`, as the
repository's README has it, no longer knows which of them is meant:
`installer/Cargo.toml` needs `default-run = "zerg"` in its `[package]`.

`THIRD-PARTY.md` then also has to name what is inside the service's image:

- the tables in [`data/opencc`](data/opencc) are from OpenCC 1.4.2, unchanged, Apache-2.0;
- the Rust libraries it is built from: all under permissive licences (MIT,
  Apache-2.0, BSD, ISC, Zlib, Unicode, CDLA-Permissive), none under GPL, LGPL or
  AGPL. Most of them ask that their notices go with the image; the image has
  only this repository's licence and OpenCC's so far. `cargo metadata` lists
  the libraries.

## Tests

```
cargo test -p zerg-search
```

runs everything that needs no engine: the wiki, the bucket and the login are
stand-ins inside the tests. The rest runs against the engine itself, which the
tests start and stop, on a free port with a directory of its own:

```
export ZERG_SEARCH_ENGINE=/path/to/meilisearch
cargo test -p zerg-search --test it engine:: -- --ignored
```

Building needs a C compiler, for the cryptography of the connections.
