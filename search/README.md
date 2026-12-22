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
   thirds of the memory it may use and half of the machine's cores.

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
the engine has caught up, which takes it a minute or so: such a document is not
shown, but there can be fewer results than there should be.)

**When permissions cannot be read**, the document is hidden:

- of one page: that page, until they can be;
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
      "score": 0.87,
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
      "passage_id": "0b6a3d0c6f8f4f0f8f0c5d7c9f1e2a3b-4",
      "doc_id": "0b6a3d0c6f8f4f0f8f0c5d7c9f1e2a3b",
      "text": "員工出差的住宿費，每晚上限為八百元，超過部分須經部門主管批准。",
      "highlight": [[2, 4], [5, 8], [11, 13], [18, 20], [28, 30]],
      "score": 0.91,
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

## What it does not do

- It reads text. Scanned pages without text are found by their name; there is
  no reading of pictures. Office files, PDF, HTML, Markdown, CSV and plain
  text are read, other kinds are found by name.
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
  AGPL. `cargo metadata` lists them.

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
