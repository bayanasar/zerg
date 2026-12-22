# The model gateway

Programs inside a company call one address, with a key of the person they
work for, and name a model by what it is for: `default`, `code`, `cheap`.
The gateway knows which supplier and model that is today, and is the only
one that has the supplier's key. It counts what each department uses,
refuses calls over its quota, and records every call.

- OpenAI's protocol (`/v1/chat/completions`, `/v1/responses`, `/v1/models`)
  and Anthropic's (`/v1/messages`, `/v1/messages/count_tokens`), streamed or
  whole. Nothing is translated from one to the other: the suppliers speak
  both.
- People sign in with the company's login and make their own key. It is
  shown once; the gateway keeps its SHA-256.
- Aliases, suppliers, their keys and the quotas are in one file and the key
  files beside it, read again when they change, without a restart.
- Administrators see each department's use, people and their keys, and the
  audit, and can revoke a key or stop a person at once.
- Prompts and answers are not kept, unless a switch is turned on.

It is one program with a PostgreSQL database, and nothing else to run.

## Why a program of its own, and not Higress

Higress is what the base tier runs as its gateway today. Its licence,
Apache-2.0, allows all of what follows; the question is what it can do. This
is from the source of version 2.2.8, released on 2026-11-30, read on
2026-12-22:

| What is needed | What Higress's plugins have |
| --- | --- |
| A key for each person, given out by the login | `key_auth` checks keys that an administrator writes into its configuration, in clear. The `oidc` plugin signs people in, and gives no key. Nothing issues, shows once, ends or hashes one. |
| Quotas for departments | `ai-quota` keeps one balance for each consumer in Redis. It has no department and no month: someone tops it up. `ai-token-ratelimit` counts within windows of a day at most. |
| Streams that are cut are counted too | `ai-quota` and `ai-statistics` count when a stream reaches its end. None of them is told when it is cut, so its tokens are lost. |
| An audit record of each call | `ai-statistics` writes metrics and lines of the access log. There is no record to ask who called what, and none of a refused call. |
| The suppliers' keys in one place, and nowhere else | `ai-proxy` keeps them in clear in its configuration, as `key_auth` does people's. |
| One administrator can run it | The all-in-one image runs an API server, a controller, Istio's pilot, Envoy, a plugin server and a Java console. |

To fill the gaps would take a plugin of our own compiled to WebAssembly, a
service beside it that signs people in and gives out keys, and a database:
the program that is here, in three pieces, with Higress to run as well. What
Higress would add is what a company of this size does without: balancing over
many upstreams, and a hundred other plugins. So this program stands in its
place, not behind it.

What was taken instead of written: HTTP and TLS (axum, hyper, reqwest, rustls
with AWS-LC) and PostgreSQL's client (tokio-postgres). Everything linked in is
under an MIT, Apache-2.0, ISC, BSD or Unicode licence, and the list of public
certificate authorities under CDLA-Permissive-2.0. Nothing is under the GPL.

## Try it on your own machine

This needs Rust, Docker for the database, and no account anywhere: a
stand-in plays the supplier and the login. From the repository's root:

```
docker run --rm -d --name gateway-try -e POSTGRES_HOST_AUTH_METHOD=trust \
  -p 127.0.0.1:5432:5432 postgres:18.7-alpine
cargo run -p zerg-gateway --example stand-in -- /tmp/gateway-try
```

The stand-in says how to start the gateway in a second terminal. Then open
`http://localhost:8080`, sign in as Bo, make a key, and call:

```
export KEY=sk-zerg-...
curl http://localhost:8080/v1/chat/completions -H "Authorization: Bearer $KEY" \
  -d '{"model": "default", "messages": [{"role": "user", "content": "Hello"}]}'
curl -N http://localhost:8080/v1/messages -H "x-api-key: $KEY" \
  -d '{"model": "code", "max_tokens": 100, "stream": true,
       "messages": [{"role": "user", "content": "Hello"}]}'
```

The answer is `You said: Hello`. Things to see: change a model or a quota in
`/tmp/gateway-try/gateway.yaml` and call again; sales has 500 tokens a month,
which a few calls use up; sign in as Ada in a private window for the audit
at `/admin`. What the stand-in supplier does on request (break off, say
nothing, repeat the key it was sent) is at the top of
`tests/stand_in/supplier.rs`.

When done: `docker rm -f gateway-try`, and delete `/tmp/gateway-try`.

## Run it

With Docker and Compose v2. Everything of yours is in one directory, here
`/srv/gateway`, that only root and the gateway's own user, 65532, can read.

1. **A client at the company's login**, any OpenID Connect provider that
   signs ID tokens with RS256 or ES256:

   - client id `gateway`, confidential, authorization code flow; the gateway
     always uses PKCE (S256)
   - redirect address `https://models.example.com/login/callback`, with the
     name you give the gateway
   - in the ID token `name` and `email`, a person's departments as a list in
     `groups`, and for administrators `admin` in the list `roles`. If the
     login says these otherwise, tell the gateway how, with
     `ZERG_GATEWAY_DEPARTMENTS_CLAIM` and the two `ZERG_GATEWAY_ADMIN_...`
     below.

   In Keycloak (tried with 26.8.3) the client needs a mapper of the kind
   Group Membership for the ID token, with the claim name `groups` and
   without the full path. Administrators are then a group too: set
   `ZERG_GATEWAY_ADMIN_CLAIM` to `groups` and `ZERG_GATEWAY_ADMIN_VALUE` to
   the group's name.

2. **The directory.** As root, from the repository's root:

   ```
   install -d -m 700 /srv/gateway /srv/gateway/keys
   cp gateway/gateway.example.yaml /srv/gateway/gateway.yaml
   openssl rand -hex 24 > /srv/gateway/database.password
   cat > /srv/gateway/settings.env <<END
   ZERG_GATEWAY_PUBLIC_URL=https://models.example.com
   ZERG_GATEWAY_LOGIN_ISSUER=https://login.example.com
   END
   ```

   Two secrets come from elsewhere: the client's, and the supplier's key.
   For each, give its line, paste the secret, press Enter, then Ctrl-D:

   ```
   cat > /srv/gateway/login.secret
   ```

   ```
   cat > /srv/gateway/keys/kimi
   ```

   Make `gateway.yaml` yours: it explains itself. It names two suppliers;
   each that you keep needs its key's file. Then give all of it to the
   gateway's user, and to nobody else:

   ```
   chown -R 65532:65532 /srv/gateway && chmod -R go= /srv/gateway
   ```

3. **Build and start it**, still as root:

   ```
   docker build -f gateway/Dockerfile -t zerg-gateway .
   docker run --rm -v /srv/gateway:/config:ro zerg-gateway check
   GATEWAY_DIR=/srv/gateway docker compose -f gateway/compose.yaml up -d
   ```

   `check` says what `gateway.yaml` means, or what is wrong with it. The image
   holds one static program and nothing else. The gateway makes its tables in
   the database itself, and brings them up to date when a newer version
   starts.

4. **HTTPS in front of it.** The gateway speaks plain HTTP on this machine's
   port 8080 and needs a host name of its own. With Caddy that is all:

   ```
   models.example.com {
       reverse_proxy 127.0.0.1:8080
   }
   ```

   Another proxy must not gather answers up, nor cut one that takes many
   minutes, and has to let requests of 32 MB through.

5. **Open the address** as an administrator, make a key, and call `default`.
   `docker logs zerg-gateway-gateway-1` says what the gateway has read, and
   what is wrong if something is.

**To look after it**: back up the directory, and the database with

```
docker exec zerg-gateway-postgres-1 pg_dump -U zerg_gateway zerg_gateway > gateway.sql
```

A new installation takes it back before the gateway's first start: start only
the database, read the file in, then start the rest as in step 3.

```
GATEWAY_DIR=/srv/gateway docker compose -f gateway/compose.yaml up -d --wait postgres
docker exec -i zerg-gateway-postgres-1 \
  psql -v ON_ERROR_STOP=1 -U zerg_gateway zerg_gateway < gateway.sql
```

For a newer version, build the image again and give the last line of step 3
once more. A version older than the tables says so and does not start.

Without Docker, `cargo build --release -p zerg-gateway` makes the program;
`zerg-gateway serve` runs it, with the settings below and a PostgreSQL
database of its own. It does not encrypt its way to the database: keep the two
on one machine or one internal network. It was tested with
PostgreSQL 16 and 18.

## Settings

As flags of `zerg-gateway serve` or as variables. They are read once, at the
start.

| Variable | Flag | |
| --- | --- | --- |
| `ZERG_GATEWAY_PUBLIC_URL` | `--public-url` | Where people and programs reach it. Needed. |
| `ZERG_GATEWAY_DATABASE` | `--database` | `postgres://user@host/database`. Needed. |
| `ZERG_GATEWAY_LOGIN_ISSUER` | `--login-issuer` | The login's issuer, letter for letter as it writes it. Needed. |
| `ZERG_GATEWAY_DATABASE_PASSWORD_FILE` | | A file with the database's password. Without `_FILE`, the password itself. |
| `ZERG_GATEWAY_LOGIN_SECRET_FILE` | | A file with the client secret. Without `_FILE`, the secret itself. |
| `ZERG_GATEWAY_LOGIN_CLIENT` | `--login-client` | The client id: `gateway`. |
| `ZERG_GATEWAY_LOGIN_DISCOVERY` | `--login-discovery` | The whole address of the login's `openid-configuration`, if the gateway does not reach it under the issuer. |
| `ZERG_GATEWAY_DEPARTMENTS_CLAIM` | `--departments-claim` | The claim that lists a person's departments: `groups`. |
| `ZERG_GATEWAY_ADMIN_CLAIM`, `ZERG_GATEWAY_ADMIN_VALUE` | `--admin-claim`, `--admin-value` | Who is an administrator: `admin` in `roles`. |
| `ZERG_GATEWAY_CONFIG` | `--config` | `gateway.yaml` in the directory it is started in; `/config/gateway.yaml` in the image. |
| `ZERG_GATEWAY_LISTEN` | `--listen` | `127.0.0.1:8080`; `0.0.0.0:8080` in the image. |
| `ZERG_GATEWAY_CA_FILE` | `--ca-file` | Certificates of your own authorities, in PEM, trusted besides the public ones. |

Suppliers and login are reached through a proxy if `HTTPS_PROXY` names one
(for addresses with `http://`, `HTTP_PROXY`), but for those in `NO_PROXY`.

`gateway.example.yaml` explains every field of `gateway.yaml`. A change to it,
or to a key file, is in use about two seconds later, for calls that come in
from then on. If the file has a mistake, what was read before stays in use,
and the log and the page `/admin` say what is wrong and where.

Other commands: `check` reads a configuration and says what it means,
`health` asks the gateway on this machine whether it is well (it answers
`/healthz`), and `revoke` ends a key while login is down.

## Use it

People find these lines, with their own address and key, on their page.

Programs that speak OpenAI's protocol take the address with `/v1`:

```
OPENAI_BASE_URL=https://models.example.com/v1
OPENAI_API_KEY=sk-zerg-...
```

Programs that speak Anthropic's take it without:

```
ANTHROPIC_BASE_URL=https://models.example.com
ANTHROPIC_AUTH_TOKEN=sk-zerg-...
```

Codex, in `~/.codex/config.toml`, by the Responses protocol:

```
model = "code"
model_provider = "company"

[model_providers.company]
name = "Company models"
base_url = "https://models.example.com/v1"
env_key = "COMPANY_MODELS_KEY"
wire_api = "responses"
```

Claude Code, in the `env` of `~/.claude/settings.json`. It asks for several
models by name; each has to be an alias:

```
"ANTHROPIC_BASE_URL": "https://models.example.com",
"ANTHROPIC_AUTH_TOKEN": "sk-zerg-...",
"ANTHROPIC_MODEL": "code",
"ANTHROPIC_DEFAULT_OPUS_MODEL": "code",
"ANTHROPIC_DEFAULT_SONNET_MODEL": "code",
"ANTHROPIC_DEFAULT_HAIKU_MODEL": "cheap",
"CLAUDE_CODE_SUBAGENT_MODEL": "code"
```

Add `[1m]` to an alias whose model takes a million tokens (`code[1m]`); Claude
Code takes it off again before it asks. Both suppliers below describe this
use on their own pages. Anthropic's guide says that it does not support Claude
Code with other models than Claude, through any gateway
(code.claude.com/docs/en/llm-gateway, read on 2026-12-22).

The lines for Codex and Claude Code are from the documentation of the two
(learn.chatgpt.com/docs/config-file/config-reference, and env-vars and
model-config under code.claude.com/docs/en, read on 2026-12-22) and were not
tried with them. What was tried, against the stand-in, are the official
Python libraries, `openai` 3.74.1 and `anthropic` 2.24.0.

What a program sends goes to the supplier as it is, but for the name of the
model, and `stream_options.include_usage` for a chat stream, without which
the supplier does not say what a stream took. What the supplier sends comes
back as it is, an error about the program's own request too. The number of
the call in the audit is in the header `x-request-id`, or `request-id` for
Anthropic's protocol: `call_1234`.

`background: true` of the Responses protocol is refused, since the usage of an
answer that is fetched later could not be counted. Embeddings, images and
files are not offered.

## The suppliers

Read in the suppliers' own documentation on 2026-12-22. Nothing was signed up
for and no supplier was called: what the gateway does was tested against the
stand-in, which follows these pages.

**Kimi** (Moonshot AI), `platform.kimi.com`:

| | Page |
| --- | --- |
| Models `kimi-k3.1-pro`, `kimi-k3.1-pro-highspeed`, `kimi-k3`. The K2 models end with December 2026. | docs/models |
| OpenAI's protocol at `https://api.moonshot.cn/v1`, Chat Completions and Responses; Anthropic's at `https://api.moonshot.cn/anthropic`. The key goes in `Authorization: Bearer`. | docs/api/overview |
| A chat stream says its usage only with `stream_options.include_usage`, in a last chunk without choices. | docs/api/chat |
| Of a message, the whole input is `input_tokens`, `cache_read_input_tokens` and `cache_creation_input_tokens` together. | docs/api/messages |
| No page for `count_tokens`: the supplier's answer to one is passed on, whatever it is. | docs/api/overview |
| `platform.kimi.ai` is another platform, with accounts and keys of its own and the address `api.moonshot.ai`. A key of one is refused by the other. | docs/api/errors |
| An empty account answers 429 with `exceeded_current_quota_error`, the same status as too many calls. The gateway tells the two apart. | docs/api/errors |

**MiniMax**, `platform.minimaxi.com`, which leads to `platform.minimax.cn`:

| | Page |
| --- | --- |
| Models `MiniMax-M4`, `MiniMax-M4-Highspeed`, `MiniMax-M3.1-Flash`, `MiniMax-M3`, by Messages, Chat Completions and Responses. | docs/guides/text-models-matrix |
| OpenAI's protocol at `https://api.minimax.cn/v1`, Anthropic's at `https://api.minimax.cn/anthropic`. | docs/api-reference/text-openai-api, docs/api-reference/text-anthropic-api |
| Outside China the address is `api.minimax.io`. | platform.minimax.io, the same pages |
| Chat Completions say an error with status 200 and a number in `base_resp`. The gateway makes a real error of it, with a status programs know. | docs/api-reference/text-chat-openai, docs/api-reference/errorcode |
| `count_tokens` is offered. | docs/api-reference/text-chat-anthropic-count-tokens |
| The key of a subscription and one that is paid by use are not interchangeable. For programs in production they name the one paid by use. | docs/m-plan/faq |

**A model of your own.** vLLM serves both protocols
(docs.vllm.ai/en/latest/serving/integrations/claude_code, read on
2026-12-22). Add it as one more supplier, and point an alias at it: nothing
changes for the programs. Its `openai` address ends in `/v1`, its `anthropic`
address does not. A server that speaks only one of the two is fine: calls by
the other are refused with a clear message.

## Keys

- A person has one key at a time. Making a new one ends the one before.
- It works for `keys.days` days. After that, and after it was revoked, a call
  is told so, on which day, and where to get another.
- The database holds the SHA-256 of a key, and its first twelve characters to
  tell it from others. A key is 48 random letters and digits, so nobody can
  find it from that.
- Every call asks the database whether its key is good. A revoked key is
  refused from the next call on, and calls that are running with it are
  stopped within about two seconds.
- An administrator can revoke a key, which its owner can replace, or stop a
  person, who then gets none. While login is down, the command line revokes:
  `docker exec zerg-gateway-gateway-1 /zerg-gateway revoke sk-zerg-AbCd`; the
  key's beginning is enough.

**When someone leaves**, stopping them at the login keeps them from signing in
here, and their sessions here end within ten minutes. It does not tell the
gateway, so their key goes on working until it ends: stop them on the page
People as well.

A key belongs to a person. For a program that serves many people, make an
account at the login for it, and sign in as that once.

## Quotas

- A department's quota is a number of tokens in a calendar month, input and
  output together, as the supplier counts them. Input that the supplier had
  in its cache counts in full, though it costs less.
- A person in several departments counts for the first that is named under
  `quotas.departments`, or else for the first the login lists. People in none
  share one, with the default quota. Departments are read when a person signs
  in.
- A call is let in while anything of the quota is left. The gateway cannot
  know what a call will take, so the last one may go over, and so may calls
  that run at the same time.
- Over it, a call gets status 429 with the usual error of its protocol
  (`insufficient_quota`, or `rate_limit_error`) and is told how much was used
  and when calls are let in again. `x-should-retry: false` keeps the usual
  client libraries from trying again and again.
- A new quota is in use as soon as `gateway.yaml` is saved. What was used
  stays counted.

## The audit

Each call is a row, from the moment it is let in: number, time, person, key,
department, operation, alias, supplier, model, result, reason, status, tokens,
time taken. Administrators read it at `/admin/calls`, or take it as CSV.

| Result | |
| --- | --- |
| `ok` | The answer came to its end. |
| `cut` | The program went away before the end. |
| `failed` | The supplier refused, broke off or was silent, or the key was revoked during the call. |
| `interrupted` | The gateway was stopped during the call. |
| `refused` | Not let in: no good key, over quota, no such alias, a request that is not one. |
| `running` | Not ended yet. |

- The usage of a stream that is cut is estimated from what was sent and
  received until then, and marked so: suppliers say it only at the end. The
  supplier is cut off at once. For an answer that is not streamed the gateway
  waits for the supplier even when the program has gone, since it is paid for
  anyway, and records the true usage.
- Refusals of one key for one reason within a minute are one row with a
  count, so that a program that goes on trying does not fill the disk.
- Without its database the gateway lets no call in: none goes unrecorded.
- What administrators do is recorded too: revoking, stopping, taking the CSV,
  reading what was said in a call.
- With `audit.keep_content: true`, requests and answers are kept from then on,
  the first megabyte of each, for `keep_content_days`. People see on their own
  page whether that is so.

## The suppliers' keys

They are in the files `gateway.yaml` names and in the memory of the gateway.
They are not in its settings, database, log, pages or errors:

- What a supplier says about the company's account (a refused key, an empty
  account, too many calls, its own failures) is told in the gateway's words.
- If a supplier repeats the key in an answer, it is taken out before the
  answer goes on.
- A mistake in `gateway.yaml` is reported without long words from the file, in
  case someone pasted a key into it.
- The log has the gateway's own lines only. The libraries under it are not
  listened to.
- No redirect is followed, and a key is sent over `http://` only where
  `plain_http: true` says so.

To change a key: put the new one into its file. If one has leaked, revoke it
at the supplier; nothing has to change at the programs.

## What it does not do

- One gateway runs at a time. Sessions are in its memory (people sign in
  again after a restart); keys, quotas and the audit are not. A restart lets
  running calls go on for four seconds, then ends them with an error the
  program can read.
- It does not spread calls over several suppliers, or go to another when one
  fails. Point the alias elsewhere: that takes one line.
- It counts tokens, not money.
- The quota is its only limit. It does not hold back someone who makes many
  calls at once.

## Tests

```
cargo test -p zerg-gateway
```

The tests in `tests/gateway.rs` run the program itself against stand-ins for
the suppliers and the login. They need PostgreSQL and take the first there is
of: the server that `ZERG_GATEWAY_TEST_DATABASE` names
(`postgres://postgres:secret@127.0.0.1:5432`), PostgreSQL's own programs on
this machine, or Docker. Without any they fail.

## For the stack, the installer and CI

This directory changes nothing outside itself. For the base tier to run the
gateway in place of Higress, the stack's manifest needs this service, and
`gateway-db-password` and `gateway-oidc-secret` among its secrets:

```yaml
  - name: gateway
    component: Zerg's model gateway
    when: model_provider
    containers:
      - name: gateway
        image: # where the image is published
        tag: # its version
        digest: null
        licence: BSD-3-Clause
        ports: { http: 8080 }
        egress: true
        env:
          ZERG_GATEWAY_PUBLIC_URL: "{{url:gateway}}"
          ZERG_GATEWAY_LOGIN_ISSUER: "{{issuer}}"
          ZERG_GATEWAY_LOGIN_DISCOVERY: "{{realm_internal}}/.well-known/openid-configuration"
          # Keycloak says who is an administrator by a group. A login that
          # says `admin` in `roles` needs neither of these.
          ZERG_GATEWAY_ADMIN_CLAIM: groups
          ZERG_GATEWAY_ADMIN_VALUE: "{{admin_group}}"
          ZERG_GATEWAY_DATABASE: postgres://gateway@postgres/gateway
        secret_env:
          ZERG_GATEWAY_DATABASE_PASSWORD: gateway-db-password
          ZERG_GATEWAY_LOGIN_SECRET: gateway-oidc-secret
        database: { name: gateway, password: gateway-db-password }
        oidc: { client: gateway, secret: gateway-oidc-secret, callback: /login/callback, groups: true }
        mounts:
          - { data: gateway, at: /config, owner: "65532:65532", read_only: true }
        # Programs come with keys, not sessions: the entry's own check would
        # turn them away.
        route: { host: gateway, port: http, login: oidc }
        health:
          test: [/zerg-gateway, health]
        depends_on: [postgres, keycloak]
```

And besides:

- **The installer** writes the first `gateway.yaml` into that data directory
  from the chosen supplier, and the key it asks for into a file beside it,
  both owned by 65532 and readable by nobody else.
- **An install that already runs** needs the database made by hand: the script
  that makes databases runs only when PostgreSQL's directory is new.
- **Programs** reach the gateway by the entry's name and certificate, so they
  need the install's certificate authority, as browsers do.
- **CI** needs PostgreSQL for the tests here. GitHub's Ubuntu machines have it;
  a runner without it and without Docker needs the package `postgresql`.
- **THIRD-PARTY.md** loses Higress and gains the crates the gateway links in.
