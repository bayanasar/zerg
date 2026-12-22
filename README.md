# zerg
edge/cloud computation platform infrastructure.

## The open edition

This repository is Zerg's open edition: what a small team needs to bring up
its own services on one Linux machine. Larger installations take the paid
edition, shipped separately.

One command installs the base tier, and people sign in to all of it with one
account:

| Service | What it is | Address |
|---|---|---|
| entry | Caddy, with certificates of the install's own (step-ca), and a check before the consoles (oauth2-proxy) | `<domain>`: the start page |
| login | Lair, Zerg's own login | `login.<domain>` |
| wiki | BookStack | `wiki.<domain>` |
| metrics | Grafana and VictoriaMetrics | `metrics.<domain>` |
| objects | RustFS, an S3 store for the services | `objects.<domain>`, administrators only |
| database, cache | PostgreSQL, Valkey | inside only |
| backup | restic, once a day | |
| gateway | Higress, if a model provider is chosen | `gateway.<domain>`, administrators only |
| office | ONLYOFFICE Docs, only if asked for | `office.<domain>` |
| search | Meilisearch, only if asked for | inside only |

What each runs, at which exact version, is in `stack/base.yaml`; its licence,
and what passing it on asks of us, in `THIRD-PARTY.md`.

## What you need

- A Linux machine, x86_64 or aarch64, with 4 processors, 16 GiB of memory
  and 100 GiB free. 8 processors, 32 GiB and 200 GiB are comfortable.
- [Docker Engine](https://docs.docker.com/engine/install/) 25 or later with
  its Compose plugin 2.24 or later, and a user who may use it.
- A second disk for the backups. On the same disk they are lost with it.
- A name for the install, like `zerg.example.com` or `zerg.internal`, and a
  hand on the DNS of your network, to point it and all names under it at the
  machine.
- The name of the login's image. Lair is Zerg's own and not open source, and
  no public registry has its image: you are given its name, and the way to
  sign in to where it is (`docker login`), with the edition.
- `zerg` itself. With Rust (`rust-toolchain.toml` pins the version, and
  `rustup` fetches it) and a C compiler:

  ```
  cargo build --release --locked
  sudo install target/release/zerg /usr/local/bin/
  ```

## Installing

Choose a directory for the install: it holds its answers, settings and
secrets, and is not where the services keep their data. In it, run

```
zerg setup
```

It looks at the machine, asks its questions, and shows what it would do and
what stands in the way. If you agree, it installs: it fetches the images,
starts everything in order, sets up the login, and looks at every page
before it says that it is done. The first time takes some ten minutes.

What it asks:

- the name of the install, your organisation's name, and the first
  administrator's name and sign-in address. Everyone's address ends in the
  same domain, until an administrator adds another;
- where data goes, and where backups go;
- which model provider the gateway uses, if any, and whether you want online
  Office editing;
- the login's image;
- another port, if a program on the machine already uses 80 or 443.

When it is done it tells you the three things only you can do:

1. **Names.** Two records in your network's DNS, for the name of the install
   and for all names under it. It prints them.
2. **Trust.** The install has a certificate authority of its own, and each
   computer must be told once to trust it. The start page, at
   `http://<domain>`, has the certificate and the steps for Windows, macOS,
   iPhone, Android and Linux, or give it to all computers at once with what
   you manage them with. Compare its fingerprint with the one that `zerg`
   prints.
3. **The first administrator.** A link with which they choose their
   password. It works once, for a day, and is shown once, to whoever ran the
   install. When no terminal was there to show it on, it is in a file only
   you can read, whose place is printed.

Then `zerg verify`, in the same directory, checks everything as the people
who use it would find it.

If something fails, `zerg` says what, shows the last the service said, and,
where it knows, what to do. `zerg apply` then goes on from there. It can be
run at any time: it does what is not done yet, and when there is nothing to
do it changes nothing.

### Letting people in

The administrator signs in at `https://login.<domain>`, adds people, and says
which services each may use, by person or by department. A new service is
given to nobody: until you give it to them, people who open it are told to
ask an administrator.

Administrators of the login are administrators everywhere: of the wiki, of
Grafana, and they alone get to the consoles (`objects.`, `gateway.`).
Everyone else reads the wiki, until an administrator of the wiki gives them
more, and looks at the metrics.

The consoles then ask for an account of their own. That of the object storage
is in the install's directory: the account in `secrets/rustfs-access-key`, the
key in `secrets/rustfs-secret-key`. The gateway's is chosen by the first
administrator who opens it.

Whoever's account is closed loses the wiki at once, and the rest within ten
minutes. Whoever is no longer an administrator loses the consoles within ten
minutes; in Grafana and the wiki they stop being one when they next sign in
there. Grafana asks for that after a day at most, the wiki once it was not
used for two hours: to have it at once, take the role Admin from them in the
wiki's settings too.

## Changing something

Run `zerg setup` again: it offers what you answered before. Or edit
`answers.yaml` and run `zerg apply`. A new version of `zerg` brings new
versions of the services: run its `zerg apply`.

`answers.yaml` holds what setup asked, and may also hold:

| Field | What it does |
|---|---|
| `entry: {bind, http_port, https_port}` | the address and ports the entry listens on; `0.0.0.0`, 80 and 443 |
| `search: true` | runs Meilisearch, for services of your own |
| `images: {<container>: <image>}` | takes an image from elsewhere, as from a registry of your own |
| `project: <name>` | the name of the install in Docker, `zerg`; another one lets a second install stand on the machine |

## When nobody can sign in

- `zerg admin-link`, on the machine, makes a new link with which the first
  administrator chooses a new password.
- `docker compose exec lair lair --help`, in the install's directory, shows
  what else can be done there without signing in, such as making someone an
  administrator.
- Grafana has an administrator of its own for when the login is down: `admin`,
  with the password in `secrets/grafana-admin-password`, at
  `https://metrics.<domain>/login?disableAutoLogin`.

## What is in the install's directory

| | |
|---|---|
| `answers.yaml` | what you answered |
| `compose.yaml`, `config/` | what the services run from, written anew by every `zerg apply`. `docker compose ps` and `docker compose logs` work here |
| `secrets/`, `env/` | every password of the install, made on this machine; only their owner can read them |
| `state.json`, `history/` | what `zerg` must remember, and what it applied last |
| `facts.json`, `plan.yaml` | what `zerg setup` found, and its plan |

`zerg` ends with 0 when it is done, 1 when something failed or a check does
not pass, 2 when the command line is wrong, and 4 when something on the
machine or in the answers stands in the way and nothing was changed.
`zerg apply` asks nothing, so a script can run it.

## Planning away from the machine

- `zerg preflight --out facts.json` reads the machine: system, processors,
  memory, disks, GPUs, ports in use, Docker, DNS, proxies, time, and on
  Windows the edition, Hyper-V and WSL. It changes nothing, and connects
  nowhere unless given `--egress host:port`.
- `zerg plan --facts facts.json --answers answers.yaml` says what an install
  would change and what stands in its way. The same facts and answers always
  give the same plan, byte for byte, so it can be reviewed elsewhere.
- `zerg render --answers answers.yaml --out DIR` writes the files the
  services would run from, and runs nothing.

These work on Windows too, except `render`. The rest runs inside the Linux
the services run in: there, secrets are kept from others by file permissions
that Windows does not have.

## The login's image

`stack/base.yaml` runs Lair from an image that `answers.yaml` names
(`images: {lair: …}`), at an exact version. It must hold:

- `lair` in its `PATH`: `lair serve`, `lair migrate`, `lair apply` and
  `lair setup-link`;
- `sh` and `wget`, and the usual public certificate authorities;
- the sign-in pages in `/opt/lair/app`, with an `index.html`;
- the login's theme for BookStack, `/opt/lair/services/bookstack/functions.php`.

It is run as user 8640, with its settings in `LAIR_…` variables, the
database's password in `PGPASSWORD`, and one directory of its own,
`/var/lib/lair`, where its master key is made the first time.

## Known limits

- One machine. The services stop while it restarts, and while other versions
  start.
- Only one address leads to the entry, and it speaks IPv4 inside.
- The gateway, office editing and search run, and no service of the base tier
  uses them yet. The model provider's key is entered in the gateway's
  console.

## Build

```
cargo test
cargo run --bin zerg -- preflight --out facts.json
cargo run --bin zerg -- plan --facts facts.json --answers installer/answers.example.yaml
cargo run --bin zerg -- render --answers installer/answers.example.yaml --out out
```

The toolchain is pinned in `rust-toolchain.toml`.

## Licence

BSD 3-Clause; see `LICENSE`. The services the installer brings up are
other projects' work, under their own licences: see `THIRD-PARTY.md`. The
login, Lair, is Zerg's own and is not open source.
