# zerg
edge/cloud computation platform infrastructure.

## The open edition

This repository is Zerg's open edition: what a small team needs to bring up
its own services on one Linux machine, or on Windows through a Linux it runs
there. Larger installations take the paid edition, shipped separately.

What is here now:

- `stack/base.yaml`: the base tier, every service it runs, in Zerg's own
  manifest format: the entry (Caddy, with certificates from step-ca and
  oauth2-proxy for services with no login of their own), login (Keycloak,
  realm `zerg`), database (PostgreSQL), cache (Valkey), objects (RustFS),
  wiki (BookStack and its MariaDB), office (ONLYOFFICE Docs, only when
  answered `office: true`), gateway (Higress, when a model provider is
  chosen), search (Meilisearch community edition, only when answered
  `search: true`), metrics (VictoriaMetrics and Grafana) and backup
  (restic). Each names its image at an exact version, its data, ports,
  secrets, health check, what it waits for, and how people log in to it.
  Every image's licence, and what passing it on asks of us, is in
  `THIRD-PARTY.md`.
- `installer/`: the `zerg` command. It does the first steps of an install:
  - `zerg preflight` reads the machine: system, processors, memory, disks,
    GPUs, ports in use, the container engine, DNS, proxies, time sync, and on
    Windows the edition, Hyper-V and WSL. It writes the facts as JSON. It
    connects nowhere unless given `--egress host:port`; `setup` tries only
    the chosen model provider's endpoint, and says so first.
  - `zerg plan --facts facts.json --answers answers.yaml` says what an
    install would change, and what stands in its way. The same facts and
    answers always give the same plan, byte for byte, so it can be reviewed
    away from the machine. Its list of services is the manifest's.
  - `zerg setup` asks the questions, then writes `answers.yaml`, `facts.json`
    and `plan.yaml`. Its answers file is the one `plan --answers` reads.
  - `zerg render --answers answers.yaml --out DIR` writes what the services
    run from, and runs nothing: a Compose project (`compose.yaml`, the
    same bytes for the same answers), the entry's `Caddyfile`, the login
    realm, and random secrets made on this machine (`secrets/`, kept on
    every later render). `--manifest FILE` takes another manifest than
    the built-in one. It refuses to run on Windows, where the
    secrets would lack the Unix permissions that are their only
    protection: run it inside the Linux the services run in.
  - `apply`, `verify` and `rollback` come in later versions.
- `gateway/`: Zerg's own model gateway: one address for the models a company
  uses, a key for each person, quotas for departments and a record of every
  call. It can be run by itself (`gateway/README.md`, which also says why it
  is not Higress). The base tier does not run it yet.

## Bringing up the base tier

On a Linux machine with Docker and Compose v2, as a user who may run
them:

```
cargo run --bin zerg -- render --answers answers.yaml --out /srv/zerg-run
docker compose --project-directory /srv/zerg-run up -d
docker compose --project-directory /srv/zerg-run ps
```

Every service reports healthy within a few minutes. Then:

- Point `*.<portal_domain>` at the machine in the company's DNS: people
  open `https://wiki.<portal_domain>`, `metrics.`, `objects.` and
  `login.` (and `office.` when it is on).
- Have browsers trust the install's certificate authority:
  `<data_dir>/entry/ca/certs/root_ca.crt`.
- Sign in to `https://login.<portal_domain>/admin` as `admin`, with the
  password in `secrets/keycloak-admin-password`, and add people to the
  `zerg` realm (or connect the company's directory there). Everything
  else signs them in through it.
- Put the people who run the install in the realm's `admins` group
  (Groups, then Members). The group starts empty, and only its members
  get into the object storage console (`objects.`) and the model
  gateway's console: anyone else who signs in is refused there. They
  are Grafana's administrators too (`metrics.`), where everyone else
  may only look. Grafana's own `admin`, with the password in
  `secrets/grafana-admin-password`, is kept for when login is down:
  its form is at `https://metrics.<portal_domain>/login?disableAutoLogin`.

`secrets/` and `env/` are readable by their owner only and hold every
password of the install: keep them with the backups. To try the tier on
a machine whose ports 80 and 443 are taken, move the entry in the answers:

```
entry:
  bind: 127.0.0.1
  http_port: 18080
  https_port: 18443
```

## Known limits

- The wiki checks sign-ins against login's public key, copied once when
  the stack starts. After a new signing key is made in the `zerg` realm
  (Realm settings, Keys), the wiki refuses every sign-in until the key is
  copied again:

  ```
  docker compose --project-directory /srv/zerg-run run --rm wiki-login-key
  docker compose --project-directory /srv/zerg-run restart bookstack
  ```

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
other projects' work, under their own licences: see `THIRD-PARTY.md`.
