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
| meetings | LiveKit, which picture and sound of calls go through, only if asked for | beneath `login.<domain>`, and two ports of its own |
| search | Meilisearch, only if asked for | inside only |

What each runs, at which exact version, is in `stack/base.yaml`; its licence,
and what passing it on asks of us, in `THIRD-PARTY.md`.

There is a second edition, for a household: ["A home"](#a-home).

`gateway/` holds Zerg's own model gateway, which can be run by itself
(`gateway/README.md`) and is to take Higress's place. The base tier does not
run it yet.

## What you need

- A Linux machine, x86_64 or aarch64, with 4 processors, 16 GiB of memory
  and 100 GiB free. 8 processors, 32 GiB and 200 GiB are comfortable.
- [Docker Engine](https://docs.docker.com/engine/install/) 25 or later with
  its Compose plugin 2.24 or later, and a user who may use it.
- A second disk for the backups. On the same disk they are lost with it.
- A name for the install, like `zerg.example.com` or `zerg.internal`, and a
  hand on the DNS of your network, to point it and all names under it at the
  machine.
- `zerg` itself, from a release or from source.

No release is out yet: until the first one, build `zerg` from source.

**From a release.** A release is one signed file, a bundle. It holds `zerg`
and every image, the login's too, so the machine needs no way to the
Internet and you need no account anywhere. `zerg-bundle`, which comes with
it, checks it and loads it into Docker and `/var/lib/zerg`:

```
zerg-bundle verify zerg-1.4.0-amd64.bundle
zerg-bundle load zerg-1.4.0-amd64.bundle
sudo ln -sf /var/lib/zerg/zerg-1.4.0/bin/zerg /usr/local/bin/zerg
```

Make a link, as here, and not a copy: `zerg` finds what belongs to its
release beside itself. It goes by the digests in there, which were signed. An
image with another digest is not started, whatever its name: `zerg` says which
it is, and stops there. Only an image that you name yourself, in
`answers.yaml`, is taken as it is.

**From source**, with Rust (`rust-toolchain.toml` pins the version, and
`rustup` fetches it) and a C compiler:

```
cargo build --release --locked
sudo install target/release/zerg /usr/local/bin/
```

It takes each image by its tag, from this machine if it is there and else
from its registry, and runs whatever the tag points to: only a release says
which digest it must have (`digest`, which is `null` in `stack/base.yaml`).
One image is in no registry: the login, Lair, is Zerg's own and not open
source. `setup` asks for its image, and
["The login's image"](#the-logins-image) says how to build it if you have
Lair's sources. If you do not, install from a release.

## Installing

Choose a directory for the install: it holds its answers, settings and
secrets, and is not where the services keep their data. In it, run

```
zerg setup
```

It looks at the machine, asks its questions, and shows what it would do and
what stands in the way. If you agree, it installs: it fetches the images
that are not there yet, starts everything in order, sets up the login, looks
at every page, and takes a first backup before it says that it is done. The
first time takes some ten minutes.

What it asks:

- the name of the install, your organisation's name, and the first
  administrator's name and sign-in address. Everyone's address ends in the
  same domain, until an administrator adds another;
- where data goes, a directory of its own that is new or empty, and where
  backups go;
- which model provider the gateway uses, if any, and whether you want online
  Office editing;
- whether you want calls and meetings, and then the address at which people's
  computers reach this machine;
- the login's image, if `zerg` was built from source;
- another port, if a program on the machine already uses 80 or 443;
- a **recovery passphrase** for the backups. It is kept nowhere on the
  machine. Write it down, and keep it away from the machine: it is the only
  way to the backups when the machine is gone.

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

### Calls and meetings

Picture and sound do not go through the entry, as pages do: each person's
computer sends them straight to the machine, to UDP 7882, or to TCP 7881 where
UDP is not let out. If a firewall stands between, open both; `zerg plan`
names them. They go to an address and not to a name, the one you gave in
setup. When the machine gets another one, or people are to come in from
elsewhere, run `zerg setup` again and give the address they reach it at.

Who may be in a call is the login's to say. It makes each room, lets each
person in for that room only, and whoever is taken out does not come back with
what let them in before. The computers ask nobody outside your network for
anything.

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

## A home

The other edition is for the people you live with. It runs pub: one page for
every day, with your household's files, chat, calendars and notes, and one
where whoever has the say decides who gets in and what each may use. Nobody
has a password: each phone and computer is let in once, by a link or a code
to scan.

**It is not yet for everyone.** No release brings the image of pub's programs,
so that you first build it from source, once, which takes about an hour.

**What you need.** A Linux machine at home that stays on, with 2 processors,
4 GiB of memory and 10 GiB free beside your files;
[Docker Engine](https://docs.docker.com/engine/install/) as above; and
`zerg`, which asks for the image you built (`images/pub/README.md` says how).

```
sudo zerg install home
```

It asks for your name, where your files are to be, whether you want to use it
at home or from anywhere, and a folder for the copies it makes every day. It
shows what it will do, and does it if you agree. Then it shows two codes to
scan:

1. The first has a phone or computer trust your home. Do this once on each,
   on the home's own WiFi.
2. The second opens the setup page on the device you want to look after your
   home with. It works once, for ten minutes. `sudo zerg link` gives another
   at any time, and is the way back in when every device was lost.

If it stops halfway, run the same command again: it goes on from there. When
all is done it changes nothing.

**At home or from anywhere.** At home, the pages are at
`https://pub-home.local` and `https://setup-home.local`. Nothing has to be
set up for those names: this machine answers for them itself, and phones and
computers ask it. Two homes on one network need two names: change
`portal_domain` in `answers.yaml`, as to `lake.local`, and run `zerg apply`.

From anywhere takes a name of your own on the internet, as `home.example.com`,
which leads to your home with all names under it, and a router that sends
ports 80 and 443 on to this machine. The certificates are then those that
every browser trusts, from Let's Encrypt, and the first of the two codes is
not needed. `zerg` looks whether the names lead somewhere before it starts
anything. Keep the name `preview.<your name>` free for the page that will show
a change before it is made: nothing answers there yet.

**What is where.** Everything the home keeps for itself is in `/srv/zerg`, for
root alone, and its settings and keys are in `/etc/zerg`. Your files are in
the folder you chose. Three programs see it, and nothing else of the machine:
the one beside your files, which is the only one that can change them, and the
library's two, which only read. They run as whoever the folder belongs to, and
have no way out to the internet.

**Files and books.** Both are there from the start and given to nobody. On the
setup page, under Services, add Files, and then choose which folders are shared
and with whom. Add Library, and choose which folder holds the books.
A folder is one or the other, so that who may read a book is asked in one place
only. The library is [Kavita](https://www.kavitareader.com), which nobody has
to sign in to.

**Files on a NAS.** Your files can stay on another machine of your home that
has the disks, also one that is too old or too small for Docker. It needs
Linux 3.10 or later on an x86-64, ARMv7 or 64-bit ARM processor, and SSH, which
most have a switch for in their settings. Answer `nas` when `zerg` asks where
your files are to be, and it asks for:

- the address of the NAS and an account there. First it shows the key of the
  machine that answers: compare it with the one the NAS shows, so that you type
  your password to no other. The password goes to `ssh` and is kept nowhere;
- the folder for your files there, and whose they are to be;
- where this machine sees a folder of the NAS, if it does, over NFS or SMB. The
  library reads books through that, and changes nothing. Without one there is
  no library, and all else works.

It puts one program and the pages on the NAS, in a folder of its own, and
starts it. Only that program changes your files. It opens no port there: it
finds its way to this machine, which opens one for it, 4455 for UDP. Many a NAS
starts nothing by itself that was not entered in its own settings: `zerg` then
says at the end what to enter where, so that your files are there again after
the NAS was switched off.

Have your router always give this machine the same address, since the program
looks for it there. If it changed all the same, run `sudo zerg install` again.

**The copies** hold who is in the household, their devices, chat, calendars,
notes, how far each has read, every setting and key. They do not hold the
files in your folder: back those up yourself. ["Backups"](#backups) and
["Restoring"](#restoring) work as they do for a company. Put a copy of your
folder in its place first; a restored home does not start without it, unless
you make an empty one. Every device gets in as before, if the home has the
same name.

**A new version** of `zerg` comes as it does for a company (["Changing
something"](#changing-something)), but for the page for every day: your home
goes on with the one it has, since you may have had it changed. The new one
waits on the setup page, under "Apps", and "Use" gives it to every device.
You can go back there too.

**Not yet.** Pub's app for phones and the assistant cannot be added yet.

## Changing something

Run `zerg setup` again: it offers what you answered before. Or edit
`answers.yaml` and run `zerg apply`. A new version of `zerg` brings new
versions of the services: load the next release and point the link at its
`zerg`, or build that from source again, and run `zerg apply`. It takes a
backup before it starts other versions than those that ran.

An image that `answers.yaml` names stays the one that runs, whatever a new
version brings; `zerg` says so when the two differ. Whoever built from source
first and goes on with a release takes `lair` out from under `images` there.

If you do not like the result, or it does not come up,

```
zerg rollback
```

brings back the settings and the versions that ran before. It does not turn
back the data: should an older version not read what a newer one wrote,
restore the backup that was taken in between. The images of the release
before must still be on the machine: remove none until the new one has proved
itself.

To move the data to another disk, run `docker compose down` in the install's
directory, move the whole data directory as root, keeping its owners (`sudo
mv`, or `sudo cp -a`), and then answer `zerg setup` with the new place. A data
directory belongs to one install: `zerg` takes no other's, none with files in
it that are not Zerg's, and not the empty place where a disk is not connected.

`answers.yaml` holds what setup asked, and may also hold:

| Field | What it does |
|---|---|
| `entry: {bind, http_port, https_port}` | the address and ports the entry listens on; `0.0.0.0`, 80 and 443 |
| `search: true` | runs Meilisearch, for services of your own |
| `meetings: {address}` | runs LiveKit for calls and meetings; the IPv4 address people's computers reach this machine at |
| `models_at: [<address>, …]` | machines of your own network that have a language model. An administrator of the login chooses which model it asks; inside your network it may be on these machines only. Each is one address, and the login can ask whatever that machine serves. The same machines may be told when someone leaves |
| `files_gib: <number>` | the most that mail, chat and documents keep in files, in GiB. Setup takes half of what is free on the disk the first time |
| `images: {<container>: <image>}` | takes an image from elsewhere, as from a registry of your own |
| `project: <name>` | the name of the install in Docker, `zerg`; another one lets a second install stand on the machine |

## Backups

Once a day everything the install is made of is written, as one, to the
backup directory: the services' files, a dump of every database, the login's
master key, and the install's own directory with its secrets. It is encrypted
as a whole. What the login's database holds is sealed with its master key, so
the two are always from the same moment. Kept are the last 7 days, 4 weeks
and 6 months.

Not in it: measurements (dashboards are), sessions (people sign in again),
the search index, and copies of documents that are open.

- `zerg backup` takes one now.
- `zerg verify` says if the last is more than a day old, and why.
- `zerg passphrase` sets another recovery passphrase. The one before stops
  working, for the old backups too.
- When the backup disk was not connected, `zerg verify` says that the backups
  are gone. Connect it and run `zerg backup`, which finds them again.
- When it was lost for good, and an empty one is in its place,
  `zerg backup --new` begins again. Without that nothing is written: a disk
  that is only not connected must not be taken for an empty one.
- To keep them somewhere else, run `zerg setup` and answer with another
  directory. It asks for a passphrase and begins again there; the backups
  before stay where they are, and open with theirs.

Copy the backup directory elsewhere as often as you can: it can be read only
with the passphrase, or with the install's own key.

## Restoring

On a new machine, with Docker, the backup directory and `zerg`, of the same
release or a later one, in a new directory (and, if it was built from source,
with the login's image under the name it had):

```
zerg restore --from /path/to/backups
zerg setup
zerg verify
```

- `restore` asks for the recovery passphrase, and writes the install's
  directory and its data. It starts nothing, and touches nothing that is
  there: the data directory must be empty. `--list` shows which backups there
  are, and `--snapshot ID` takes another than the last. `--data-dir` puts the
  data elsewhere than it was, and `--image` takes restic from a registry of
  your own.
- `setup` offers the old answers. Change what is different here, and let it
  install. It fills the databases, starts everything, and checks it. The
  accounts, passwords and certificates are the old ones, so nobody has to do
  anything anew; people sign in again.
- Point the DNS records at the new machine, if its address is another. Do
  not let the old one come up again: both would write to the same backups.

To try a backup while the install it is from goes on, give the trial a name,
a data directory and a backup directory of its own; `setup` then asks for
free ports:

```
zerg restore --from /path/to/backups --dir trial --project zerg-trial \
  --data-dir /srv/zerg-trial --backup-dir /srv/zerg-trial-backup
cd trial && zerg setup
```

To be rid of the trial, `docker compose down` in its directory, and remove
the three directories.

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
| `state.json`, `history/` | what `zerg` must remember, and what `zerg rollback` goes back to |
| `facts.json`, `plan.yaml` | what `zerg setup` found, and its plan |

`zerg` ends with 0 when it is done, 1 when something failed or a check does
not pass, 2 when the command line is wrong, and 4 when something on the
machine or in the answers stands in the way and nothing was changed. For a
script, `zerg apply --recovery-passphrase-file FILE` asks nothing.

## Planning away from the machine

- `zerg preflight --out facts.json` reads the machine: system, processors,
  memory, disks, GPUs, ports in use, Docker, DNS, proxies, time, and on
  Windows the edition, Hyper-V and WSL. It changes nothing, and connects
  nowhere unless given `--egress host:port`.
- `zerg plan --facts facts.json --answers answers.yaml` says what an install
  would change and what stands in its way. The same facts and answers always
  give the same plan with the same `zerg`, byte for byte, so it can be
  reviewed elsewhere.
- `zerg render --answers answers.yaml --out DIR` writes the files the
  services would run from, and runs nothing.

These work on Windows too, except `render`. The rest runs inside the Linux
the services run in: there, secrets are kept from others by file permissions
that Windows does not have.

## The login's image

A release has it, and its `stack.yaml` names it like every other. In the
source it has no name: `setup` asks for one, and `answers.yaml` keeps it
(`images: {lair: …}`), with an exact version. To build it from Lair's own
sources, in the directory with their `Cargo.toml`:

1. Build the program, with a current Rust and a C compiler, on Debian 13 or a
   system no newer: the C library it is linked to must be in the image too.

   ```
   cargo build --release --locked
   ```

2. Build the sign-in pages, with Flutter, as `app/README.md` there says. They
   are then in `app/build/web`.

3. Put this beside `Cargo.toml` as `Dockerfile`:

   ```
   FROM debian:trixie-slim
   RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgcc-s1 wget \
    && rm -rf /var/lib/apt/lists/*
   COPY target/release/lair /usr/local/bin/lair
   COPY app/build/web /opt/lair/app
   COPY services /opt/lair/services
   ```

4. Build the image, with the version you built, and answer `setup` with that
   name:

   ```
   docker build --tag lair:1.0 .
   ```

   For another machine, push it to a registry of yours under a name there, or
   carry it over with `docker save` and `docker load`.

However it is built, it must hold:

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
- A home that is only used at home has a certificate authority of its own,
  as a company has. Some phones say at every start that the network may be
  watched, because someone added one.
- People reach meetings at one IPv4 address: either from inside your network
  or from outside it, unless your router leads the outside one back in.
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
