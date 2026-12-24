# Third-party software

The installer itself is BSD 3-Clause. The services it brings up are other
projects' work, run from their own images, named in `stack/base.yaml`.
None of them is modified. Passing their images on, as an offline install
does, is distributing them, and each licence says what that asks.

The login is the exception: Lair is Zerg's own, it is not open source, and
nothing here gives a right to pass its image on. It is a program of its own,
which the others speak to over the network.

| Service | Component | Image | Licence |
|---|---|---|---|
| entry | Caddy | `docker.io/library/caddy` | Apache-2.0 |
| entry | step-ca | `docker.io/smallstep/step-ca` | Apache-2.0 |
| entry | oauth2-proxy | `quay.io/oauth2-proxy/oauth2-proxy` (`-alpine` build) | MIT |
| login | Lair | not public: in a release, or named by the answers | Zerg's own, not open source |
| database | PostgreSQL | `docker.io/library/postgres` | PostgreSQL |
| cache | Valkey | `docker.io/valkey/valkey` | BSD-3-Clause |
| objects | RustFS | `docker.io/rustfs/rustfs` | Apache-2.0 |
| wiki | BookStack | `lscr.io/linuxserver/bookstack` | MIT; the image's scripts GPL-3.0 |
| wiki | MariaDB | `docker.io/library/mariadb` | GPL-2.0 |
| office | ONLYOFFICE Docs, community edition | `docker.io/onlyoffice/documentserver` | AGPL-3.0, with additional terms |
| meetings | LiveKit server | `docker.io/livekit/livekit-server` | Apache-2.0 |
| gateway | Higress | `higress-registry.cn-hangzhou.cr.aliyuncs.com/higress/all-in-one` | Apache-2.0 |
| search | Meilisearch, community edition | `docker.io/getmeili/meilisearch` | MIT (LMDB: OpenLDAP) |
| metrics | VictoriaMetrics, single-node, open source | `docker.io/victoriametrics/victoria-metrics` | Apache-2.0 |
| metrics | Grafana OSS | `docker.io/grafana/grafana` | AGPL-3.0 (some packages Apache-2.0) |
| backup | restic | `docker.io/restic/restic` | BSD-2-Clause |

A home (`stack/home.yaml`) runs Caddy, step-ca and restic as above, Kavita,
and one image built here (`images/pub/`):

| Service | Component | From | Licence |
|---|---|---|---|
| library | Kavita | `docker.io/jvmilazz0/kavita` | GPL-3.0 |
| home, household, files, library, page | Kuri Link's gateway, kuri-dot, kuri-pub, the Kuri app | `github.com/kuriyen` | MIT or Apache-2.0 |
| backup | SQLite's shell | Alpine Linux's `sqlite` | public domain (`blessing`) |
| all of these but Kavita | Alpine Linux's base | `docker.io/library/alpine` | several, BusyBox's GPL-2.0 among them |

What each asks when its image is passed on:

- **Apache-2.0, MIT, BSD, PostgreSQL**: keep the licence and copyright
  notices, which are in the images. The Apache-2.0 projects' names are
  their owners' trademarks; "Caddy" is a registered trademark, so it is
  not used to name anything of ours. oauth2-proxy's LICENSE file holds the
  MIT licence text without a copyright line; credit goes to the
  oauth2-proxy authors.
- **AGPL-3.0 (ONLYOFFICE Docs, Grafana), GPL-2.0 (MariaDB, BusyBox),
  GPL-3.0 (Kavita, LinuxServer.io's scripts in the BookStack image)**: every release that
  carries these images also carries, or says where to get, the matching
  source of the exact versions it ships. Offline bundles carry the source
  archives themselves. Neither ONLYOFFICE's nor Grafana's licence grants
  their trademarks.
- **Kavita** is a program of its own, which the library's bridge asks over
  the network. Nothing of it is linked into, or copied into, anything of ours.
- **ONLYOFFICE Docs**: 10.0 or later only. Before 10.0 the community
  edition stops at 20 open documents; 10.0 removed that limit.
- **Meilisearch**: the community edition only. The project also publishes
  an enterprise edition (`getmeili/meilisearch-enterprise`, BUSL-1.1) that
  needs a commercial licence in production; the installer refuses any
  image or tag with "enterprise" in its name.
- **VictoriaMetrics**: the open-source build only; the same repository
  holds `-enterprise` tags, which are refused the same way.
- **BookStack** publishes no image of its own; its documentation lists
  LinuxServer.io's, which is used here.
- **Higress** publishes its images on its own registry, on Alibaba Cloud;
  it has mirrors for North America and South-East Asia under the same path.

## In the `zerg` command

It is built from Rust libraries, named at their exact versions in
`Cargo.lock`. Each is under a permissive licence, or offers one: MIT,
Apache-2.0, ISC, BSD-3-Clause, Unicode-3.0, or CDLA-Permissive-2.0 for the
list of public certificate authorities. Passing the built program on
asks that their licence texts and copyright notices go with it.
