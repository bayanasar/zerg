# pub's image

A home runs one image of ours beside those of others: it holds the gateway,
the household's log, setup, the program beside the files, the library's
bridge to Kavita, the follower, what answers for the home's names, and the two
pages. A release of `zerg` brings it. With a `zerg` built from source, you
build it once yourself.

You need Docker with Buildx, 6 GiB of memory, 20 GiB free and a way to the
Internet. It takes most of an hour. From the root of this repository:

```
docker build -f images/pub/Dockerfile -t zerg/pub:source .
```

`zerg install home` then asks for the image: `zerg/pub:source`.

Everything comes from public repositories, each at the version that the
`Dockerfile` names:

| What | From |
|---|---|
| `kuri-link-gateway` | `kuriyen/kuri-link` |
| `kuri-dot` | `kuriyen/kuri-dot` |
| `kuri-pub-setup`, `kuri-pub-files`, `kuri-pub-library`, `kuri-pub-follow` | `kuriyen/kuri-pub` |
| the page for every day and the setup page | `kuriyen/kuri-app` |
| `zerg-names` | `names/` here |

The programs are static, for musl, on Alpine Linux with SQLite's own shell.
`kuri-pub-files` is in the image three times more, in `/file-server/`, for
file servers with an x86-64, an ARMv7 or a 64-bit ARM processor.
Nothing in the image runs as root: an install says which user each container
is.

**A tree of yours in the place of one of these.** Each source is a stage, so
that a directory can stand in for it:

```
docker build -f images/pub/Dockerfile --build-context kuri-pub=../kuri-pub -t zerg/pub:mine .
```

`pages-out` is the stage of the two pages once they are built, as `app/` and
`setup/`: with that one given, no Flutter is fetched. `--build-arg JOBS=2`
compiles two things at once, for a machine with less memory.

**What the page is called.** The page for every day is put into the home's
own depot under its version and the start of a digest of it and its source,
so that no name ever stands for two pages. Its source goes with it, which is
what "Ask for a change" starts from.
