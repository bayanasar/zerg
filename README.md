# zerg
edge/cloud computation platform infrastructure.

## The open edition

This repository is Zerg's open edition: what a small team needs to bring up
its own services on one Linux machine, or on Windows through a Linux it runs
there. Larger installations take the paid edition, shipped separately.

What is here now:

- `installer/`: the `zerg` command. This first version does the first two
  steps of an install, and changes nothing on the machine:
  - `zerg preflight` reads the machine: system, processors, memory, disks,
    GPUs, ports in use, the container engine, DNS, proxies, time sync, and on
    Windows the edition, Hyper-V and WSL. It writes the facts as JSON.
  - `zerg plan --facts facts.json --answers answers.yaml` says what an
    install would change, and what stands in its way. The same facts and
    answers always give the same plan, byte for byte, so it can be reviewed
    away from the machine.
  - `zerg setup` asks the questions, then writes `answers.yaml`, `facts.json`
    and `plan.yaml`. Its answers file is the one `plan --answers` reads.
  - `apply`, `verify` and `rollback` come in later versions.

## Build

```
cargo test
cargo run -- preflight --out facts.json
cargo run -- plan --facts facts.json --answers installer/answers.example.yaml
```

The toolchain is pinned in `rust-toolchain.toml`.

## Licence

BSD 3-Clause; see `LICENSE`.
