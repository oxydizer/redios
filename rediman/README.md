# Rediman

A Rust CLI for Gentoo binary packages on **Gentoo** and **RediOS**.

- **Gentoo** defaults to `/`. Portage resolves dependencies, checks signatures
  and runs hooks. Installs and updates require binaries. No ZFS required.
- **RediOS** defaults to `/apps/gentoo`. Rediman verifies GPKGs, runs approved
  hooks in a sandbox and uses ZFS snapshots for rollback.

## Get started

On x86-64 Linux with stable Rust and a C toolchain, run from this directory.

```sh
cargo test -p rediman
cargo install --path .
rediman doctor
```

On Gentoo, configure a trusted Portage binary repository first. Preview the
actual transaction before applying it with the installed binary.

```sh
rediman search libogg
rediman install --pretend media-libs/libogg
sudo ~/.cargo/bin/rediman install media-libs/libogg
rediman verify media-libs/libogg
```

## Commands

| Command | What it does |
| --- | --- |
| `doctor` | Check the root, installed database and package tools. |
| `search firefox` | Search the binary catalog by name. |
| `info firefox` · `depends firefox` | Inspect installed builds, USE flags and dependencies. |
| `owns /usr/bin/firefox` | Look up a recorded file owner. |
| `inventory` or `list` | List installed packages as JSON. |
| `catalog` · `plan-install` | Browse the index or preview a Rediman selection. |
| `lock www-client/firefox` · `fetch` · `show` | Create a verified lock, cache its archives or inspect it. |
| `install firefox` | Install a package and its dependencies. |
| `list-updates` or `outdated` | List candidate upgrades from the index. |
| `update -p` · `remove -p firefox` | Preview changes. Drop `-p` to apply. |
| `verify` | Check installed files against the package database. |
| `recover` · `default` | Recover a RediOS transaction or choose an app provider. |

On Gentoo, `--offline` transactions use Portage's local binary cache. Rediman
index previews can differ from Portage policy. Use `install -p` or `update -p`
for Portage's plan. Frozen installs and Rediman rollback require a managed
app root. An explicit `--root` selects the target and never redirects an
alternate root to the host.

Run `rediman help <command>` for options or `rediman ui-demo failure --dump`
to simulate a rollback.
