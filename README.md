<a name="top"></a>
<div align="center">
  <h1>RediOS</h1>
  <h3>Run Gentoo, Arch and Debian apps on one Wayland desktop.</h3>
  <a href="https://redios.org/"><img src="https://img.shields.io/badge/Explore_RediOS-ED233E?style=for-the-badge&amp;logo=linux&amp;logoColor=white" alt="Explore RediOS" /></a>
  <a href="https://rediwm.redios.org/"><img src="https://img.shields.io/badge/Desktop_demo-303640?style=for-the-badge" alt="RediWM desktop demo" /></a>
  <a href="https://github.com/oxydizer/rediwm"><img src="https://img.shields.io/badge/RediWM_source-303640?style=for-the-badge&amp;logo=github&amp;logoColor=white" alt="RediWM source code" /></a>
  <br /><br />
  <img src="https://img.shields.io/badge/CPU-x86--64--v3-ED233E?style=flat-square&amp;labelColor=0B0E12" alt="CPU x86-64-v3" />
  <img src="https://img.shields.io/badge/Boot-UEFI-303640?style=flat-square&amp;labelColor=0B0E12" alt="UEFI boot" />
  <img src="https://img.shields.io/badge/Init-Redinit-ED233E?style=flat-square&amp;labelColor=0B0E12" alt="Redinit" />
  <img src="https://img.shields.io/badge/Storage-ZFS-303640?style=flat-square&amp;labelColor=0B0E12" alt="ZFS storage" />
  <a href="#license"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-303640?style=flat-square&amp;labelColor=0B0E12" alt="MIT or Apache 2.0" /></a>
  <br /><br />
  <a href="#desktop"><b>Desktop</b></a> &nbsp;·&nbsp;
  <a href="#installation"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#applications"><b>Applications</b></a> &nbsp;·&nbsp;
  <a href="#rediman"><b>Rediman</b></a> &nbsp;·&nbsp;
  <a href="#system-updates"><b>Updates</b></a> &nbsp;·&nbsp;
  <a href="#essential-commands"><b>Commands</b></a> &nbsp;·&nbsp;
  <a href="#rediman-vs-emerge"><b>Benchmarks</b></a>
</div>

<!-- Screenshot: RediOS desktop at full width. -->

**RediOS** is a Gentoo-based Linux distribution for desktop PCs and laptops. Try it from a live USB, then use the graphical installer to install a prebuilt system. You can install Gentoo apps from Control Panel or with a command as short as `sudo rediman install firefox`.

| Component | Language | Purpose | Lines of code |
|:----------|:---------|:--------|--------------:|
| **Redinit** | Zig, C | Init system and service manager | 22,477 |
| **RediWM** | Zig, C | Wayland compositor, desktop shell and native applications | 451,473 |
| **Rediman** | Rust | Binary package management | 17,883 |
| **Graphical installer** | QML, C++, Rust | Installation, partitioning and system configuration | 8,783 |
| **CLI installer** | Rust | Command-line installation, partitioning and system configuration | 25,330 |
| **Control Panel** | Zig | Graphical system and package management | 2,163 |
| **Update system** | Rust | Transactional ZFS updates and automatic rollback | 7,748 |
| **OS tooling** | Shell, Python | Image building, kernel and driver packaging, and runtime system helpers | — |

## System design

- **Gentoo foundation** — prebuilt binary packages with Portage and emerge available for customisation.
- **Transactional updates** — boot into a new system image, confirm it or automatically roll back.
- **Multi-distribution applications** — run Gentoo, Arch, AUR and Debian applications on the same desktop.
- **Independent updates** — update or roll back the operating system without reverting installed applications or personal files.
- **ZFS storage** — separate datasets for the operating system, application environments and home directories.
- **Four workspace modes** — classic floating, tiling, scrolling and zoomable canvas.

> **Project status** · This repository is the RediOS project overview. RediOS source code is coming soon. [RediWM is already open source.](https://github.com/oxydizer/rediwm)

## Desktop

[RediWM](https://rediwm.redios.org/) handles login, the desktop shell and window management. Float windows, tile them or use a scrolling layout. Press <kbd>Super</kbd> + <kbd>E</kbd> for Files or <kbd>Super</kbd> + <kbd>T</kbd> for RediTerm.

- **Built-in apps** let you browse folders, edit text, view images and read PDFs.
- **Control Panel** lets you browse Gentoo packages, review download sizes and check for updates across RediOS, Gentoo, Arch and Debian.
- **Wayland and XWayland** run native Wayland apps alongside X11 apps. PipeWire and WirePlumber handle audio and MIDI.
- **Redinit** starts system services and manages your desktop session services.

<!-- Screenshots: Files and Control Panel side by side. -->

## Installation

You'll need a **UEFI PC with an x86-64-v3 processor** and a RediOS live USB. Back up your files before changing partitions.

1. Boot the USB and check your displays, network and audio. Run `redi-graphics-diagnostics` to see which graphics driver is active.
2. Open the installer and choose your language, time zone and target disk.
3. Choose **Install alongside** if you have at least **13 GB of unallocated space**. The installer won't shrink an existing partition. **Erase entire disk deletes everything on the selected drive.**
4. Create your account, review the disk layout and install.

**LUKS2 encryption is on by default.** Your initial account password unlocks your data at boot. 

<details>
<summary><b>Hardware support and extra firmware</b></summary>

The live USB and installed system share a Linux 6.18 kernel. The image includes 32-bit and 64-bit Mesa and Vulkan support, plus drivers for Intel, AMD and NVIDIA graphics.

- **NVIDIA** uses the 580 open kernel modules with NVIDIA's proprietary graphics libraries on supported Turing and newer cards. Older cards use Nouveau, with NVK where supported.
- **Wi-Fi** adapters using ipw2100, ipw2200, b43 or b43legacy need an extra firmware step. Run `sudo redi-wifi-firmware`.
- **Xbox wireless adapters** need `sudo redi-xone-firmware` once on the installed system.
- **USB displays** have EVDI available. Some docks also require DisplayLink Manager, which is separate.

</details>

## Applications

Firefox ESR comes with the Gentoo environment. Set up Arch or Debian once to run apps from those distributions on the same desktop.

| Environment | Package tools | Storage |
| :--- | :--- | :--- |
| Gentoo | Rediman for prebuilt packages, Portage for source builds | `/apps/gentoo` |
| Arch Linux | pacman and AUR builds | `/apps/arch` |
| Debian Trixie | apt | `/apps/debian` |

To install a Gentoo app without a terminal, open **Control Panel → Applications → Browse packages**. Search by name or category, then choose **Review install** to see the builds, dependencies and download size.

**Close running Gentoo apps before installing or updating packages.**

### Rediman

Rediman is a Rust package manager for prebuilt Gentoo packages. It verifies archives, takes a ZFS snapshot and checks what changed before committing an installation.

Use a short name when it identifies one package. For example, to check a Vim installation, install it and launch the editor, run these commands in order.

```sh
sudo rediman install --check vim
sudo rediman install vim
gentoo-run -- vi
```

If a name matches more than one package, Rediman asks you to choose.

```text
Multiple packages match 'wheel':

  1. acct-group/wheel
  2. dev-python/wheel

Select a package [1-2]:
```

Enter a number or press `q` to cancel. **In scripts, use the full name** such as `dev-python/wheel`. Non-interactive runs report ambiguous matches and stop without guessing. Short names also work with `update`, `remove`, `lock`, `show` and `verify`.

<details>
<summary><b>Gentoo · Select a specific Vim build</b></summary>

You can still include the category and specify Gentoo USE flags. This example selects Vim without X or sound support. The first command checks dependencies, disk space and package hooks. If it passes, run the second command.

```sh
sudo rediman install --check 'app-editors/vim[-X,-sound]'
sudo rediman install 'app-editors/vim[-X,-sound]'
```

</details>

<details>
<summary><b>Arch Linux · Install and run htop</b></summary>

Run the bootstrap command once.

```sh
sudo arch-root bootstrap
arch-root pacman -Syu
arch-root pacman -S htop
arch-run htop
```

</details>

<details>
<summary><b>Debian · Install and run jq</b></summary>

Run the bootstrap command once.

```sh
sudo debian-root bootstrap
debian-root apt update
debian-root apt install jq
debian-run jq --version
```

</details>

## System updates

Use `redi-update` for the operating system and `rediman update` for Gentoo packages. RediOS verifies the signed system update and stages it alongside your current system.

```sh
sudo redi-update check
sudo redi-update apply
```

Alternatively, run `sudo redi-update update` to check and stage in one command. After staging, both `apply` and `update` ask before restarting in an interactive terminal.

```text
Update staged. The next reboot will start a one-time trial.
Reboot now? [y/N]
```

Press **Enter** or **N** to restart later, or **Y** to restart now. Non-interactive runs leave the update staged. Add `--reboot` to either staging command to restart automatically after staging.

> **The trial lasts five minutes by default.** The timer starts after startup checks pass, even if nobody logs in. Choose **Keep Update** to keep the new system. Choosing **Roll Back** or letting the timer expire immediately restarts the PC into the previous version.

<!-- Screenshot: Keep Update / Roll Back prompt. -->

## Essential commands

Run these commands from an installed RediOS system.

### Gentoo packages

| Task | Command |
| :--- | :--- |
| List installed packages and versions | `rediman list` |
| Check available upgrades | `rediman outdated` |
| Preview changes and verify downloads | `rediman update --dry-run` |
| Show package details | `rediman show firefox` |
| Install Firefox | `sudo rediman install firefox` |
| Update Firefox | `sudo rediman update firefox` |
| Remove Firefox | `sudo rediman remove firefox` |
| Update the Gentoo world set | `sudo rediman update` |
| Check Firefox's installed files | `rediman verify firefox` |
| Check all installed files | `rediman verify` |

Existing scripts can keep using `rediman inventory` for `list`, `rediman list-updates` for `outdated` and `rediman update --pretend` for `update --dry-run`. Fully qualified names such as `www-client/firefox` still work.

### System and services

| Task | Command |
| :--- | :--- |
| Check the current release and pending boot | `sudo redi-update status` |
| Keep the running trial | `sudo redi-update confirm` |
| Review configuration conflicts | `sudo redi-update conflicts` |
| List system services | `sudo redictl list` |
| List your session services | `redictl --user list` |
| Read the last 20 login service messages | `sudo redictl logs logind -n 20` |
| Check ZFS pool health | `sudo zpool status` |
| Identify the active graphics driver | `redi-graphics-diagnostics` |

## Rediman vs emerge

Across four binary package workloads, Rediman took **52–69% less time** than `emerge`, excluding downloads. The largest saving was on Vim and its five dependencies, which took **11.87 seconds less** to install.

| Package | Archives | Rediman | emerge | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| tree 2.2.1 | 1 | **1.11 s** | 3.51 s | 3.16× |
| figlet 2.2.5-r2 | 1 | **1.18 s** | 3.48 s | 2.95× |
| libevent 2.1.13 | 1 | **1.17 s** | 3.73 s | 3.19× |
| Vim 9.2.1202 | 6 | **10.82 s** | 22.69 s | 2.10× |

Speedups use the displayed times. Times are medians of three runs per installer per workload. Each run started from the same ZFS snapshot in a disposable KVM guest. Both installers used the same binary archives, resolved dependencies and ran package hooks. All 24 timed installs succeeded and archive checksums matched.

**Coverage matters.** At the time of testing, Rediman declined the tested builds of ripgrep, htop, ncdu and tmux because their installation hooks hadn't been approved for those builds. The table excludes them.

<details>
<summary><b>How RediOS builds the ISO</b></summary>

The ISO builder uses up to eight workers, depending on available RAM and CPU capacity. They verify archives, decompress packages and stage files in parallel. The builder buffers smaller packages in memory, caches archive digests between builds and resolves dependencies in one or two passes.

Rediman runs package hooks directly only after individual review and validation. During ISO builds, Portage handles packages that need other hooks. It can install independent packages concurrently while respecting the limits on source compilation.

The benchmark above measures individual package installations. It doesn't measure end-to-end ISO build time.

</details>

## License

You may use original RediOS code and documentation in this repository under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.

Third-party software distributed with RediOS retains its own licenses.

---

<p align="center">
  <a href="https://redios.org/#commands"><b>Search the command reference ↗</b></a>
  &nbsp;·&nbsp; <a href="https://github.com/oxydizer/rediwm">RediWM on GitHub</a>
  &nbsp;·&nbsp; <a href="#top">Back to top ↑</a>
</p>
