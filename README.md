<a name="top"></a>
<div align="center">
  <h1>RediOS</h1>
  <h3>Gentoo Linux with RediWM</h3>
  <p>Run Gentoo, Arch and Debian apps on one Wayland desktop.</p>
  <a href="https://redios.org/"><img src="https://img.shields.io/badge/Explore_RediOS-ED233E?style=for-the-badge&amp;logo=linux&amp;logoColor=white" alt="Explore RediOS" /></a>
  <a href="https://rediwm.redios.org/"><img src="https://img.shields.io/badge/Desktop_demo-303640?style=for-the-badge" alt="RediWM desktop demo" /></a>
  <a href="https://github.com/oxydizer/rediwm"><img src="https://img.shields.io/badge/RediWM_source-303640?style=for-the-badge&amp;logo=github&amp;logoColor=white" alt="RediWM source code" /></a>
  <br /><br />
  <img src="https://img.shields.io/badge/CPU-x86--64--v3-ED233E?style=flat-square&amp;labelColor=0B0E12" alt="CPU: x86-64-v3" />
  <img src="https://img.shields.io/badge/Boot-UEFI-303640?style=flat-square&amp;labelColor=0B0E12" alt="Boot: UEFI" />
  <img src="https://img.shields.io/badge/Init-Redinit-ED233E?style=flat-square&amp;labelColor=0B0E12" alt="Init: Redinit" />
  <img src="https://img.shields.io/badge/Storage-ZFS-303640?style=flat-square&amp;labelColor=0B0E12" alt="Storage: ZFS" />
  <a href="#license"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-303640?style=flat-square&amp;labelColor=0B0E12" alt="MIT or Apache 2.0" /></a>
  <br /><br />
  <a href="#desktop"><b>Desktop</b></a> &nbsp;·&nbsp;
  <a href="#installation"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#applications"><b>Applications</b></a> &nbsp;·&nbsp;
  <a href="#rediman-vs-emerge"><b>Benchmarks</b></a> &nbsp;·&nbsp;
  <a href="#system-updates"><b>Updates</b></a> &nbsp;·&nbsp;
  <a href="#essential-commands"><b>Commands</b></a>
</div>

<!-- Screenshot: paste a full-width RediOS desktop image here. -->

**RediOS** is a Gentoo-based Linux distribution for desktop PCs and laptops. Boot the live USB, try the desktop and install a prebuilt system with the graphical installer.

System updates get their own ZFS dataset. Boot the new version once, try your usual apps and decide whether to keep it. Your home directory and installed apps stay in place if you roll back.

> **Project status** · This repository is the RediOS project overview. Source code is coming soon. [RediWM is already open source.](https://github.com/oxydizer/rediwm)

## Desktop

[RediWM](https://rediwm.redios.org/) handles the login screen, desktop shell and window management. Float windows, tile them or use a scrolling layout. Open Files with <kbd>Super</kbd> + <kbd>E</kbd> and RediTerm with <kbd>Super</kbd> + <kbd>T</kbd>.

**Files and documents** - Browse folders, edit text, view images and read PDFs with RediWM's native apps.

**Control Panel** - Browse Gentoo packages, check all four update sources and review download sizes.

**Graphics and audio** - Wayland and XWayland run side by side. PipeWire and WirePlumber handle audio devices and streams.

**Redinit starts** the system and user services. 



<!-- Screenshots: add Files and Control Panel side by side here. -->

## Installation

You'll need a **UEFI PC with an x86-64-v3 CPU** and a RediOS live USB. Back up your files before changing disk layouts.

1. Boot the USB. Check your displays, network and audio in the live session.
2. Open the installer and choose your language, time zone and target disk.
3. Choose **Install alongside** to use at least **13 Gb of unallocated space**. The installer won't shrink an existing partition. **Erase entire disk** deletes everything on the selected drive.
4. Create your account, review the disk layout and install.

**ZFS encryption is on by default.** Your initial account password unlocks your data at boot. Changing your login password later leaves the ZFS passphrase unchanged.

## Applications

Firefox ESR comes with the Gentoo environment. Need an app from Arch or Debian? Set up either environment once, then launch its apps from the same desktop.

| Environment | Package tools | Storage |
| :--- | :--- | :--- |
| Gentoo | Rediman for prebuilt packages, Portage for source builds | `/apps/gentoo` |
| Arch Linux | pacman and AUR builds | `/apps/arch` |
| Debian Trixie | apt | `/apps/debian` |

In **Control Panel → Applications → Browse packages**, search by name or category. Choose **Review install** to see the selected builds, dependencies and download size. Close running Gentoo apps before installing or updating packages.

<details>
<summary><b>Arch Linux · Install and run htop</b></summary>

Run the first command once to set up Arch.

```sh
sudo arch-root bootstrap
arch-root pacman -Syu
arch-root pacman -S htop
arch-run htop
```

</details>

<details>
<summary><b>Debian · Install and run jq</b></summary>

Run the first command once to set up Debian.

```sh
sudo debian-root bootstrap
debian-root apt update
debian-root apt install jq
debian-run jq --version
```

</details>

## Rediman vs emerge

Rediman installs prebuilt Gentoo packages in `/apps/gentoo`. It verifies the archives, takes a ZFS snapshot and checks what changed before committing the install.

In 24 binary installs, Rediman took **52–69% less time** than `emerge` across the four workloads. The biggest time saving was Vim, where installing six packages took about **12 seconds less**.

| Package | Archives | Rediman | emerge | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| tree 2.2.1 | 1 | **1.11 s** | 3.51 s | 3.16× |
| figlet 2.2.5-r2 | 1 | **1.18 s** | 3.48 s | 2.95× |
| libevent 2.1.13 | 1 | **1.17 s** | 3.73 s | 3.18× |
| Vim 9.2.1202 | 6 | **10.82 s** | 22.69 s | 2.10× |

<sub>Median elapsed time across three runs per installer, excluding downloads</sub>

**Package coverage** is still the main limitation. Rediman declined the tested builds of ripgrep, htop, ncdu and tmux because their install hooks lacked approval for those exact builds. These packages are outside the timed results.

Each run started from the same ZFS snapshot in a disposable KVM guest. Both installers used the same binary archives, resolved dependencies and ran package hooks.
All 24 timed installs succeeded. Archive checksums matched.
 

## System updates

RediOS verifies the signed update and stages it alongside your current system. The next restart boots the new version once.

```sh
sudo redi-update check
sudo redi-update apply
```

Or run `sudo redi-update update` to check and stage in one command. After successful staging, both `apply` and `update` show this prompt in an interactive terminal.

```text
Update staged. The next reboot will start a one-time trial.
Reboot now? [y/N]
```

- **Enter** or **N** keeps the update staged until you restart.
- **Y** restarts immediately.
- **Automation** · Non-interactive runs leave the update staged. Add `--reboot` to either command to restart automatically after staging.

After startup checks pass, choose **Keep Update** or **Roll Back**. The default timer is **five minutes**, even if nobody logs in. Rolling back or letting the timer expire restarts the PC immediately into the previous version.

<!-- Screenshot: add the Keep Update / Roll Back prompt here. -->

## Essential commands

Run these from an installed RediOS system. Use `redi-update` for the operating system and `rediman` for Gentoo apps.

### Rediman

| Task | Command |
| :--- | :--- |
| List installed packages and versions | `rediman inventory` |
| Check available upgrades | `rediman list-updates` |
| Preview changes and verify downloads | `rediman update --pretend` |
| Update Firefox | `sudo rediman update www-client/firefox` |
| Update the Gentoo world set | `sudo rediman update` |
| Check installed files | `rediman verify` |

<details>
<summary><b>Example · Install the terminal build of Vim</b></summary>

Check dependencies, disk space and package hooks first. If the check passes, install Vim and open it as your regular user.

```sh
sudo rediman install --check 'app-editors/vim[-X,-sound]'
sudo rediman install 'app-editors/vim[-X,-sound]'
gentoo-run -- vi
```

</details>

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

## License

You may use original RediOS code and documentation in this repository under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.

Third-party software distributed with RediOS retains its own licenses.

---

<p align="center">
  <a href="https://redios.org/#commands"><b>Search the command reference ↗</b></a>
  &nbsp;·&nbsp; <a href="https://github.com/oxydizer/rediwm">RediWM on GitHub</a>
  &nbsp;·&nbsp; <a href="#top">Back to top ↑</a>
</p>
