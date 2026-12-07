# yonik on Linux

[Русский](linux-ru.md) · [Project home](../../README.md)

## System connection

yonik connects only through the system TUN: all system traffic goes through the
installed helper's tunnel. The local SOCKS5 proxy mode is gone. Network changes
require access to the system D-Bus and polkit authorization. The connection
engine is Xray; the helper loads engines from a trusted system registry. The matrix lists the tested
distribution versions, service managers and graphical sessions.
[Tested configurations](../superpowers/plans/2026-11-18-linux-tun-dns-portability.md#матрица-проверенных-конфигураций)

Settings no longer offer a mode, engine, local proxy address, HTTPS check or
Fake DNS fields. Values saved by an earlier version do not affect connections.
When connecting is not possible, the home screen names the specific reason and
offers a way to fix it. Servers that only worked through the local proxy
(legacy REALITY with ALPN h2) are not supported by the system connection. The
error text shows why the helper refused; see `journalctl -b -u yonik-helper`
for details. **Settings → Connection** shows the helper state and unlocks the
network.

The build and installation commands below cover base revision
`48ce74304a3fb7263ccc7e2c06d96394113a687d` on Arch/CachyOS x86-64. Full P25 acceptance still covers open work on licensing,
runtime composition and performance.

## Build and verify provenance

Use the official [repository](https://github.com/MYRSGRAL/yonik), verify the chosen
commit and Cargo.lock, and run commands from the checkout root. Requirements:
Rust >=1.85 (edition 2024), Qt6 Base/Declarative with Quick, Controls, Widgets,
Network, DBus and QML development tools, a C++ toolchain, SQLite and a compatible
linker (lld/gold/mold). Wayland needs Qt Wayland. Storage requires an existing
configured desktop Secret Service. These commands do not install dependencies.

```sh
git rev-parse HEAD
python tools/install_desktop.py --help
```

On the project workstation use its build slot. Create the directory once and
hold a lock on its root whenever using it:

```sh
yonik_build=/var/tmp/codex-myrs/transient/yonik-user-guide
mkdir -p "$yonik_build"
/home/myrs/projects/yonik/local/orchestration/with-rust-slot flock -s "$yonik_build" env CARGO_TARGET_DIR="$yonik_build/target" CARGO_BUILD_JOBS=1 cargo build --locked --release -p yonik-desktop --features gui
```

Another machine may lack this orchestration wrapper: use equivalent local build
concurrency control, retaining flock, an external target and jobs=1. Before
cleanup copy the binary to a permanent directory you own and record source SHA,
toolchain and binary SHA-256. Once all processes using the build have finished,
run `cargo clean` with the same lock and `CARGO_TARGET_DIR`. Leave other temporary
directories alone.

Engines are neither bundled nor downloaded by the build. The GUI neither starts
nor verifies engines: connections use only the engine from the helper's trusted
system registry `/usr/lib/yonik/engines` ([registry format](../specs/helper-trusted-registry.md)).
A separate trusted supplier creates the registry (see the package installation
section): the directory and `registry.json` are owned by root and not writable by
users, and each engine version matches the one yonik expects. Connections need
Xray; sing-box is optional in the registry. The helper checks SHA-256 against
`registry.json` and runs version-check and config-check before starting. If
the registry is missing or fails verification, the helper refuses to connect;
see `journalctl -b -u yonik-helper` for details.

Official binaries verified by the project:

| File in `/usr/lib/yonik/engines` | Version | SHA-256 |
| --- | --- | --- |
| `xray` | 26.10.31 | `cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1` |
| `sing-box` | 1.14.4 | `1264361b5f8868c8768f7555d3e77e20118bf503c41ac08bb290a0d99056aa3a` |

Verify provenance and upstream checksums through the official supplier channel,
then the local SHA-256. The cleanbuild78 archive from eec7 sources is historical
evidence, not proof of the latest binary.

## Launch and menu entry

Replace this absolute path with your permanent path:

```sh
/permanent/path/yonik-desktop
python tools/install_desktop.py --binary /permanent/path/yonik-desktop
```

The `--engine-dir` flag is obsolete: the GUI accepts it for menu entries created
by earlier versions and ignores it. The installer only creates a user menu entry
and icon; it does not copy binaries, engines or install the system helper. Run the GUI as your regular user. Default
data location is `$XDG_DATA_HOME/tofu` or `~/.local/share/tofu`;
`--data-dir /absolute/private/path` chooses another directory. The legacy `tofu`
name and Secret Service identity preserve access to encrypted data. If the key
is missing, locked or unavailable, stop and restore access to the original Secret
Service. Do not delete the database/key or create a replacement for an existing
database. There is no plaintext fallback. Keep subscription URLs and credentials
out of argv, logs, screenshots and bug reports.

## Subscription, import and connection

1. Open the server card → **Servers → Add** and paste the subscription URL.
   Adding starts the download. **Advanced → Local source** allows HTTP/local
   addresses only for trusted sources. **Device ID** is off by default; enabling
   sends a random stable ID for that subscription, not a hardware ID. Device-limit
   errors never generate a new ID.
2. Recognized profiles are saved right away, without a confirmation window. The
   status line shows **Added N** or **Added N, skipped M**; unrecognized records
   are skipped. If nothing is recognized, an error is shown and nothing is saved.
   Add only trusted sources. Source JSON routes/DNS/inbounds do not become your
   network settings.
3. Select a server, return home and press the central button. Import support for a
   protocol does not imply engine support for every parameter: incompatibility
   fails explicitly instead of silently weakening TLS.
4. The system helper performs the connection and brings up a system-wide TUN.
   **Settings → Connection** shows the helper state and unlocks the network.
5. Select the subscription in **Servers** to refresh or cancel its current download.
   **More** offers rename/delete with confirmation. Errors, cancellation and
   discarded imports preserve the last approved snapshot. Deleting a subscription
   removes its servers from this device.

The add dialog also accepts local text or a file up to 8 MiB; manual entry is
available. The first local save requires an encrypted backup: create it in the
import window beforehand, or use **Create backup…** next to the save error, after
which saving is retried automatically. Local sources do not download or refresh from the network.
For offline analysis of a subscription body (URI/Base64/supported JSON), use stdin,
keeping the original file private and outside git:

```sh
/home/myrs/projects/yonik/local/orchestration/with-rust-slot flock -s "$yonik_build" env CARGO_TARGET_DIR="$yonik_build/target" CARGO_BUILD_JOBS=1 cargo run --quiet --locked -p yonik-import < /private/path/subscription.txt
```

This produces an analysis report, not a GUI import or activation. Exit 0 includes
reports with rejected records. Limits: 8 MiB input, 32 MiB decoded, 20,000 URIs,
64 KiB per URI, JSON depth 64. See [import limits](../validation/2026-11-09-subscription-import.md).
These paths do not fully satisfy FR-06/07.

Subscriptions and routing lists are downloaded directly (Direct); while
connected, the application's traffic goes through the tunnel. A source saved by
an earlier version with the "through proxy" route updates only while connected;
otherwise the error says "This source updates only through the VPN. Connect
first." While connected, such a request follows your routing rules: Russian
sites and the local network directly, other-VPN exclusions and application
rules can still send it directly, bypassing the proxy. The DNS setting for updates through the proxy is gone.
Subscriptions refresh automatically every 24 hours, including in the
background while the window is hidden; there is no interval or background
switch. Scheduled refresh requires confirmed power and network conditions: on a
metered or unknown network and in power saving mode it is deferred (fail
closed). You can refresh a subscription manually at any time.

## Status, settings and exit

After connecting, the app checks on its own whether websites open through the
tunnel: while the check runs, the status is "Checking connection…", then
"Connected". If the server connected but traffic does not pass through it, the
status is "Connected, but websites do not open": choose another server. The
check repeats on its own (every 30 seconds while websites do not open, and when
the network changes), and the window and the tray icon always show the same
status. The check is a short HTTPS request through the tunnel to
`www.gstatic.com` and `cp.cloudflare.com`; it does not run without a
connection. "Rules verified" means the helper holds its rules without a running
tunnel; internet access is not checked in this state. TCP in
**Diagnostics** measures the server endpoint, not VPN speed.

Language, login startup and the autoconnect target persist in preferences.
Preserve the original preferences file on read/write errors and resolve
permissions/access instead of deleting it. This version switches preferences to
format 4 on the first file write: a settings change or the first successful
connection (it remembers the autoconnect target even when autoconnect is off).
The previous version cannot read such a file and starts with default settings
without changing it.

**Routing.** The “Routing: …” line on the main screen shows the mode and opens the
section. **Rule-based** sends Russian sites and services direct (built-in list),
everything else through the VPN, and applies your custom rules. **Everything
through VPN** sends all internet traffic through the server; your rules and the
Russian list are kept but do not apply until you switch back to Rule-based.
**Local network direct** (router, printers, NAS) and **Other VPN networks
direct** (WireGuard or OpenVPN started before connecting) apply in both modes;
DNS queries to local devices still go through the VPN. A new installation starts
with Rule-based and all three exceptions on. After an upgrade from the previous
version, if you never changed routing, the previous behaviour stays: Everything
through VPN with the local network direct, without the Russian list or other VPN
networks. Custom rules, “Other traffic”, a
custom Russian list and the route check live in the collapsed **Custom rules**
block. Per-application rules can’t be combined with the local network and other
VPN exceptions yet: turn one of them off. Changes apply when connecting; while a
session runs and the changes affect routing, the section offers **Reconnect to
apply**. The network stays blocked while reconnecting, so traffic does not
bypass the VPN; if the new connection fails, it stays blocked until you
connect again, **Unblock network** or **Disconnect**. If the new settings would
prevent connecting (for example, an application rule together with the
exceptions), the section names the reason and the current connection keeps
running. A full Xray profile sets its own routing.

Do not roll back to the previous version after installing this one: if you
changed the mode, the Russian sites switch or the exceptions, the previous
version cannot read the routing draft. It then cannot connect to subscription
servers or change routing until you reinstall this version.

The routing draft supports destination `tcp`/`udp` and ports 1–65535
(for example `443,8000-8080`, up to 16 ranges per rule). These are destination
conditions. Enabled transport conditions
currently block Connect as unsupported; saving them does not enforce them on
traffic. The first transport-draft save requires a verified current encrypted backup and upgrades
the database to format5; older readers refuse it. Keep a matching backup before
using an older binary.

In **Settings → Startup**, start at login and autoconnect are separate
switches, both off by default. Saving does not connect. Autoconnect connects to
the server you last connected to successfully: the app remembers it on its own,
nothing needs confirming. A subscription refresh that keeps this server does not
reset it. If the server disappears from the subscription, autoconnect does not
pick another one: the main screen shows the reason, and your next manual
connection becomes the new target. A target saved by an earlier version for the
local proxy is not carried over: connect manually once. An unavailable key
blocks the startup attempt; the keyring is not unlocked automatically. Stop cancels a pending attempt.
Login startup manages only the user XDG `autostart/yonik.desktop` entry and uses
`/usr/bin/yonik-desktop --start-hidden`; the menu-entry installer does not place a
binary there. Normal launches stay visible; hidden launch requires a registered
tray, otherwise the window appears.

Closing the window with a working tray can hide it and leave the session running.
Choose **Quit and Disconnect** in the tray or at the end of **Settings** for full
exit and wait for shutdown. Without a tray (for example, GNOME without the
AppIndicator extension), closing the window performs **Quit and Disconnect**. If
the tray disappears temporarily (for example, while the shell restarts), closing
the window neither hides it nor disconnects the VPN: quit from **Settings**. Relaunching with
the same data-dir restores the existing instance. If the outcome of Stop is
unknown, repeat Stop if offered and retain a sanitized error description.

**Disconnect** (in the window and the tray) and **Quit and Disconnect** stop the
tunnel and remove the network block: afterwards the internet works as without the
VPN. If the connection drops on its own (the engine crashed, the network changed,
the helper restarted, the computer slept), the network stays blocked so that
traffic does not bypass the VPN. The main screen then shows "Network blocked"
with the reason: press **Connect** or **Unblock network** (the same action is in
**Settings → Connection** and in the tray **Disconnect** item). Switching the
server or routing while connecting cancels the connection the same way as
**Disconnect**. If the block cannot be removed on quit, or the helper does not
confirm the stop, the application stays open and shows its window with the
reason; quitting again closes it without disconnecting and leaves the network
blocked: on the
next launch the application shows "Network blocked" right away, remove the
block there. Do not flush network state manually.

Diagnostics offers a sanitized export and bounded rotating disk logs. Check
the exported contents before sharing; software checks do not establish physical
power-loss durability.

## Package install, update, rollback and removal

The Arch recipe pins its own source revision and builds the GUI, helper and
worker. Engines are supplied separately. Build in a disposable VM without
`makepkg -i/-s` and validate the archive before installation.
[Arch package recipe](../../packaging/arch/README.md)

```sh
python tools/check_arch_package.py /absolute/path/yonik.pkg.tar.zst
```

The validator checks allowlist/permissions/metadata/ELF magic, not binary authenticity
or functionality. Verify provenance separately. The clean-VM install/update/rollback
matrix remains incomplete; this is not an accepted host installer. For your own
verified package, normal package-manager actions in the VM are
`sudo pacman -U /absolute/path/yonik.pkg.tar.zst` and `sudo pacman -R yonik`.
These mutate the system and were not executed here. The package has no automatic startup hooks; login startup is an explicit GUI option,
but an explicit client request can activate the D-Bus service. Do not run the
helper manually or create an engine registry through workaround commands. The
system registry requires a separate trusted supplier; a user engine directory
does not authorize helper engines. Avoid `curl | sh`, broad sudo workarounds, flushing
nftables/routes or changing the keyring to bypass errors.

Before update/removal, stop the session and Quit. Retain the previous verified
binary/package and a private consistent backup of data while the application is
closed; the original Secret Service key must remain accessible. For user-launcher
rollback, restore the previous binary and rerun menu installation with its path.
For packages, use `pacman -U` with the previous verified archive in the VM. Old
binaries may not support a newer database schema: never open the only data copy
with an older version. Restore a matching backup separately without replacing
the key.

To remove the user launcher, remove only its created
`applications/cloud.highpriority.yonik.local.desktop` and
`icons/hicolor/scalable/apps/cloud.highpriority.yonik.local.svg` under XDG data home,
after checking ownership and the entry's managed marker. Preserve unrelated files.
You may separately remove your own binary. Preserve databases, user data and keys.
Package removal does not promise active-network cleanup; do not manually delete
`/run`, other resources or keyring data.
[Guide validation](../validation/2026-11-11-linux-user-guides.md).
