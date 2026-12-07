# yonik

<img src="crates/yonik-desktop/assets/yonik.svg" alt="yonik" width="112" height="112">

[English](README.md) · [Русский](README.ru.md)

A native, open source proxy client in development. Linux first, Android later.
The Linux client manages subscriptions and connects only through the system TUN
of an installed helper. The connection engine is Xray from the helper's trusted
system registry; application DNS is intercepted inside the tunnel, without Fake
DNS. The matrix covers Debian, Ubuntu, Fedora, Arch Linux and
Arch Linux ARM, with graphical sessions tested on GNOME Wayland and Xfce X11.
[Tested configurations](docs/superpowers/plans/2026-11-18-linux-tun-dns-portability.md#матрица-проверенных-конфигураций)

See the [Linux user guide](docs/user/linux-en.md) for build requirements, the
system engine registry, startup, data storage and limitations, and the
[current readiness and remaining work](docs/PLAN.md).

## Build

Requires Rust 1.85+, a C++ toolchain, Qt6 Base/Declarative with Quick, Controls,
Widgets, Network and DBus, SQLite and a compatible linker. Wayland requires
Qt Wayland; encrypted storage requires a configured Secret Service.
Engines are not bundled or downloaded by the build.

From the checkout root, create a separate build directory:

```sh
yonik_build=/var/tmp/codex-myrs/transient/yonik-desktop
mkdir -p "$yonik_build"
flock -s "$yonik_build" env CARGO_TARGET_DIR="$yonik_build/target" CARGO_BUILD_JOBS=1 cargo build --locked --release -p yonik-desktop --features gui
```

Copy `$yonik_build/target/release/yonik-desktop` to a permanent directory before
cleaning the build. Run the application or install a user menu entry:

```sh
/permanent/path/yonik-desktop
python3 tools/install_desktop.py --binary /permanent/path/yonik-desktop
```

Do not run the GUI as root. The menu installer does not install the system helper
or copy engines. The helper takes engines from the system registry; the user
guide lists their versions and SHA-256.

## Development and checks

The workspace contains the domain model, session controller, subscription importer,
configuration compiler, Linux host/helper/worker and desktop. Diagnostic tools live
in `tools/`; tests live in `crates/`, `tests/` and `tools/tests/`. See
[CI](.github/workflows/check.yml) for Qt, engine and namespace test requirements.

```sh
flock -s "$yonik_build" env CARGO_TARGET_DIR="$yonik_build/target" cargo fmt --all -- --check
flock -s "$yonik_build" env CARGO_TARGET_DIR="$yonik_build/target" CARGO_BUILD_JOBS=1 cargo clippy --workspace --all-targets --locked -- -D warnings
flock -s "$yonik_build" env CARGO_TARGET_DIR="$yonik_build/target" CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 cargo test --workspace --locked
python3 -m unittest discover -s tools/tests -v
python3 -m unittest discover -s tools/importcampaign/tests -v
python3 -m unittest discover -s tests -p test_check_translations.py -v
python3 tools/check_translations.py
```

Once all build processes have stopped and required outputs have been saved, clean
your build under the same lock:

```sh
flock -s "$yonik_build" env CARGO_TARGET_DIR="$yonik_build/target" cargo clean
```

## Documentation

- [Requirements and architecture](docs/specs/README.md).
- [Linux user guide](docs/user/linux-en.md).
- [Readiness and roadmap](docs/PLAN.md).
- Policy examples: [domains](examples/policy-names.json), [IP-only](examples/policy-ip-only.json).
- [GNU GPL v3.0](LICENSE).

Historical implementation plans, the UI mockup and one-off A4 diagnostics have
been removed from the current tree and remain available in Git history.
GUI fonts and their OFL licenses remain in `design/assets/fonts/`.
