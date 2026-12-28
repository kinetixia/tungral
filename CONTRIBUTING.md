# Praca nad kodem

Zmianę zabezpieczenia opisz w modelu zagrożeń. Dodaj przypadek pozytywny, odmowę i zachowanie bez sprzętu. Kod Rust korzysta z bezpiecznych interfejsów bibliotek. Sprawdź zmianę wersji i sum w obu plikach Cargo.lock.

## Lokalne kontrole

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --workspace
make -C ebpf
shellcheck scripts/*.sh tests/integration/*.sh
python3 tests/integration/cli.py target/debug/tungral
python3 tests/integration/grid.py target/debug/tungral
python3 tests/integration/backtrack.py
dbus-run-session -- tests/integration/dbus.sh target/debug/tungrald
dbus-run-session -- xvfb-run -a /usr/bin/python3 tests/integration/panel.py target/debug/tungral
tests/integration/firewall.sh
tests/integration/swtpm.sh target/debug/tungral
```

Testy wymagają odpowiednio python3-pexpect, dbus, libglib2.0-bin, GTK4 z PyGObject, Xvfb, xauth, nftables, unshare, swtpm, tpm2-tools, GnuPG oraz gpgv. Test zapory tworzy własną przestrzeń nazw. Test TPM tworzy nowy emulator i jednorazowe klucze.

Na maszynie z aktualnym jądrem, sesją użytkownika systemd i obsługą izolacji wykonaj także poniższe kontrole. Wskaż lokalne pliki jądra i initrd. Skrypt UKI wykorzystuje tymczasowy certyfikat i pliki testowe.

```sh
tests/integration/boot.sh "$KERNEL" "$INITRD"
work=$(mktemp -d)
cc -Wall -Wextra -Werror tests/integration/isolation.c -o "$work/probe"
target/debug/tungral sandbox run --profile balanced --project "$work" -- /work/probe
cargo test --locked -p tungral-sandbox runsc_smoke -- --ignored
```

## Fuzzing

Użyj narzędzia cargo-fuzz i Rust nightly. Korpus roboczy przechowuj poza drzewem źródłowym.

```sh
work=$(mktemp -d)
mkdir "$work/policy" "$work/observations"
cp profiles/*.toml "$work/policy/"
cp configs/wids.json "$work/observations/"
cargo +nightly fuzz run --fuzz-dir tests/fuzz policy "$work/policy" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz observations "$work/observations" -- -max_total_time=60
```

Pierwszy cel parsuje TOML i kompiluje filtr seccomp. Landlock i seccomp otrzymują typowane wartości z jednego profilu, bez dodatkowego języka reguł. Drugi cel przetwarza wzorzec WIDS, pola ramek oraz obserwacje modemu. Nie zapisuj prawdziwych danych ruchu w korpusie. Zminimalizowany przypadek awarii dodaj jako test regresji.
