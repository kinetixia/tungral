# Tungral

Tungral łączy lokalny audyt Linuksa, uruchamianie pojedynczych programów w izolacji i kontrolę konfiguracji stacji roboczej. Działa na Linux x86_64. Kod jest na etapie pierwszej wersji rozwojowej. Przed zmianami rozruchu, reguł sieciowych lub USB przetestuj je na kopii systemu.

## Pierwsze uruchomienie

Do kompilacji potrzebujesz Rust 1.88 lub nowszego, Cargo i linkera C. Na Debianie 13 zainstaluj też pakiet `build-essential`. Poniższe polecenia wykonaj jako zwykły użytkownik.

```sh
cargo build --locked --release --workspace
target/release/tungral status
target/release/tungral audit
target/release/tungral apply --profile balanced
```

Audyt zwraca JSON. Każda kontrola zawiera stan oczekiwany, odczytany i wynik porównania. Wartość `null` oznacza brak pomiaru. Opcja `--strict` zwraca kod błędu, gdy choć jednej kontroli nie udało się potwierdzić. Polecenie `apply` bez `--commit` pokazuje plan.

## Profile

| Profil | Izolacja | RAM / zadania | Bezczynność BT | Próg WIDS w 10 s |
| --- | --- | --- | --- | --- |
| `balanced` | Bubblewrap, Landlock ABI 6, seccomp | 2048 MiB / 128 | 60 s | 10 |
| `developer` | gVisor | 4096 MiB / 256 | 60 s | 10 |
| `tinfoil-max` | gVisor | 1024 MiB / 64 | 20 s | 4 |

Domyślny profil to `balanced`. Profile dotyczą programów uruchomionych przez Tungral i progów opcjonalnych monitorów. Instalacja nie zmienia połączeń Wi-Fi, sparowanych urządzeń ani ustawień rozruchu. Wymuszenie WPA3 dla wybranego połączenia, filtracja ruchu i nasłuch WIDS wymagają osobnego wdrożenia.

```sh
target/release/tungral sandbox run --profile balanced -- /usr/bin/echo gotowe
target/release/tungral sandbox run --project ./docs -- /usr/bin/ls /work
target/release/tungral grid setup
```

Oba warianty izolacji działają bez zewnętrznej sieci. Natywny wariant ma małą listę wywołań systemowych dla pojedynczego procesu. Przy braku wymaganych mechanizmów uruchomienie kończy się błędem. Wariant gVisor wymaga `runsc` i obsługi cgroup przez środowisko wykonawcze. Szczegóły instalacji, weryfikacji i wycofania zmian zawiera [przewodnik wdrożenia](docs/hardening-guide.md).

## Dokumentacja

- [Spis plików](docs/files.md) i [architektura wraz z D-Bus](docs/architecture.md)
- [Model zagrożeń](docs/threat-model.md) oraz [zgłaszanie podatności](SECURITY.md)
- [Metoda pomiaru](docs/opsec-score.md) i [porównanie systemów](docs/comparison.md)
- [Kontrole lokalne](CONTRIBUTING.md) i [procedura wydania](docs/release.md)
- [Historia zmian](CHANGELOG.md) i [licencja](LICENSE)
