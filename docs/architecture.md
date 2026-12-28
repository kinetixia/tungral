# Przepływ danych i decyzji

```text
UEFI → podpisany UKI → initrd → dm-verity → system plików
           ↓ pomiary TPM                   ↓ /proc, /sys
       tpm2_quote → tpm2_checkquote       audyt w Rust
             ↓                                ↓
         wynik w /run ───────────────────→ tungrald ← liczniki LSM
                                              ↑
    dumpcap → tshark → tungral-wids → status.json
                                              ↓
                         D-Bus → panel GTK4 i lokalni klienci

    CLI → profil → systemd-run → Bubblewrap → Landlock → seccomp → exec
                               ↘ runsc → proces w gVisor
```

Klient odczytuje stan lokalnie. Panel preferuje systemową usługę D-Bus, a w razie braku magistrali uruchamia `tungral status --json`. Polecenia zmieniające stan wykonuje użytkownik ze swoimi uprawnieniami. Demon udostępnia wyłącznie odczyt. Każdy lokalny użytkownik może poznać podsumowanie, w tym dostępność radia i rodzaj ostatniej anomalii.

## Interfejs D-Bus

Nazwa i interfejs to `io.github.kinetixia.Tungral1`. Obiekt znajduje się pod `/io/github/kinetixia/Tungral1`. Metody zwracają ciągi JSON.

| Wywołanie | Znaczenie |
| --- | --- |
| `Status() → s` | Ostatni pomiar wersji 1 lub pole `error`. Odświeżanie co trzy sekundy. |
| `Profile(s) → s` | Rozwinięty profil wbudowany. Nieznana nazwa zwraca InvalidArgs. |
| sygnał `Changed()` | Zmienił się pomiar. Pobierz ponownie Status. |

```sh
busctl call io.github.kinetixia.Tungral1 /io/github/kinetixia/Tungral1 io.github.kinetixia.Tungral1 Profile s balanced
```

Stunttux może zapisać Status przed wdrożeniem na kopii systemu, a po restarcie porównać kontrole i wykonać `tungral attest`. Backtrack korzysta z dziennika `/var/lib/tungral/changes.jsonl`. Klienci bugrook, fpsfit, getaway, looplynx, npcbit i playermind mogą użyć `sandbox run --project KATALOG -- PROGRAM`. To lokalny kontrakt integracji. Projekt nie instaluje rozszerzeń w tych aplikacjach.

## Granice procesów

- Katalog projektu jest udostępniony w całości do odczytu pod `/work`. Wybierz kopię bez sekretów. Widoczne jest też `/usr`. Proces może wypisywać dane na odziedziczone stdout i stderr. Unikaj przekazywania wrażliwych deskryptorów jako standardowych strumieni.
- Bubblewrap tworzy przestrzenie użytkownika, montowań, PID, IPC, UTS i sieci. Prywatne `/tmp` jest zapisywalne. Landlock wymaga pełnej obsługi ABI 6, ogranicza TCP, sygnały i abstrakcyjne gniazda Unix. UDP i tworzenie gniazd Unix odrzuca seccomp. Filtr blokuje też tworzenie procesów, mount, ptrace, bpf, userfaultfd, io_uring i zmianę przestrzeni nazw. To ogranicza zgodność z przeglądarkami i programami wielowątkowymi.
- gVisor używa oddzielnego pakietu OCI z systemem plików tylko do odczytu, prywatnym tmpfs, UID 65534 i wyłączoną siecią. Wymaga działającego runtime i dostępu do obsługi cgroup. Brak automatycznego przejścia na słabszy profil.
- W obu przypadkach systemd ustawia limity pamięci, swapu i liczby zadań. Procesy uruchomione poza Tungralem pozostają poza tymi regułami.
- BPF LSM liczy wywołania sześciu hooków i przekazuje poprzedni wynik decyzji. Loader sprawdza liczbę argumentów w BTF. Oddzielna usługa weryfikuje zawartość plików względem podpisanego wykazu. Pomiary WIDS wygasają po 30 s, LSM po 15 s, atestacja po 65 min.
