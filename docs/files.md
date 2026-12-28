# Spis plików

```text
tungral/
├── .gitignore                                           wykluczenia katalogów kompilacji
├── CHANGELOG.md                                         zmiany przed pierwszym wydaniem
├── CONTRIBUTING.md                                      kompilacja i testy lokalne
├── Cargo.lock                                           przypięte wersje i sumy pakietów
├── Cargo.toml                                           manifest workspace i zależności
├── LICENSE                                              licencja MIT
├── README.md                                            pierwsze uruchomienie i profile
├── SECURITY.md                                          prywatne zgłaszanie podatności
├── configs/
│   ├── NetworkManager/
│   │   └── 99-tungral-wifi.conf                         ustawienia domyślne NetworkManager
│   ├── apparmor/
│   │   └── tungral-profiles/
│   │       ├── NetworkManager                           ograniczenia profilu NetworkManager
│   │       ├── Xorg                                     ograniczenia profilu Xorg
│   │       ├── bluetoothd                               ograniczenia profilu bluetoothd
│   │       ├── pipewire                                 ograniczenia profilu pipewire
│   │       └── weston                                   ograniczenia profilu weston
│   ├── bluetooth/
│   │   ├── bluetooth.allow                              lista zaufanych adresów
│   │   └── main.conf.d/
│   │       └── 99-tungral.conf                          polityka BlueZ
│   ├── dbus/
│   │   └── io.github.kinetixia.Tungral1.conf            uprawnienia systemowej magistrali
│   ├── kernel/
│   │   ├── cmdline-tungral.txt                          parametry UKI i wzorzec audytu
│   │   └── hardening.config                             fragment konfiguracji jądra
│   ├── nftables/
│   │   ├── tungral.nft                                  zapora stacji roboczej
│   │   └── tunnel.nft                                   ograniczenie wyjścia do wg0
│   ├── resolved/
│   │   └── 99-tungral.conf                              DoT i DNSSEC
│   ├── sudoers.d/
│   │   └── 99-tungral                                   delegacja wyboru profili
│   ├── sysctl/
│   │   └── 99-tungral.conf                              wzorzec dziewięciu nastaw
│   ├── sysusers/
│   │   └── tungral.conf                                 konto usługi systemowej
│   ├── usbguard/
│   │   └── rules.conf                                   końcowa reguła blokująca USB
│   └── wids.json                                        przykładowy wzorzec sieci
├── crates/
│   ├── tungral-amnesia/
│   │   ├── Cargo.toml                                   manifest pakietu tungral-amnesia
│   │   └── src/
│   │       ├── lib.rs                                   interfejs blokady sesji
│   │       └── panic.rs                                 żądanie blokady sesji logind
│   ├── tungral-attest/
│   │   ├── Cargo.toml                                   manifest pakietu tungral-attest
│   │   └── src/
│   │       ├── lib.rs                                   interfejs atestacji
│   │       └── tpm.rs                                   podpis, wyzwanie TPM i pomiary PCR
│   ├── tungral-cli/
│   │   ├── Cargo.toml                                   manifest pakietu tungral-cli
│   │   └── src/
│   │       └── main.rs                                  obsługa poleceń tungral
│   ├── tungral-grid/
│   │   ├── Cargo.toml                                   manifest pakietu tungral-grid
│   │   └── src/
│   │       └── lib.rs                                   siatka i potok GPG
│   ├── tungral-kernel/
│   │   ├── Cargo.toml                                   manifest pakietu tungral-kernel
│   │   └── src/
│   │       └── lib.rs                                   profile, pomiary i punktacja
│   ├── tungral-net/
│   │   ├── Cargo.toml                                   manifest pakietu tungral-net
│   │   └── src/
│   │       ├── bin/
│   │       │   └── tungral-wids.rs                      odbiór i publikacja zdarzeń radiowych
│   │       ├── bluetooth.rs                             sterowanie BlueZ i nadzór bezczynności
│   │       ├── cellular.rs                              ocena sygnałów z modemu
│   │       ├── lib.rs                                   stan radia, zapora i agregacja odczytów
│   │       ├── wids.rs                                  parser wzorca i klasyfikacja zdarzeń
│   │       └── wifi.rs                                  sterowanie i konfiguracja NetworkManager
│   ├── tungral-sandbox/
│   │   ├── Cargo.toml                                   manifest pakietu tungral-sandbox
│   │   └── src/
│   │       ├── lib.rs                                   izolacja natywna i konfiguracja OCI
│   │       └── main.rs                                  wejście do izolacji procesu
│   └── tungrald/
│       ├── Cargo.toml                                   manifest pakietu tungrald
│       └── src/
│           └── main.rs                                  demon Tokio i zbus
├── docs/
│   ├── architecture.md                                  przepływ danych i kontrakt integracji
│   ├── comparison.md                                    zakres ochrony innych systemów
│   ├── files.md                                         spis plików
│   ├── hardening-guide.md                               instalacja, aktywacja i odzyskiwanie
│   ├── opsec-score.md                                   definicja wskaźnika zgodności
│   ├── release.md                                       procedura wydania i lista OpenSSF
│   └── threat-model.md                                  ryzyka i uzasadnienie reguł
├── ebpf/
│   ├── Makefile                                         kompilacja programu BPF i loadera
│   ├── monitor.c                                        weryfikacja BTF i odczyt mapy
│   └── tungral_lsm.bpf.c                                liczniki sześciu hooków LSM
├── profiles/
│   ├── balanced.toml                                    natywna izolacja pojedynczego procesu
│   ├── developer.toml                                   gVisor z większym limitem pamięci
│   └── tinfoil-max.toml                                 gVisor i niższe progi monitorów
├── scripts/
│   ├── audit.sh                                         raport JSON do narzędzi zewnętrznych
│   ├── backtrack.py                                     dziennik i cofanie pojedynczej reguły
│   ├── build-uki.sh                                     budowanie i weryfikacja podpisu UKI
│   ├── build-verity.sh                                  drzewo dm-verity dla obrazu root
│   ├── install.sh                                       instalacja z obsługą DESTDIR
│   ├── integrity.sh                                     kontrola podpisu i sum plików
│   ├── release.sh                                       SBOM, archiwum i podpis GPG
│   └── wids.sh                                          potok dumpcap, TShark i detektora
├── systemd/
│   ├── tungral-attest.service                           weryfikacja stanu TPM
│   ├── tungral-attest.timer                             harmonogram atestacji
│   ├── tungral-integrity.service                        sprawdzenie wykazu plików
│   ├── tungral-integrity.timer                          cykliczne kontrole integralności
│   ├── tungral-lsm.service                              uruchamianie loadera LSM
│   ├── tungral-panic.service                            jednorazowa blokada sesji
│   ├── tungral-wids@.service                            monitor na wskazanym interfejsie
│   └── tungrald.service                                 demon statusu D-Bus
├── tests/
│   ├── fuzz/
│   │   ├── Cargo.lock                                   przypięte wersje i sumy pakietów
│   │   ├── Cargo.toml                                   osobny workspace cargo-fuzz
│   │   └── fuzz_targets/
│   │       ├── observations.rs                          fuzzing WIDS i obserwacji modemu
│   │       └── policy.rs                                fuzzing profili i generowania filtra
│   └── integration/
│       ├── backtrack.py                                 testy cofania bez zmian na hoście
│       ├── boot.sh                                      test dm-verity i podpisanego UKI
│       ├── cli.py                                       kontrole planów i raportów
│       ├── dbus.sh                                      test prywatnej magistrali sesji
│       ├── firewall.sh                                  zmiana reguł w osobnej sieci
│       ├── grid.py                                      test siatki na pseudoterminalu
│       ├── isolation.c                                  próby dostępu w izolacji
│       ├── panel.py                                     test okna GTK4
│       └── swtpm.sh                                     testy atestacji z emulatorem
└── ui/
    ├── assets/
    │   └── obsidian.css                                 ciemny motyw panelu
    ├── tungral-panel.py                                 panel GTK4
    └── tungral.desktop                                  wpis w menu aplikacji
```
