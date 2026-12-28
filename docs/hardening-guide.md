# Debian 13 i Kicksecure

Pracuj na kopii systemu z lokalną konsolą i sprawdzonym nośnikiem ratunkowym. Zapisz dotychczasowe ustawienia sieci, wpis rozruchowy i politykę USB. Na Kicksecure porównaj istniejące wartości z wzorcami, zwłaszcza ograniczenia przestrzeni użytkownika i ustawienia sysctl. Nie obniżaj już aktywnych zabezpieczeń.

## Kompilacja i instalacja

Wymagany jest x86_64, Rust od 1.88, linker C i Cargo. Zestaw podstawowy obejmuje systemd, D-Bus i Python 3. Dla eBPF zainstaluj clang z obsługą BPF, libbpf-dev, linux-libc-dev i make. Dla panelu potrzebne są python3-gi i gir1.2-gtk-4.0.

```sh
cargo build --locked --release --workspace
make -C ebpf
stage=$(mktemp -d)
DESTDIR="$stage" scripts/install.sh
find "$stage" -type f
```

Po sprawdzeniu zawartości wykonaj z katalogu projektu poniższe polecenia. Instalator nadpisuje pliki programu, instaluje definicje usług, politykę D-Bus i wpis sysusers. Zachowuje ustawienia lokalne w `/etc/tungral`. Brak zbudowanego monitora pomija jego instalację.

```sh
sudo scripts/install.sh
sudo systemd-sysusers /usr/lib/sysusers.d/tungral.conf
sudo systemctl daemon-reload
sudo systemctl reload dbus
sudo systemctl enable --now tungrald.service
tungral status --json
tungral-panel
```

Gdy system używa alternatywnej magistrali, przeładuj jej konfigurację zgodnie z dystrybucją. Wzorce są pod `/usr/local/share/tungral/configs`. Plik sudoers sprawdź przez `visudo -cf` przed instalacją z prawami 0440. Opcjonalnej grupie `tungral-admin` zezwala wyłącznie na wybór jednego z trzech profili po uwierzytelnieniu.

## Izolacja i sesja

Natywny profil wymaga Bubblewrap z opcją `--disable-userns`, aktywnego Landlock ABI 6 (standardowo Linux 6.12+), seccomp, cgroup v2 oraz systemd użytkownika obsługującego `--expand-environment=no`. Sprawdź `systemctl --user status` i `cat /sys/kernel/security/lsm`. Dla gVisora umieść zweryfikowany `runsc` i wymagane pliki towarzyszące pod `/usr/local/bin`. Sprawdź delegację cgroup, dostęp do reguł urządzeń oraz test `runsc_smoke` z CONTRIBUTING. Odmowa runtime przerywa start programu. Nie używaj uprawnień administratora do uruchamiania niezaufanego programu.

```sh
tungral apply --profile tinfoil-max
sudo tungral apply --profile tinfoil-max --commit
tungral sandbox run -- /usr/bin/echo test
sudo tungral apply --profile balanced --commit
```

Nazwa domyślnego profilu trafia atomowo do `/etc/tungral/active`. TOML jest wkompilowany w programy, więc zmiana treści wymaga ponownej kompilacji. Dla nowych procesów można wskazać inny profil jawnie. Profile nie zmieniają już działających procesów.

Siatka GPG wykorzystuje współrzędne wiersz–kolumna od 00 do 94. Symbol ␣ oznacza spację, minus cofa, Enter kończy. `tungral grid decrypt plik.gpg` wysyła odszyfrowaną treść na stdout. Kieruj ją do chronionego odbiorcy. `tungral panic` wysyła do logind żądanie blokady wszystkich sesji. Skrót Ctrl+Alt+Shift+P działa w aktywnym panelu. Dla globalnego skrótu przypisz polecenie w ustawieniach pulpitu. Sprawdź działanie blokady na każdej sesji graficznej.

## Sieć

1. NetworkManager wymaga pliku `99-tungral-wifi.conf` w `/etc/NetworkManager/conf.d/`. Sprawdź obsługiwane klucze w swojej wersji. Wartość powersave 2 **wyłącza** oszczędzanie energii. Wpisy konkretnego połączenia mają pierwszeństwo. Utwórz kopię połączenia i dopiero dla jej UUID wykonaj `tungral wifi --uuid UUID --commit`. Po ponownym połączeniu sprawdź SAE, wymagane PMF, CCMP i nowy MAC. Nie stosuj tego polecenia do sieci 802.1X.
2. Wzorzec resolved wybiera Quad9, DNSSEC i ścisły DoT. Dostosuj resolver i jego nazwę TLS do swojej sieci. Skopiuj plik do `/etc/systemd/resolved.conf.d/`, sprawdź symlink resolv.conf zgodnie z konfiguracją dystrybucji i wyłącz automatyczny DNS z DHCP na chronionym połączeniu. Po przeładowaniu sprawdź `resolvectl status` i rozwiązywanie nazw.
3. Uruchom `sudo tungral firewall` do walidacji. `sudo tungral firewall --commit` zastępuje reguły we własnej tabeli inet tungral i zachowuje zbiór offline_uids. Ogranicza też SSH, HTTP i połączenia aplikacji spoza listy. Użyj konsoli lokalnej. Wariant `--tunnel` wymaga gotowego wg0 i endpointu WireGuard UDP 51820 ze znacznikiem 0xca6c. Zweryfikuj przez `wg show`, zamknij interfejs na kopii i sprawdź brak wyjścia aplikacji poza tunel. Polityka działa do ponownego załadowania reguł lub restartu. Cofnięcie całej polityki następuje przez `sudo nft delete table inet tungral`.
4. WIDS wymaga dumpcap, TShark, setpriv i osobnego interfejsu w trybie monitorowania. Ustal wzorzec z zaufanego źródła i zapisz go według `configs/wids.json` jako `/etc/tungral/wids.json`. Domyślny przykład zawiera wyłącznie dane testowe. Ustaw SSID w hex, listę BSSID, częstotliwość, pierwszy AKM, bramę i serwer DHCP. Uruchom jedną instancję `sudo systemctl start tungral-wids@mon0.service`. Inne nazwy interfejsów wymagają zmiany mon0. Odczyty ARP i DHCP wymagają widocznej warstwy Ethernet. Zaszyfrowany strumień 802.11 może ich nie ujawniać.
5. Ustawienia BlueZ scal z `/etc/bluetooth/main.conf`, jeżeli pakiet nie czyta fragmentów main.conf.d. Zachowaj istniejące ustawienia dostawcy. Po restarcie sprawdź `bluetoothctl show`. Wpisz po jednym zaufanym adresie do `/etc/tungral/bluetooth.allow` i uruchom `tungral bluetooth-watch`. Proces ostrzega o obcych połączeniach i kończy pracę po wyłączeniu bezczynnego kontrolera. Pozostawienie urządzenia połączonego zatrzymuje odliczanie. Wybór metody parowania zależy od agenta BlueZ.
6. Przykład pasywnej analizy zdekodowanej obserwacji modemu znajduje się poniżej. Dostarczenie pól z modemu jest zadaniem lokalnego dekodera. Przy aktywnej karcie używaj PIN-u SIM oraz zaufanego APN. Obsługa NFC i UWB wymaga rfkill, odpowiedniego sterownika i uprawnień urządzenia.

```sh
echo '{"previous_generation":4,"generation":2,"null_cipher":false,"identity_before_auth":false,"known_plmn":true}' | tungral cell-check
```

## Zmiany odwracalne

`sudo /usr/local/libexec/tungral/backtrack.py kernel.kptr_restrict` ustawia jedną wartość z dostarczonego wzorca. Dodaj `--undo` do tego samego polecenia, by przywrócić poprzedni stan. Dla pojedynczego UID użyj klucza `uid/1001` po włączeniu zapory. Dziennik JSONL zachowuje stare i nowe wartości. Rozbieżność bieżącej wartości z dziennikiem blokuje cofnięcie. Zmiany dotyczą stanu bieżącego. Awaria pomiędzy zapisem reguły i zapisem dziennika wymaga ręcznego porównania.

Ustawienia `kernel.yama.ptrace_scope=3` i `kernel.unprivileged_bpf_disabled=1` mogą pozostać nieodwracalne do restartu. Skrypt pomija je przez odmowę. Przed trwałym włączeniem sysctl sprawdź każdy klucz na kopii systemu. W razie problemów usuń lokalnie zainstalowany fragment sysctl i uruchom poprzedni wpis rozruchowy.

## Rozruch i urządzenia

Wymagane narzędzia to cryptsetup-bin, systemd-ukify, systemd-boot-efi i sbsigntool. Przygotuj osobny, gotowy obraz systemu plików tylko do odczytu, wyrównany do 4096 bajtów. Włącz generator verity w initrd i zaplanuj odrębne lokalizacje dla danych zapisywalnych.

```sh
scripts/build-verity.sh root.img verity
scripts/build-uki.sh "$KERNEL" "$INITRD" verity/cmdline-root "$KEY" "$CERT" system.efi
sbverify --cert "$CERT" system.efi
```

W pliku cmdline-root przed podpisaniem uzupełnij identyfikatory urządzeń danych i drzewa, np. parametry `systemd.verity_root_data=`, `systemd.verity_root_hash=` oraz `root=/dev/mapper/root` stosownie do initrd. Skrypty tworzą pliki lokalne. Wdrożenie obrazu, drzewa hash i wpisu UKI wymaga procedury właściwej dla dysku i firmware. Zachowaj drugi działający wpis UEFI. Po rozruchu sprawdź `veritysetup status root`, `findmnt /` i pomiary. Fragment hardening.config jest przeznaczony do scalania z konfiguracją jądra. Dobierz parametry ochrony procesora do platformy, zwłaszcza SMT i IOMMU.

W firmware włącz IOMMU i ogranicz tunelowanie PCIe przez Thunderbolt. Przed uruchomieniem USBGuard przejrzyj wynik `usbguard generate-policy` na zaufanym zestawie urządzeń i umieść zaakceptowane reguły przed końcowym block. Reguła bez listy może zablokować klawiaturę. Dla AppArmor sprawdź ścieżki programów i istniejące profile. Fragmenty z default_allow są dodatkowymi zakazami do scalenia. Nie zastępuj nimi ostrzejszych profili dystrybucji.

## Atestacja lokalna i integralność

Na zaufanym systemie utwórz i zweryfikuj klucz atestacji TPM 2.0 pod wolnym stałym uchwytem `0x81010002`. Narzędzie zakłada możliwość podpisania pomiaru bez interaktywnego PIN-u. Sprawdź własność urządzenia oraz pochodzenie klucza podczas rejestracji. Nie nadpisuj istniejących uchwytów. Przykład przygotowania plików w nowym katalogu dla zaakceptowanego stanu podano poniżej. Podpis wykonaj na oddzielnej stacji po niezależnej kontroli pomiarów oraz klucza.

```sh
tpm2_readpublic -c 0x81010002 -f pem -o ak.pem
tpm2_pcrread -o pcr.bin sha256:0,2,4,7,11,12
sha256sum ak.pem pcr.bin > manifest
gpg --local-user "$SIGNING_KEY" --detach-sign manifest
gpg --export "$SIGNING_KEY" > trusted.gpg
```

Zainstaluj pięć plików w `/etc/tungral/trust` z prawem zapisu tylko dla administratora. Usługa potrzebuje odczytu, grupy tss oraz dostępu do /dev/tpmrm0. Uruchom `tungral attest`, potem `sudo systemctl enable --now tungral-attest.timer`. Timer zapisuje ostatni pozytywny wynik w /run i usuwa go przed kolejną próbą. Atestacja odbywa się po uruchomieniu systemu. Wymuszenie polityki PCR na etapie startu wymaga osobnego powiązania z mechanizmem odblokowania dysku. Aktualizacja firmware, UKI lub initrd może wymagać nowego zatwierdzonego wzorca.

Monitor LSM uruchom przez `sudo systemctl start tungral-lsm` na jądrze z BTF i aktywnym bpf w LSM. Dla niezależnej kontroli plików przygotuj `/etc/tungral/integrity` zawierający zaufany klucz publiczny trusted.gpg, wykaz files.sha256 z bezwzględnymi ścieżkami do plików i modułów oraz jego podpis files.sha256.sig. Nadaj prawo odczytu użytkownikowi usługi. Uruchom `sudo systemctl enable --now tungral-integrity.timer`. Sprawdź `journalctl -u tungral-integrity`. Polecenie `systemctl disable --now` dla włączonych timerów zatrzymuje dalsze pomiary. Zatrzymanie tungral-lsm odłącza programy BPF.
