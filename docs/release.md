# Kontrole przed wydaniem

Wszystkie kroki są lokalne. Projekt nie deklaruje uzyskania odznaki OpenSSF ani poziomu SLSA.

1. Zapisz identyfikator źródła, sprawdź czystość drzewa, wersje kompilatorów i oba pliki Cargo.lock. Sprawdź zależności narzędziem cargo-audit z aktualną bazą RustSec.
2. Przeprowadź kontrole z [CONTRIBUTING](../CONTRIBUTING.md), w tym testy odrzucenia zmian TPM, izolację i fuzzing. Zweryfikuj jednostki systemd, profile AppArmor oraz składnię sudoers. Zapisz ograniczenia platformy.
3. Na dwóch świeżych kopiach tej samej rewizji, z tym samym zestawem narzędzi i ścieżkami budowania, porównaj SHA-256 binariów. Zbadaj różnice przez diffoscope. Stała data archiwum sama nie zapewnia odtwarzalności.
4. Użyj zweryfikowanej wersji Syft i lokalnego klucza GPG właściciela wydania. Wskaż nowy katalog poza drzewem źródeł. Skrypt tworzy instalację etapową, dwa wykazy CycloneDX, archiwum, sumy SHA-256 i odłączony podpis.
5. Zweryfikuj podpis z niezależnie potwierdzonym odciskiem klucza. Sprawdź kompletność SBOM dla Rust, eBPF i zewnętrznych programów wymaganych przez wdrożenie. Zachowaj źródła, wersje narzędzi, dziennik testów oraz pochodzenie artefaktów. Dane pochodzenia muszą odpowiadać rzeczywistemu procesowi budowy.

```sh
SIGNING_KEY="$FINGERPRINT" scripts/release.sh "$OUT"
cd "$OUT"
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
```

## Lista kontrolna OpenSSF

- [x] Licencja i publiczna historia źródeł.
- [x] Instrukcje budowania i zgłaszania podatności.
- [x] Wersjonowane zależności, testy regresji, analiza statyczna i cele fuzz.
- [ ] Niezależny przegląd zmian bezpieczeństwa i aktualny audyt zależności.
- [ ] Potwierdzenie odtwarzalności, podpisane wydanie i zweryfikowane SBOM.
- [ ] Opublikowane dowody pochodzenia i ocena według [kryteriów OpenSSF](https://www.bestpractices.dev/en/criteria/0).

## Odniesienia do mechanizmów

- [Landlock](https://docs.kernel.org/userspace-api/landlock.html), [seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) i [BPF LSM](https://docs.kernel.org/bpf/prog_lsm.html)
- [dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html) i [systemd-stub](https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html)
- [tpm2_checkquote](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_checkquote.1/) i [gVisor](https://gvisor.dev/docs/)
- [Ustawienia NetworkManager](https://networkmanager.dev/docs/api/latest/nm-settings-nmcli.html) i [przykładowa konfiguracja BlueZ](https://github.com/bluez/bluez/blob/master/src/main.conf)
