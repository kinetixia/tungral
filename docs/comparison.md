# Zakres ochrony

| System | Główny mechanizm | Znaczenie wyniku 0–100 |
| --- | --- | --- |
| Tungral | Lokalne profile procesów, pomiary rozruchu, kontrola stanu hosta | Wynik konkretnej instalacji zwraca `tungral audit`. |
| Tails | Sesja live, ograniczanie trwałości danych, Tor | Brak pomiaru na porównywalnym sprzęcie. Kryteria nie mierzą anonimowości. |
| Tinfoil Hat Linux | Historyczny system do pracy offline z GPG | Wzorzec wymaga współczesnych mechanizmów jądra. Brak porównywalnego pomiaru. |
| Tinfoil.sh | Atestacja poufnego środowiska obliczeniowego | Inna granica zaufania. Testy stacji roboczej nie mierzą poufności maszyny gościa. |
| macOS | Secure Boot, SIP, Gatekeeper, podpisy aplikacji i sandbox | Brak interfejsów Linuksa wymaganych przez audyt. Wynik nieporównywalny. |

Do porównania dwóch instalacji Linuksa odnotuj obraz, kernel, sprzęt, poziom uprawnień i wersję narzędzia. Dołącz oba raporty wraz z liczbą nieznanych kontroli. Bez tych pomiarów nie ma podstaw do rankingu.

Dokumentacja projektów obejmuje [Tails](https://tails.net/about/), [Tinfoil](https://docs.tinfoil.sh/) oraz [Apple Platform Security](https://support.apple.com/guide/security/welcome/web).
