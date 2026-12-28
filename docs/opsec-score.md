# OpSec Score

Wynik jest wskaźnikiem zgodności z lokalnym wzorcem jądra i rozruchu. Jedna kontrola ma wagę jednego punktu surowego. Obliczenie to część całkowita z `100 × liczba potwierdzeń / liczba kontroli`. Przy pustej liście wynik to 0. Nieudana próba odczytu pozostaje w mianowniku. Raport JSON przechowuje przyczynę braku punktu jako wartość odczytaną lub `null`.

| Zakres | Liczba | Warunek |
| --- | ---: | --- |
| sysctl | 9 | Wartość odczytana z /proc/sys odpowiada wzorcowi. |
| Parametry rozruchu | 13 | Klucz występuje dokładnie raz z oczekiwaną wartością. |
| Lockdown | 1 | Aktywny tryb confidentiality. |
| Root | 1 | Bezpośrednie montowanie tylko do odczytu na urządzeniu o UUID CRYPT-VERITY. |
| LSM | 3 | Landlock, BPF i AppArmor są na aktywnej liście LSM. |
| DMA | 1 | Widoczne grupy IOMMU. |
| UEFI | 1 | Zmienna SecureBoot ma wartość 1. |

Przy 20 potwierdzeniach na 29 wynik wynosi 68/100. Parametry i UUID są poszlakami konfiguracji. Sprawdź również rzeczywisty stan mitygacji CPU, aktywność dm-verity, zawartość podpisu UKI i działanie izolacji. Obecność LSM nie dowodzi objęcia konkretnej aplikacji regułami.

Na wynik wpływają uprawnienia procesu, kontener i dostęp do securityfs. Porównuj odczyty z tej samej wersji i z tymi samymi uprawnieniami. Raport przedstawia osobno radio, interfejs wg0, ostatnią atestację, WIDS oraz liczniki LSM. Brak sprzętu i brak uprawnień nie dają dodatkowych punktów. Wynik nie wyraża prawdopodobieństwa odparcia ataku.

[Porównanie systemów](comparison.md) omawia, kiedy porównanie liczbowe jest uzasadnione.
