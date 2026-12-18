# ADR-0003 — Trzy etapy integracyjne i testowalny produkt

Status: zaakceptowana decyzja właściciela 2026-12-04.

Po ponad 60 PR-ach właściciel oczekuje działającego produktu, który może
zacząć samodzielnie testować. Dalsze prace grupujemy w trzy duże etapy
integracyjne zgodnie z [MVP-DELIVERY.md](../MVP-DELIVERY.md). Jeden aktywny
PR na etap, wiele commitów i w razie potrzeby wiele sesji w tym samym PR.
Zielony test pojedynczego mechanizmu nie kończy etapu. Pierwszy etap ma
dostarczyć lokalny preview z pełną ścieżką podstawowego użytkownika,
drugi pełny backend, trzeci komplet klienta i odbiór. Trzy PR-y to cel
organizacyjny, nie powód do pomijania obowiązkowych gwarancji.
ADR-0001 i ADR-0002 oraz specyfikacja pozostają obowiązujące. Preview
wyłącznie na danych syntetycznych, bez płatnych zasobów lub deklaracji
produkcyjnej gotowości. Dodatkowe etapy tylko jeśli rzeczywiście
niezbędne, z wyjaśnieniem właścicielowi.

## Uzupełnienie decyzji właściciela — 2026-12-16

Docelowo jedna możliwie długa sesja na pozostały etap; rzeczywiste limity
środowiska mogą wymagać kontynuacji, ale pojedynczy commit, mała poprawka
CI lub rozpoczęcie testów nie są powodem do dobrowolnego zakończenia.
Grupujemy kod, testy i proporcjonalną dokumentację przed publikacją
spójnego zakresu; pełne CI domyślnie dopiero wtedy. Wcześniejsze celowane
testy przy konkretnej blokadzie są dopuszczalne. Nie wyłączamy wymaganych
checków, nie osłabiamy gwarancji ani kryteriów odbioru. Szczegółowy kontrakt
w AGENTS.md i MVP-DELIVERY.md; ADR-0001 i ADR-0002 pozostają w mocy.
