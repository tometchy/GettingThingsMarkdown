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
