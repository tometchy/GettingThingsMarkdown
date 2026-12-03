# Kontynuacja implementacji GettingThingsMarkdown (GTMD)

Repozytorium: https://github.com/tometchy/GettingThingsMarkdown

Ten dokument jest trwałym promptem do kolejnej sesji. Przeczytaj go w całości i wykonaj zadanie, nie tylko streszczaj dokumentu. Stałe zasady są zgodne z AGENTS.md i zaakceptowanymi ADR-ami; autorytatywna specyfikacja produktu pozostaje w docs/MVP-SPECIFICATION.md. Sekcja aktualnego stanu jest punktem odniesienia, nie gwarancją aktualności.

## 1. Na początku obowiązkowo przeczytaj

- [AGENTS.md](../AGENTS.md)
- [docs/MVP-SPECIFICATION.md](MVP-SPECIFICATION.md) — autorytatywna specyfikacja całego MVP.
- [docs/mvp-acceptance.md](mvp-acceptance.md)
- [docs/pricing.md](pricing.md)
- [docs/recovery-runbook.md](recovery-runbook.md)
- [infrastructure/storage-health/WITNESS.md](../infrastructure/storage-health/WITNESS.md)
- [Zaakceptowane ADR-y](adr/README.md) i wskazane w nich decyzje.

Sprawdź aktualny main, wszystkie otwarte PR-y, ich dokładne head SHA, konflikty i rzeczywiste wyniki CI. Nie zakładaj, że stan repozytorium nie zmienił się od ostatniej sesji. Pracuj bezpośrednio w repozytorium GitHub, twórz rzeczywiste commity, testy i pull requesty. Nie ograniczaj się do proponowania kodu w rozmowie.

## 2. Aktualny stan prac — zweryfikowany punkt odniesienia 2026-12-03

- PR #47–49 scalone po pełnym 7/7 CI.
- PR #50 scalony, CI [46723913508](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/46723913508) 6/7. Testy tworzenia i odtwarzania checkpointu oraz rzeczywistego LVM przeszły; dotychczasowy test LFS nie przeszedł.
- PR [#51](https://github.com/tometchy/GettingThingsMarkdown/pull/51) scalony. Head implementacji: c8f956f962c3254ecc07cb82de787afd961d7a4c.
- CI [46727078365](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/46727078365) zakończone, **7/7 success**, w tym native checkpoint/reconnect i LFS smoke. Poprawka pipefail/grep -q polega na odczytaniu całego strumienia; poprawny rerun nie dowodzi jednoznacznie pierwotnej przyczyny.
- Main przed zapisem tego dokumentu: 016fe261d383e6aabb8910737f68e6abca0892e6. W tym momencie nie było otwartego PR-u. Następna sesja obowiązkowo sprawdza aktualny stan, w tym PR zapisujący ten dokument.
- #51: replikacja dokładnego checkpointu między odizolowanymi bare Git za pomocą natywnego transferu obiektu i CAS; blokowanie rozbieżności, jawny digest pełnych refs, weryfikacja odszyfrowanego payloadu i bezpieczne ponowienie. Istniejące mTLS API udostępnia frozen-anchor-challenge/commit z dwiema niezależnymi podpisanymi atestacjami, bez wydawania zezwolenia na aktywację.
- Test rzeczywistego Syncthing wykorzystuje rzeczywistą transakcję Witness, niezależne Git i klucze podpisujące; fizyczne stop proofs nadal syntetyczne. Replikacja pomiędzy lokalnymi izolowanymi kopiami nie jest dowodem fizycznej niezależności dostawców ani produkcyjnego transferu między hostami.
- #48–50: weryfikacja, odtworzenie i tworzenie native checkpointu wspólnymi funkcjami; root-owned startup record, exact generation binding, prawdziwy Git/age, RO LVM, native reconnect. Nie ma jeszcze pełnej automatyzacji remount/capture i odzyskiwania po nieczystym wyłączeniu. Limity deweloperskie 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych.
- Odtwarzanie Gitea i konfiguracji technicznej, zachowanie ostatnich niecommitowanych bajtów oraz pomiar logical history istnieją jako sprawdzone prymitywy development; nie oznaczają kompletnej procedury produkcyjnej.

## 3. Następne priorytety

Najpierw sprawdź stan CI ostatniego PR-u. Jeżeli jest otwarty, napraw i dokończ go, zanim utworzysz kolejny. Jeżeli został scalony pomimo błędów CI, usuń regresję. Następnie wybierz większy, spójny przyrost według aktualnej specyfikacji i kryteriów akceptacji.

- Pełna procedura odzyskiwania po nieplanowanej awarii i rozstrzyganie ostatnich niezakotwiczonych zmian.
- Bezpieczne przygotowanie, przypisanie i weryfikacja rzeczywistych wolumenów docelowych (osobne sync-data, sync-live i history-data zgodnie z rolami); w pierwszej kolejności wykorzystaj istniejący staging i mount binding, zamiast tworzyć nowy protokół.
- Produkcyjna replikacja między niezależnymi dostawcami, z potwierdzeniem rzeczywistej tożsamości i niezależności kopii.
- Usunięcie ograniczeń rozmiaru checkpointu, z pomiarami pamięci, kosztów, czasu, retencji i transferu. Nie podnoś limitów na ślepo.
- Replacement enrollment, fencing, routing, cutover i bezpieczne wycofanie starej repliki.
- Selektywne egzekwowanie limitów przestrzeni.
- Kompletna konfiguracja tenanta przechowywana w Git.
- Pozostałe wymagania MVP z autorytatywnej specyfikacji.

Nie uznawaj mechanizmu za produkcyjny bez niezależnej weryfikacji. Nie usuwaj źródeł i nie uruchamiaj writerów na podstawie samego skopiowania danych lub pozytywnego skanu.

## 4. Nienaruszalne zasady architektury

- Provider agnostic, price first. Dostawcy mają konkurować o nas ceną, migracja ma być możliwie prosta.
- Dwie niezależne pełne kopie Git i dwa permanentne kontenery danych per tenant. Tymczasowy izolowany staging jest dopuszczalny; żadnej trzeciej stałej kopii, dodatkowych permanentnych kontenerów i zbędnych magazynów.
- Nie uzależniaj MVP od LFS, S3 ani innego zewnętrznego magazynu obiektów.
- Zachowaj E2EE, niezależną kontrolę integralności, ochronę przed rollbackiem, obowiązkową siedmiodniową retencję logiczną i wszystkie uzgodnione gwarancje bezpieczeństwa. Fizyczna WORM przeciwko pełnemu root/provider nie jest obowiązkowa w MVP; stosuj ją, gdy nie pogarsza całkowitego kosztu. Nie myl retencji logicznej z fizyczną niezmiennością.
- Nie uruchamiaj płatnych zasobów. Bez produkcyjnej migracji, destrukcyjnej naprawy lub niebezpiecznego cutover bez zgody właściciela.
- Nie zmieniaj uzgodnionych wymagań architektonicznych bez zgody właściciela.

## 5. Prostota i samodzielna obsługa bez AI

Prostota architektury, czytelność kodu i możliwość samodzielnego diagnozowania oraz naprawiania awarii przez właściciela są obowiązkowymi kryteriami odbioru MVP, a nie zadaniami na później.

Preferuj natywne mechanizmy Git, Syncthing, Gitea, Linux i Kubernetes. Nie twórz dodatkowych usług, warstw abstrakcji, protokołów ani trwałego stanu, jeśli istniejące mechanizmy wystarczają. Upraszczaj mechanizmy, ale nigdy gwarancje bezpieczeństwa. Zapewniaj czytelne kody błędów, praktyczne instrukcje diagnostyczne i testy rzeczywistych awarii. Właściciel ma móc utrzymywać ten projekt bez AI.

Każdy PR powinien wyjaśnić: co uproszczono lub dlaczego uproszczenie byłoby niebezpieczne, jak człowiek samodzielnie odtworzy i zdiagnozuje awarię, czego jeszcze nie zweryfikowano.

## 6. Organizacja implementacji

- Preferuj duże, spójne i sensowne przyrosty implementacji zamiast wielu drobnych PR-ów. Tylko jeden otwarty implementacyjny PR naraz.
- Pilnuj konfliktów. Sam je rozwiązuj. Nie odrzucaj równoległych zmian. Przed każdą aktualizacją ref sprawdzaj dokładny main i head PR-u, stosuj expected-head CAS, nigdy force push starego stanu.
- Nie scalaj PR-u przed potwierdzeniem pełnego CI dla jego dokładnego aktualnego commitu. Jeśli właściciel wcześniej scali PR, sprawdź rzeczywiste wyniki i napraw ewentualne regresje.
- Aktualizuj specyfikację MVP, kryteria odbioru, instrukcję odzyskiwania, założenia kosztowe oraz dokumentację komponentów w tym samym PR odpowiednio do zmian. Ważne decyzje właściciela zapisuj w ADR; nie zmieniaj zaakceptowanych ADR bez jego zgody.
- Nie przedstawiaj eksperymentów, symulacji ani rozpoczętych testów jako ukończonej funkcjonalności produkcyjnej.
- Nie pytaj o zgodę na każdy kolejny drobny krok. Implementuj możliwie duży sensowny zakres w ramach jednej sesji, a na końcu przedstaw konkretne podsumowanie faktycznie wykonanej pracy, stan CI i ograniczenia.

## 7. Długość sesji i dalsza kontynuacja

Pilnuj długości kontekstu. Jeżeli masz wiarygodny licznik, alarmuj już przy około 50%. Jeżeli nie masz licznika, nie wymyślaj procentów. Proaktywnie wybieraj moment na zmianę sesji po sensownym przyroście implementacji.

Przed przekazaniem pracy **zaktualizuj ten dokument w tym samym aktywnym PR**: zastąp sekcję 2 bieżącym stanem main, otwartych PR-ów i ich head SHA, wynikami CI, zakończonymi pracami, ryzykami i blokerami; uzgodnij sekcję 3 z aktualną specyfikacją. Zachowuj stałe zasady, nie doklejaj kolejnych kopii całego promptu. Nie zapisuj sekretów. Jeśli ostatnie wyniki CI pojawią się po zapisaniu stanu, nowa sesja musi sprawdzić je bezpośrednio w GitHub.

Podaj użytkownikowi krótki prompt odwołujący się do tego dokumentu oraz ewentualnie otwartego PR-u, jeśli aktualizacja dokumentu nie jest jeszcze na main. Nie wymagaj kopiowania całej historii rozmowy.

**Kontynuuj implementację.**
