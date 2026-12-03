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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-03

- Main przed kolejnym PR: 63cbdf5839a18049bf4812eaff4c8c9fe43827d5. PR #53 scalony, dokładny head eccb1b57dcb8cb0c6a1a1eb82d1be0d68a9fe7df. CI [47107499974](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47107499974) 6/7; images nie przeszedł encrypted native reconnect (git fsck exit 8 przed CAS z założoną wcześniej blokadą). Pierwszy head #53 przeszedł encrypted native reconnect.
- Aktywny przyrost `mvp/checkpoint-lock-regression`: realny plik .lock zakładany wyłącznie w chwili update-ref --stdin, nie przed fsck, aby testować rzeczywistą transakcję. Przyczyna exit 8 nie jest niezależnie potwierdzona. Dwa testy mieszanych manifestów po przerwaniu transakcji: tylko main albo tylko gtm-tenant na nowym commicie; replikacja i load muszą odmówić, refs i witness pozostać bez zmian. Usunięcie łańcucha wyjątku Git ujawniającego polecenie/ścieżki. CI nowego head oczekuje; sprawdź otwarty PR i dokładne wyniki. Nie ma zmiany cen ani osłabienia fsck/retencji.
- #53: jawne --preserve-uncommitted na dotychczasowej ścieżce capture RO; wspólny commit main i checkpoint w jednym CAS, replikacja obu bez pośredniego anchor, zachowanie źródeł. Nie gwarantuje atomowości po utracie zasilania w środku commit.
- #48–52: realny Git/age, RO LVM, native reconnect, świadectwa Witness (stop proofs w fixture syntetyczne), generation binding, startup record, frozen anchor, niezależne podpisy, pełne refs. #51 CI 46727078365 7/7, #52 CI 47103573309 7/7. Nadal nie dowodzą fizycznej niezależności dostawców ani pełnego crash recovery.
- Limity deweloperskie checkpointu: 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych. Brak produkcyjnego remount/capture, weryfikacji semantycznej natywnej bazy po crash, mountów docelowych i cutover. Gitea i konfiguracja techniczna oraz logical history pozostają sprawdzonymi prymitywami development.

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
