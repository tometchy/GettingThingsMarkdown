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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-04

- Main przed kolejnym PR: 761fb78b217a8239ca80142ce09067011d301bd4. PR #58 scalony, head 9f884c788b6ffa2d957b0541fbb60ed3438d4be4, CI [47131046587](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47131046587) 7/7. Images PASS: dwa realne tmpfs, oba przypadki braku pojemności przed zapisami, native home i live ciphertext na odrębnych FS, SIGKILL po idle, live/tombstone/stale reconnect 1/1/1, activationAllowed=false. #57 CI 47122832062 również 7/7.
- Aktywny branch `mvp/paired-repair-allocation`: wspólny allocator dla Sync z dwiema zapisanymi PVC sprawdza dokładny stary zestaw, wybiera dwa różne static PV na tym samym zdrowym węźle, rezerwuje deterministyczny primary i -live, ponawia bez kasowania, dopiero po obu Bound przypina targetPvcUid i targetLivePvcUid w istniejącym freeze CAS. History i legacy single-volume staging nadal jedna ścieżka. Admission pozwala -live tylko dla Sync. Testy allocator, witness i real kind binder rozszerzone, CI nowego head oczekuje. Nie scalaj bez pełnego CI. Następnie przypnij obie rzeczywiste fizyczne LV/mounty do tej pary i zintegruj stage_runner z istniejącą split restore, ponowną kontrolą mount/witness przed i po zapisie; signed ticket nadal primary Git PVC, nie activation. Bez nowego protokołu, usług, trzeciej kopii lub zmian cen.
- #54 CI 47109292507 7/7: wspólny CAS main i checkpointu, replikacja bez pośredniego anchor, zachowanie źródeł, native lock i mieszane manifesty. #55 real SQLite WAL i odczyt commitowanego rekordu tylko na izolowanej kopii; parser blokuje orphan sidecars. #57 rozwiązał regresję fixture (direct worker, /proc, port guard); przyczyna pierwotnej zmiany home nieudowodniona. Nie ma dowodu power loss ani active-write crash.
- #48–52: Git/age, RO LVM, native reconnect, świadectwa Witness (stop proofs w fixture syntetyczne), generation binding, startup record, frozen anchor, niezależne podpisy, pełne refs. Limity checkpointu: 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych. Brak produkcyjnego remount/capture, semantycznej walidacji native index, fizycznej niezależności dostawców, pełnej autoryzacji mountów, replacement enrollment i cutover. Gitea i konfiguracja techniczna oraz logical history pozostają sprawdzonymi prymitywami development.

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

**Obowiązkowa decyzja właściciela (2026-12-03): zawsze, gdy rekomendujesz rozpoczęcie nowej sesji, w tej samej odpowiedzi podaj od razu kompletny prompt gotowy do skopiowania.** Nie odsyłaj do wcześniejszego promptu i nie czekaj na dodatkową prośbę. Najpierw zaktualizuj stan w tym dokumencie, a w prompcie wskaż otwarty PR, jeśli najnowsza wersja nie jest jeszcze na main. Prompt ma zachować wszystkie dotychczasowe zasady, w tym obowiązek podawania kolejnego promptu. Nie wymagaj kopiowania całej historii rozmowy.

### Gotowy wzorzec promptu

```text
Kontynuuj implementację GettingThingsMarkdown:
https://github.com/tometchy/GettingThingsMarkdown

Przeczytaj w całości AGENTS.md oraz docs/SESSION-HANDOFF.md i wykonuj wszystkie zawarte w nich instrukcje. Sprawdź również otwarte PR-y, ponieważ najnowsza wersja dokumentu może znajdować się jeszcze w niescalonym PR-ze.

Pracuj bezpośrednio w repozytorium. Kontynuuj implementację zgodnie z aktualnym stanem prac i wszystkimi zapisanymi zasadami.

Pilnuj długości kontekstu. Przed przejściem do kolejnej sesji zaktualizuj docs/SESSION-HANDOFF.md. Zawsze, gdy rekomendujesz rozpoczęcie nowej sesji, w tej samej odpowiedzi podaj kompletny prompt gotowy do skopiowania, umożliwiający płynną kontynuację prac z zachowaniem wszystkich dotychczasowych ustaleń.
```

Uzupełnij wzorzec o bieżący PR, jeśli istnieje. Nie zmieniaj stałych zasad.

**Kontynuuj implementację.**
