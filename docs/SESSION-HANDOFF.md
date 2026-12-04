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

- Main bazowy: c9fd6ae65c09a44460d804f076f2f8d90e1dd6ca. PR #62 scalony, head 41a25699ccb5b404261b48ac675ae2613df71c33, CI [47332691717](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47332691717) 7/7. Main push CI 47344136752: 7/7 PASS. PR #61 CI 47322176030 7/7 (native SIGKILL, signed staging/mTLS, dwa ext4 LV, native Device ID i reconnect). Stop proofs i obserwacje Kubernetes w zintegrowanym LVM fixture syntetyczne. #62 --verify-prepared-sync bez klucza receipt, bez aktywacji; real LVM test PASS.
- Nowa decyzja właściciela: trzy duże PR-y integracyjne, nie dziesiątki drobnych. Czytaj [MVP-DELIVERY.md](MVP-DELIVERY.md) oraz ADR-0003. Aktywny PR #63, branch `mvp/stage-1-owner-preview`: etap 1. Pierwszy head 98c6654ff8a1284c3e860c32726377fa64e8cbb6 CI 47345469770 7/7. Kolejny commit: per-account native home i klucz, jawne generowanie/eksport/import i potwierdzenie przed pairing, test clean profile i odmowy nadpisania; CI najnowszego head do sprawdzenia. Kolejny commit: rzeczywisty OwnerPreviewSmoke w istniejącym images job, kod klienta .NET (bez UI), rejestracja/login, native pairing, dwie wersje Markdown w obu Git, clean-profile import i restore history API. Weryfikacja hash blobów, cleanup native decrypt po anulowaniu. Następny commit: zakładki desktop, edytor create-only i wykrycie zmiany od otwarcia, nie śledzi symlinków w listowaniu, graceful native shutdown z fallback. Dodatkowo preview automatycznie zestawia port-forward tylko w kind-gtm dla bieżącego konta i loopback API, bez manualnego expose-sync; test używa tej samej ścieżki. Dodatkowo backend development create-once gtm-vault przez istniejący writer,
dual Git, retry i konflikt (test real Git). Podłączono niezależny recovery code, HKDF/AES-GCM vault bound UUID, real unwrap i dual Git ACK przed pairing; testy kryptografii, wrong code i unauthorized API, OwnerPreviewSmoke sprawdza gtm-vault w obu Git. CI poprzedniego head a7dd847e: 6/7 PASS, images w toku; nowy CI do sprawdzenia. Head 4ce3c0f1: CI 47363544391 .NET PASS, images/E2E jeszcze w toku. Kolejny commit: preview tab flow, blokada zmiany skonfigurowanego folderu, lokalne płatności wyłączone, status, test trial/automation oraz OWNER-PREVIEW.md. Nadal brak pełnego sejfu (mail keys/generacje/rollback/PDF), dowodu E2E i ręcznego odbioru UI. Następnie sprawdź exact-head images i napraw wszystkie błędy testu przed dalszą rozbudową. Dalsza praca, także po zmianie sesji, ma trafiać do TEGO SAMEGO PR aż do spełnienia kryteriów etapu 1.
- Istniejące prymitywy: #60 LVM pair guard i Git/age placement; #59 kind paired binding; #58 split tmpfs, idle SIGKILL; #54 CAS main/checkpoint; #57 /proc i port guard. #48–52 Git/age, RO LVM, native reconnect, świadectwa Witness, generation binding, startup record, frozen anchor, pełne refs. Limity checkpointu: 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych. Brak produkcyjnego remount/capture, native semantic proof, fizycznej niezależności dostawców, replacement enrollment i cutover. Gitea i konfiguracja techniczna development.

## 3. Następne priorytety

Realizuj checklistę trzech etapów w MVP-DELIVERY.md. Najpierw etap 1: doprowadź pełną ścieżkę właściciela (lokalny backend, rejestracja, klient, sync, edycja, historia i odzyskanie plików, niezależny klucz recovery) do rzeczywistego testowalnego produktu. Sprawdź bieżący stan kodu i wykorzystaj istniejące funkcje zamiast budować drugi produkt. Nie wracaj do osobnych PR-ów dla kolejnych elementów storage. Wszystkie poprawki, testy i dokumentacja etapu 1 pozostają na tej samej gałęzi; po zielonym CI nie scalaj przed odbiorem całego etapu.

Etap 2: pełny backend zgodnie z §5–18 i kryteriami akceptacji, w tym Git-only tenant state, selective quota, retention/purge, SMTP, billing, recovery A↔B, replacement enrollment, fencing, routing, cutover, storage i realna niezależność. Etap 3: platformy klienta, UI, pakiety, PL/EN i pełny odbiór. Bez porzucania wymagań. Nie uruchamiaj produkcji bez zgody.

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

- Trzy duże etapy z MVP-DELIVERY.md, docelowo jeden PR na etap. Tylko jeden aktywny PR. Zmiana sesji NIE kończy etapu; kontynuuj tę samą gałąź aż do spełnienia jego kryteriów.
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
