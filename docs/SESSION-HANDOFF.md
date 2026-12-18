# Kontynuacja implementacji GettingThingsMarkdown (GTMD)

Repozytorium: https://github.com/tometchy/GettingThingsMarkdown

Ten dokument jest trwałym promptem do kolejnej sesji. Przeczytaj go w całości i wykonaj zadanie, nie tylko streszczaj dokumentu. Stałe zasady są zgodne z AGENTS.md i zaakceptowanymi ADR-ami; autorytatywna specyfikacja produktu pozostaje w docs/MVP-SPECIFICATION.md. Sekcja aktualnego stanu jest punktem odniesienia, nie gwarancją aktualności.

## 1. Na początku obowiązkowo przeczytaj

- [AGENTS.md](../AGENTS.md)
- [docs/MVP-SPECIFICATION.md](MVP-SPECIFICATION.md) — autorytatywna specyfikacja całego MVP.
- [docs/MVP-DELIVERY.md](MVP-DELIVERY.md) — obowiązkowe bramki trzech etapów.
- [docs/mvp-acceptance.md](mvp-acceptance.md)
- [docs/pricing.md](pricing.md)
- [docs/recovery-runbook.md](recovery-runbook.md)
- [infrastructure/storage-health/WITNESS.md](../infrastructure/storage-health/WITNESS.md)
- [Zaakceptowane ADR-y](adr/README.md) i wskazane w nich decyzje.

Sprawdź aktualny main, wszystkie otwarte PR-y, ich dokładne head SHA, konflikty i rzeczywiste wyniki CI. Nie zakładaj, że stan repozytorium nie zmienił się od ostatniej sesji. Pracuj bezpośrednio w repozytorium GitHub, twórz rzeczywiste commity, testy i pull requesty. Nie ograniczaj się do proponowania kodu w rozmowie.

## 2. Aktualny stan prac — punkt kontrolny 2026-12-18

- Etap 1: PR #63 scalony, main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, push CI 47559946086 10/10 PASS. Odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch mvp/stage-2-backend. Main unchanged. Prior exact HEAD 5915177b51ffbf282a775646e02258997afaac8b [CI 50143419685](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50143419685) **10/10 PASS**; native remount, resealing, immutable four Secret UIDs, reservation, actual two gated Pods, safety and rootless preview confirmed. No running writers.
- Existing development flow: Git-only registration/verification/resend/login/password changes via two role-local native Git/age/LVM replicas and signed accountWatermark; actual restricted SSH, separate role signatures, native SMTP recovery (including lost ACK), real quorum, three original final PVs, native stopped Sync paired checkpoint and promoted History, two exact gated Pods. One disposable runner/kernel, not independent providers. No AppDb in new mode; preview AppDb/accounts.sqlite and legacy backup remain.
- New development batch: exact gated Pod UIDs/digests, original namespaces/PVC/PV/LV, empty CRI, native stopped checks, independent strict startup records published, atomic consumption of signed admission reservation into epoch 1. Narrow host mTLS initial permit action and real role-local permit publication with exact signed paired proof check, no gate release. The receipt is historical, not routing authority. Tests exercise stale/missing/substituted pair, native mount/device and UID, lost CAS response, CLI retry, originally empty leases and initial permit. Local Python real-signature fixture CAS 3/3, recovery-witness 21/21, witness-api 9/9 (existing run), sync-startup-record 9 PASS/1 root-only skipped, history-startup 7/7, lvm-mount-binding 6/6, local-lvm-fence 8/8, namespace-fence 6/6 and writer-fencing 10/10. New native integration test requires full exact-head CI; inspect the actual integrated HEAD and run rather than trusting this checkpoint.
- No new resident service, permanent replica, requirements, paid resources or price change. No local Kubernetes/LVM/root tests (executor non-root and no Docker/Podman/kubectl); repository files fetched directly by GitHub connector, edited/tested locally and published via expected-head Git object CAS.
- Remaining: real runtime credentials/config derived from committed record and native Sync config, sustained host permit issuance and restricted release, actual in-Pod mount preflight, routing and genuine E2EE sync; live account state operations, AppDb removal, selective quota/retention/purge, SMTP dual import/cleanup, billing/Stripe/admin, cross-provider HA and replacement, IAM/observability/recovery/cost. No independent-provider production evidence, no sales charges. Do not merge until all gates pass and then verify main.

### Szacunkowy postęp etapu 2 — 40%

Scores per MVP-DELIVERY.md: Git-only config/routing/koordynacja/DB 50%; selective quota/retencja/purge 50%; SMTP/billing/admin 50%; independent domains/HA/failover/storage 25%; IAM/observability/secrets/security/runbook/cost 25%. Mean 40%, previous 40%, delta 0 p.p., formal 0/5 accepted. New implementation not yet exact-head native-CI verified and does not close a functional gate.

## 3. Następne priorytety

1. Verify main/head/open PR and actual exact-head CI, especially new native account HTTP E2E, safety and the startup/permit proof flow. Fix any concrete failure without lowering guarantees.
2. Finish the live path: use actual committed runtime config, ensure durable/sustained independent host permit renewal, use a distinct restricted gate-release actor and native scheduler for exact consumed identities only, verify physical mounts and strict startup inside running Pods, actual routing and encrypted synchronization. No broad policy unlock, manual gate removal, account_pre_enrollment bypass, or activation based on readiness/receipt alone. Test crash/retry and wrong UID, mount, workload, config and expiry. Gated proof scope is not a general recovery bypass.
3. Dokończ live account operations, AppDb/accounts.sqlite and legacy backup removal, selective quota, retention/purge/reauth/cancel/hold, SMTP cleanup/antyspam, billing/Stripe/admin, storage/autoscale, independent secret recovery and actual failover/replacement/cutover/scrub, IAM/observability/runbook. Independent providers need independent evidence; no paid resources. Close all MVP-DELIVERY gates only on actual tests.
4. Continue this SAME draft. Merge only after all acceptance criteria and exact-head green CI, confirm post-merge green CI on main and working functionality. Update this handoff and provide full copy-ready prompt if continuation is needed.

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

### Kontrakt sesji nastawionej na rezultat

Stosuj sekcję Outcome-driven sessions and progress reporting w AGENTS.md.
Najpierw wybierz rzeczywistą ścieżkę end-to-end i jej warunek sukcesu.
Implementuj połączone elementy aż do działającej funkcji lub rzeczywistego
blokera; nie kończ sesji na kolejnym izolowanym mechanizmie lub raporcie.
Cel sesji to cały pozostały etap, nie pojedynczy przyrost. Pracuj możliwie
długo, preferuj 30 minut lub więcej, jeśli środowisko pozwala. Grupuj
powiązane zmiany, szybkie testy i dokumentację przed jednym zintegrowanym
pushem; pełne CI po ukończeniu zakresu. Wcześniejsza celowana walidacja
jest dopuszczalna dla rzeczywistej blokady. Nie wyłączaj wymaganych
workflow i nie anuluj długich testów drobnymi pushami. Podczas CI kontynuuj
inne możliwe prace. Bez osłabiania gwarancji i bez obietnic pracy w tle.
Przy blokadzie dokumentuj dowód i kontynuuj inne możliwe zadanie z bramek.
Na końcu każdej sesji podaj aktualny i poprzedni przybliżony procent etapu,
delta w p.p., oceny bramek, konkretny rezultat, CI i blokery; zaktualizuj
sekcję 2 przed zakończeniem. 100% dopiero po merge i zweryfikowanym main.

## 7. Długość sesji i dalsza kontynuacja

Pilnuj długości kontekstu. Jeżeli masz wiarygodny licznik, alarmuj już przy około 50%. Jeżeli nie masz licznika, nie wymyślaj procentów. Nie kończ sesji jedynie z powodu ostrzeżenia o kontekście, małego commita ani rozpoczęcia CI. Kontynuuj do końca etapu lub rzeczywistego limitu uniemożliwiającego dalszą bezpieczną pracę; wtedy zabezpiecz spójny przyrost i opisz konkretny bloker.

Przed przekazaniem pracy **zaktualizuj ten dokument w tym samym aktywnym PR**: zastąp sekcję 2 bieżącym stanem main, otwartych PR-ów i ich head SHA, wynikami CI, zakończonymi pracami, ryzykami i blokerami; uzgodnij sekcję 3 z aktualną specyfikacją. Zachowuj stałe zasady, nie doklejaj kolejnych kopii całego promptu. Nie zapisuj sekretów. Jeśli ostatnie wyniki CI pojawią się po zapisaniu stanu, nowa sesja musi sprawdzić je bezpośrednio w GitHub.

**Obowiązkowa decyzja właściciela (2026-12-03): zawsze, gdy rekomendujesz rozpoczęcie nowej sesji, w tej samej odpowiedzi podaj od razu kompletny prompt gotowy do skopiowania.** Nie odsyłaj do wcześniejszego promptu i nie czekaj na dodatkową prośbę. Najpierw zaktualizuj stan w tym dokumencie, a w prompcie wskaż otwarty PR, jeśli najnowsza wersja nie jest jeszcze na main. Prompt ma zachować wszystkie dotychczasowe zasady, w tym obowiązek podawania kolejnego promptu. Nie wymagaj kopiowania całej historii rozmowy.

### Gotowy wzorzec promptu

```text
Kontynuuj implementację GettingThingsMarkdown:
https://github.com/tometchy/GettingThingsMarkdown

Przeczytaj w całości AGENTS.md oraz docs/SESSION-HANDOFF.md i wykonuj wszystkie zawarte w nich instrukcje. Sprawdź również otwarte PR-y, ponieważ najnowsza wersja dokumentu może znajdować się jeszcze w niescalonym PR-ze.

Pracuj bezpośrednio w repozytorium. Celem tej sesji jest ukończenie całego pozostałego etapu; przechodź przez kolejne bramki bez przerywania po małych poprawkach. Pracuj możliwie długo (30 minut lub więcej, jeśli środowisko pozwala). Preferuj checkout i terminal, jeśli są dostępne. Wybierz najwyższy priorytet funkcjonalny z aktualnego handoff, doprowadź go do działającej ścieżki end-to-end z testami i od razu wykonuj następne możliwe prace w tym samym PR. Grupuj kod, testy i dokumentację; domyślnie jeden zintegrowany push przed pełnym CI, wcześniejsza celowana walidacja tylko przy rzeczywistej potrzebie. Nie wyłączaj checków ani nie osłabiaj asercji. Nie kończ dlatego, że CI trwa; kontynuuj niezależną implementację. Jeżeli rzeczywisty limit uniemożliwia ukończenie etapu, dostarcz największy bezpieczny spójny zakres i podaj konkretną przyczynę. Zachowaj wszystkie wymagania bezpieczeństwa i bramki. Na końcu każdej sesji podaj przybliżony procent ukończenia aktualnego etapu według MVP-DELIVERY.md, poprzedni wynik, zmianę, dowody i blokery. Zapisz ocenę w SESSION-HANDOFF. Etap zamyka dopiero merge i zielone CI oraz działanie na main.

Pilnuj długości kontekstu. Przed przejściem do kolejnej sesji zaktualizuj docs/SESSION-HANDOFF.md. Zawsze, gdy rekomendujesz rozpoczęcie nowej sesji, w tej samej odpowiedzi podaj kompletny prompt gotowy do skopiowania, umożliwiający płynną kontynuację prac z zachowaniem wszystkich dotychczasowych ustaleń.
```

Uzupełnij wzorzec o bieżący PR, jeśli istnieje. Nie zmieniaj stałych zasad.

**Kontynuuj implementację.**
