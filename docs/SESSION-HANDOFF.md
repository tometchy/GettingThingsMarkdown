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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-21

- Etap 1: PR #63 scalony, main `b5aa061c2b71ebaf774a5f7df392b9dc033ec71b`, push CI 47559946086 10/10 PASS. Odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch `mvp/stage-2-backend`. Main unchanged. Prior exact HEAD `1307bb873a97d229a9c690ee4bb343ee7747ebbc` [CI 50305180195](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50305180195) **10/10 PASS**, including native storage-controller-kind. Real native pre-writer dual Git/age/HTTP, gated UIDs, three mounted devices, strict startup record publication, atomic consumption, immutable real runtime TLS/credentials and independently signed permits verified.
- Session integration: `9e41cbe7e182ddb76858baeea30292e63568874c` [50486743460](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50486743460) 9/10, native failed direct ctr import. Exact gated pair view, native signed mount/task/lease renewal, distinct scoped releaser for only the original Pod UID/resourceVersion gates, private History Service and strict NetworkPolicy, optional role-local systemd renewal timer.
- `58432d3386921f58452b5c348569a94a323acb91` [50488166426](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50488166426) 9/10, native image import and gate release passed; live renewal failed on pinned account Git read. Native kind docker-archive import with digest/config/CRI verification; read-only unchanged account validated independently on both running hosts, immutable signed account watermark.
- `b424ab8bcef38cc1fab139ca4d17bfee7158dd44` [50504680005](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50504680005) 8/10 (safety/native Git path canonicalization). Resumable private --start-initial-writers, with explicit checkpoint-bound History host promotion and explicit receipt digest confirmation after arranging independent local timers; generic account epoch 1 permit route bypass rejected.
- `104f898f0ac0004c77a8b2fa1ddcf7f91730ecca` [50506222985](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50506222985) 9/10: Git 2.56/common-dir fix passed safety and native pinned UID/GID 1000 preflight. Native scheduled path reached actual containers, History Running, Sync terminated Error (account_initial_start_runtime_timeout). Same data LV .gtmd-runtime worker path, protected root ownership retained, exact first vault genesis and dual vault CAS groundwork.
- `21b0a71391c66b13a813205f96190aca3d3e7872` [50510237703](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50510237703) 9/10: safety and images green, native failed early private scan account_live_append_scan_failed, before account HTTP/native writer startup. Fixed missing info/exclude for empty Git template and added strict runtime startup diagnostics. Closed first live append anchor with independent signed complete native Git fsck/pack/manifest scans, existing witness CAS on unchanged original admission and account watermark; authenticated /api/vault first opaque ciphertext dual CAS + signed anchor and exact retry. No arbitrary live mutation.
- `853591a96f96ffe1b631e44b31ca9fc6081f9186` [50898972393](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50898972393): **9/10 PASS, native storage-controller-kind job 157114221394 FAIL** (2026-12-21 21:39 UTC). Real UID/GID 1000 private RO full Git fsck and exact create-only retention CAS preflight passed. Actual HTTP/SMTP recovery, password change, both native preparations/checkpoint, exact reservation/binder and gated Pod UIDs, atomic consumption/scoped permits, release, actual scheduled original pair, CRI task data/trust mount checks, both strict startup records and HTTPS Gitea initialization passed at 21:37:19 UTC. Both Pods observed Running. First failing assertion: native integrity scanner has no successful scan; old fixture queried both metrics endpoints from Sync node and did not distinguish reachability from scan health. Vault, real E2EE transfer, live append CAS and paired retention were not reached. The earlier bind failure reproduced locally: Linux bind from a parent-namespace FD after unshare returns EINVAL. Re-pin within private cloned namespace via O_NOFOLLOW, compare held inode/dev/ownership, native remount RO/noexec/nosuid/nodev and drop to role UID; no root Git or extra copy. Closed --confirm-live-retention uses existing exact signed witness ticket + same role-local pinned writable root only for create-only CAS of protected ref; independent full scans and existing anchor CAS start logical seven days only once both roots confirmed. Exact lost ACK safe; no manual deletion, release or purge. Local fast safety tests 18/18 account-admission, 15/15 git-integrity, 8/8 retention, 10/10 writer-fence, 21/21 witness, 9/9 witness API, compileall and isolated namespace regression PASS.
- Next integrated batch: native fixture now probes each scanner from its own exact node network namespace (not arbitrary cross-node access); requires both positive scan timestamps and info health, preserves isolation and adds closed per-role transport/status and scanner-state/reason diagnostics. Root cause of the earlier metrics timeout is not conclusively known; exact-head native re-test required. Authenticated Git-only GET /api/storage/logical-history independently measures both original hosts at the signed current generation. Unique ciphertext blob bytes only over main + protected roots, no mail/vault/config or physical/redundant bytes. Role-local pinned private RO meter, exact account/anchor/runtime/permit bindings, independent signatures, matching results and unchanged anchor; no state mutation. Explicit generation/asOfUnix, representation, quotaBytes/overQuota and admissionEnforced=false. Development local 3/min per peer, not distributed production abuse control. Local actual Git meter 10/10, signed account-admission 19/19, current regression git-integrity 15/15, retention 8/8, writer-fence 10/10, witness 21/21, witness API 9/9, storage-budget 1/1 (93/93 total Python tests), compileall and nested user/mount namespace RO/RW/measurement PASS; exact-head .NET and new native E2E require CI. Public tenant status remains Pending and now states that public device routing is not authorized, without falsely claiming private writer startup has not begun. Native fixture includes both API results checked against signed actual native roots. No hard quota or third data copy.
- Public alias/device routing, live account update, AppDb removal, safe live reconfiguration/checkpoint/restart, selective quota/retention/purge, SMTP dual import/cleanup, billing/Stripe/admin, cross-provider HA and replacement, IAM/observability/recovery/cost and real independent-provider tests remain open. No paid resources or actual sales charges.

### Szacunkowy postęp etapu 2 — 40%

Scores per MVP-DELIVERY.md: Git-only config/routing/koordynacja/DB 50%; selective quota/retencja/purge 50%; SMTP/billing/admin 50%; independent domains/HA/failover/storage 25%; IAM/observability/secrets/security/runbook/cost 25%. Mean 40%, previous 40%, delta 0 p.p., formal 0/5 accepted. Native gated permits, actual released/scheduled pair, exact task mounts, strict startup and History HTTPS proven at 853591a; native scanner observability, public vault, live sync and native paired retention remain unverified. Public routing and full admission remain incomplete. No double-counting of isolated mechanisms.

## 3. Następne priorytety

1. Verify main/head/open PR and actual new exact-head CI, especially storage-controller-kind, safety, images and rootless-preview. Native released original pair and actual mounts now proven at 853591a; resolve the remaining scanner health/metrics failure, then verify private real E2EE transfer, vault, live append anchor, actual dual retention and independent logical-history API. Fix any concrete failure without lowering guarantees or cancelling valuable tests. Native runtime logs and signed host proofs must prove actual tasks, mount identity, strict in-Pod startup, private Gitea TLS and genuine E2EE sync plus sustained renewal.
2. Finish public route and live account operations: verify authenticated live reads, signed account/generation update CAS with concurrent writer coordination, verify the newly implemented first live append anchor/public vault, safe checkpoint/restart and fencing, app-level authenticated pairing/routing/alias activation only on actual safe readiness, remove AppDb/accounts.sqlite and legacy backup. Do not equate private direct fixture pairing with the actual public device API. Verify timer health, actual network enforcement and independent host operation; no manual gate removal or pre-enrollment bypass.
3. Dokończ selective quota, retention/purge/reauth/cancel/hold, SMTP cleanup/antyspam, billing/Stripe/admin, storage/autoscale, independent secret recovery and actual failover/replacement/cutover/scrub, IAM/observability/runbook. Independent providers need independent evidence; no paid resources. Close all MVP-DELIVERY gates only on actual tests.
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
