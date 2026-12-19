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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-19

- Etap 1: PR #63 scalony, main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, push CI 47559946086 10/10 PASS. Odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch mvp/stage-2-backend. Main unchanged. Prior exact HEAD 1307bb873a97d229a9c690ee4bb343ee7747ebbc [CI 50305180195](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50305180195) **10/10 PASS**, including native storage-controller-kind, safety, images, rootless-preview and all other jobs. Actual native gated UIDs, three mounted devices, strict startup record publication, atomic consumption, immutable real runtime TLS/credentials and independently signed permits verified.
- Development batch 9e41cbe7e182ddb76858baeea30292e63568874c [CI 50486743460](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50486743460): guarded exact pair view for released/scheduled Pods with Node UID check, no change to ordinary pre-writer empty CRI guard; independent role-local handoff-renew validates consumed receipt, native LV/PV/PVC/Pod, approved kubelet bind alias and actual CRI task PID/cgroup/mountinfo and same read-only trust inode. Role publication proof includes runtimeVerified. Separate RBAC/CEL releaser (no public API credential) creates restricted NetworkPolicy/private History Service and removes only original gates with UID/resourceVersion tests, obtaining both current proofs/leases, retrying partial ACK safely. Native scheduler alone binds; no broad policy unlock, exec, replacement or direct nodeName edits. Optional local one-shot systemd timer, no resident service. First epoch only, current original anchor, no ordinary live restart after mutation or public routing.
- Native storage-controller-kind failed **before actual new writer Pods ran**, at the direct ctr OCI image-archive import; earlier jobs safety, infrastructure, storage-lvm, rootless-preview, both desktop architectures, browser, dotnet passed. Final result 9/10 PASS; images completed successfully including actual desktop/dual Git recovery and SMTP STARTTLS. Only storage-controller-kind failed. Follow-up uses native kind docker-archive import on exact nodes, checks archive config hash against prepared image ID, imported manifest digest and config, and verifies CRI resolves the exact digest alias. Native fixture includes real gate release/strict startup/physical running mounts, actual synthetic native receiveencrypted client transfer, matching Git ciphertext and independent local decryptions, and sustained renewal. Do not claim these assertions passed until actual exact-head CI.
- Follow-up exact head 58432d3386921f58452b5c348569a94a323acb91 [CI 50488166426](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50488166426): 9/10 PASS including images, rootless-preview and safety. Native storage-controller-kind job 155784714159 FAIL: import succeeded, native HTTP, SMTP recovery, password change, both native preparations/checkpoint, gated UIDs, atomic CAS and scoped permit assertions passed, gate release returned success; next live renewal failed at live_renewal_host_account_live_git_read_failed (no actual paired runtime mount proof or real E2EE transfer confirmed yet). This batch fixes archive transport and adds the closed first-epoch live account read: both original role hosts independently verify signed historical admission/current anchor and immutable account watermark, exact running task and current permit, pin every Git directory component without symlinks/extra mounts, read only the anchored gtm-tenant ref using UID/GID 1000 with cleared groups/capabilities and bounded output/time, verify the decrypted record and recheck identity. Coordinator compares both records and signed watermark, permits only lease churn, and serves unchanged authenticated account/login while encrypted main advances. Mutation and public routing still fail closed. Native fixture tests these actual API calls after live encrypted sync. Fast account-admission 11/11 PASS, writer-fence 10/10 PASS, witness-api 9/9 PASS, recovery-witness 21/21 PASS, sync-startup-record 9 PASS / 1 skipped, compileall PASS; exact-head native verification required.
- Previous development batch connects existing private operator steps into resumable --start-initial-writers: exact pre-checkpoint generation, immutable settings/TLS/seeds, distinct coordinator/approver/creator/releaser credentials. After explicit role-local native preparation, the command seals the checkpoint. If History's local checkpoint-bound promotion is outstanding, it returns account_initial_history_promotion_required without admission; the trusted host operator performs the existing root-only promotion and repeats the same input. Once both native roles prove readiness, it reserves, creates exactly two gated Pods, consumes signed proofs and publishes initial permits, returning the receipt digest without release. After both independent local renewal timers are arranged, explicit confirmation of that same digest releases gates and requires both signed actual mount proofs within a bounded wait. No public route, replacement, new service, permanent replica or price change. Native fixture calls it from consumed state and compares real mount proofs. Fast fixture covers actual signed witness snapshots/order, exact retries, invalid digest/generation/material, pinned relative Git read and bounded output; 14/14 account-admission PASS, 10/10 writer-fencing PASS, 9/9 witness-api PASS, compileall PASS; verify exact HEAD CI. The same batch closes a discovered generic writer-permit bypass: enrolled account epoch 1 requires account-startup-permit, role-host mTLS, valid independent role signature and the full current original consumption check. Generic static permits unchanged. Regression rejects a correctly signed request on the wrong route and wrong certificate scope. Also reproduced Git exit 128 locally with Sync's container-only core.worktree=/data/files pointing through a missing intermediate directory on the host. Pin --work-tree=. for only the existing read-only commands (no root Git, mount changes or untrusted worktree). Real Git ref enumeration/object regression passes; native fixture adds a real root-to-UID1000 preflight using inaccessible parent paths, correct synthetic client file ownership, and closed Pod/startup failure diagnostics. Exact integrated CI must confirm this targeted fix; actual native runtime readiness and live public auth remain unverified.
- Current development batch: Exact previous head b424ab8bcef38cc1fab139ca4d17bfee7158dd44, [CI 50504680005](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50504680005): final 8/10 PASS including images, rootless-preview and all other jobs, safety job 155835473897 and native storage-controller-kind job 155835473909 failed the new closed Git-read regression/preflight, before native allocation. Git 2.56.1 canonicalizes inaccessible host ancestors for `--work-tree=.`; Git 2.47.3 instead requires explicit common-dir override in bare mode when core.worktree points at the absent container mount. The bounded read-only role process now uses `GIT_COMMON_DIR=.` and `--git-dir=. --bare` on the same pinned repository FD, with unchanged role UID/GID, capability/group drop, no network and closed command list. Real Git regression passed both versions for all allowed operations and bounds; actual native root-to-UID1000 test remains required. Fresh native Sync preparation now creates the worker-owned mode 0700 `.gtmd-runtime` sibling on the existing data LV, not a new disk or replica. The protected root stays root-owned; the exact startup PodSpec binds the path, the host and strict in-Pod preflight check ownership/mount, and the existing status/metrics, temporary alternate index and local mail-cache writes use only that directory. Native enrollment precreates gtm-vault at the original empty dual main; the private worker now accepts only that exact genesis or existing legacy absent branch for initial encrypted vault creation, with a pinned parent CAS and non-force dual Git acknowledgment. A first partial ACK is retryable only for the exact valid ciphertext on the original dual genesis. The expanded native fixture checks real private scanners, actual private vault 404/create/exact retry/conflict/dual content, ciphertext-mail dual ACK and quota observation before true receiveencrypted sync. The synthetic vault envelope tests transport/replication, not actual client cryptography or public /api/vault. Larger disposable test sync LV preserves the existing 64 MiB free reserve; no product quota/cost change. Local: account-admission 14/14, writer-fencing 10/10, witness-api 9/9, git-mail-writer 3/3, sync-startup-record 9 PASS/1 skipped, compileall and shell syntax PASS. Native CI and public routing, live signed mutations, SMTP import cleanup and all release gates remain unverified/open. No new service, permanent replica or authorization widening.
- Public alias/device routing, live account update and actual integrated read verification, AppDb removal, safe live anchor/checkpoint/restart, selective quota/retention/purge, SMTP dual import/cleanup, billing/Stripe/admin, cross-provider HA and replacement, IAM/observability/recovery/cost and real independent-provider tests remain open. No paid resources or actual sales charges.

### Szacunkowy postęp etapu 2 — 40%

Scores per MVP-DELIVERY.md: Git-only config/routing/koordynacja/DB 50%; selective quota/retencja/purge 50%; SMTP/billing/admin 50%; independent domains/HA/failover/storage 25%; IAM/observability/secrets/security/runbook/cost 25%. Mean 40%, previous 40%, delta 0 p.p., formal 0/5 accepted. Native initial gated permits and real runtime config proven at prior exact head; new scheduled path and live read await full exact-head CI, and public routing/live account mutation remain incomplete. No double-counting of isolated mechanisms.

## 3. Następne priorytety

1. Verify main/head/open PR and actual new exact-head CI, especially storage-controller-kind, safety, images and rootless-preview. Fix any concrete failure without lowering guarantees or cancelling valuable tests. Native runtime logs and signed host proofs must prove actual tasks, mount identity, strict in-Pod startup, private Gitea TLS and genuine E2EE sync plus sustained renewal.
2. Finish public route and live account operations: verify authenticated live reads, signed account/generation update CAS with concurrent writer coordination, safe anchor/checkpoint/restart and fencing, app-level authenticated pairing/routing/alias activation only on actual safe readiness, remove AppDb/accounts.sqlite and legacy backup. Do not equate private direct fixture pairing with the actual public device API. Verify timer health, actual network enforcement and independent host operation; no manual gate removal or pre-enrollment bypass.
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
