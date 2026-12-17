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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-16

**Latest checkpoint 2026-12-17 (supersedes older status):** Exact-head CI [49841254045](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/49841254045) at b0df79496a5d0e2dfbb224022dc507389ac298c1: 8/10 PASS; storage-controller-kind still exits at role mount propagation before private identity bind/sshd, rootless-preview fails during signed Ubuntu APT index download (mirror size mismatch, not a test assertion). This increment creates a distinct shared peer group per role by privatizing the self-bind before sharing, validates peer-group independence in the runner, checks the child mount namespace differs from the parent, preserves the role group while privatizing ancestors non-recursively and other subtrees recursively, and emits safe phase/reason codes. The original three-device, exact inode and wrong-node exclusion assertions remain. ControlPlane image retries a full authenticated APT index update at most three times on failure, clearing failed indexes between attempts; no signature, size, error-mode or test weakening. Native validation is pending; exact prior child assertion was not recorded, so the propagation fix is a tested-in-CI hypothesis, not a confirmed diagnosis. No admission, writer activation, product requirements, pricing or permanent-copy count change. Main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b; only open draft PR #64. Last fully green implementation CI 49515462136 at ba3932192ee0399f92fb5c12cac014e9c0c8e7b8 (10/10). Prior implementation CI 49570370929 at 4d3b8cfe3bd8fe3ecbb00f8a219936b7ff0b4f3e 9/10. Current integration commit cannot record its own SHA: inspect the branch and exact CI. Local mount namespace creation returned EPERM and direct GitHub DNS was unavailable; GitHub object API and Actions are used instead. No independent-provider, pod mount, routing or writer activation evidence. Progress 40% (previous 40%, delta 0 p.p.; scores 50/50/50/25/25, 0/5 accepted).

**Decyzja właściciela 2026-12-16:** jedna możliwie długa sesja ma dowieźć cały pozostały etap, a jeśli rzeczywisty limit na to nie pozwala — największy spójny zakres funkcjonalny. Nie kończ na małym commicie, pojedynczej poprawce CI ani kolejnym raporcie. Grupuj zmiany i testy przed aktualizacją ref; pełne CI domyślnie dopiero po zintegrowaniu zakresu. Wcześniejszy celowany test jest uzasadniony, gdy bez niego nie można rozwiązać konkretnej blokady; równolegle wykonuj inne możliwe prace. Nie wyłączaj wymaganych checków. Preferuj pracę z checkoutem i terminalem, jeśli są dostępne, nie wymagaj jednak lokalnej walidacji niedostępnej w danym środowisku. Pracuj możliwie długo (30 minut lub więcej, jeśli środowisko pozwala), bez obietnicy czasu ani pracy w tle. Zachowaj wszystkie gwarancje i ADR-y.

2026-12-17 — pre-writer admission reservation (development, not activation): the existing watermarked witness CAS binds a single immutable namespace UID, exact original node/PVC/PV bindings, proposed workload digests, signed handoff receipt and two freshly verified independent native role proofs. The private coordinator uses the existing restricted SSH checks; plan substitution, cancellation and readiness refresh are rejected once reserved. Exact lost-ACK retry returns the committed reservation without a new revision. The reservation does not validate PodSpec safety or grant workload, startup, permit or routing authority; the bootstrap deny policy remains intact. Added quorum rejection and native HTTP integration coverage; no stage gate claimed until exact-head CI. Next: validate exact manifests and restricted creator, create gated Pods, bind real Pod UIDs and both strict startup records, atomically consume receipt and only then issue permits and verify actual mounts and live routing/sync. No pricing, permanent-copy count or requirement change.

Next: complete real admission consumption and guarded workload creation, bind actual gated Pod UIDs and node/PVC identities to fresh role proofs, publish both strict startup records before any permit, then release gates and verify actual pod mounts, routing and synchronization. Reuse existing witness CAS; no general admission relaxation or account_pre_enrollment bypass. The existing hostPath prohibition still needs reconciliation with the exact read-only startup trust mount; do not broaden it. In the previous implementation session, local native execution was unavailable (checkout DNS and mount namespace creation); recheck the capabilities of the current environment. Check actual branch HEAD and CI before further work. Progress remains 40% (previous 40%, delta 0 p.p., scores 50/50/50/25/25, 0/5 accepted).

- Etap 1: PR #63 scalony, main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, push CI 47559946086 10/10 PASS. Odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte; OWNER-PREVIEW.md, tylko dane testowe.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch mvp/stage-2-backend, main unchanged and mergeable at inspection. Last verified exact head 92d6c1c97d53ef4be55b2b2cf34df5a5a7f0e2a7, [CI 49274356047](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/49274356047) **10/10 PASS**. Exact-head CI 49274356047 (`92d6c1c97d53ef4be55b2b2cf34df5a5a7f0e2a7`) completed 10/10 PASS, including the corrected actual HTTP/final-volume History promotion E2E, rootless-preview and safety. This supersedes the earlier unfinished result; one runner/kernel, not independent providers.
- Direct child 4d09b267e64619d5b96378261e22b9117e1170e0 (tree 80265a756fd245baf63e5ffd0b3b7cd1b5386800) reviewed and followed by a freshness fix in this integration commit. Development — signed pre-writer handoff readiness: the existing checkpoint anchor CAS now commits signed accountCheckpoint with the common independently attested summary digest, current generation/anchor, refs, accountWatermark, trust and complete dynamic allocation. The private coordinator obtains two original replica-key proofs via restricted SSH after guarded final-volume native checks (Sync stopped state on both volumes; promoted History layout, clean SQLite, hooks, exact Git and independent checkpoint/account decrypt). The same watermarked witness CAS commits accountHandoff, blocks ordinary challenges, and returns activationAllowed=false. Exact retries retain a fresh receipt; once either original proof expires after 600 seconds, both current signed proofs must pass freshness and binding checks, and neither observation nor witness time may regress beyond clock skew. Refresh uses the same CAS without modifying the anchor or watermark. A receipt is never admission or permit authority. No workload, writer enrollment, routing, new service/store, permanent replica, requirements or price change. New native HTTP and synthetic-time real quorum tests require exact-head CI. The handoff must still be consumed/closed safely in the verified workload admission transition; do not activate or merge this partial implementation. Recheck actual exact HEAD and CI before further work. No local execution claimed.
- Previous exact head 4d2fbdc42411bb5877c8fe66da081a8c5a0a5684, CI 49127931246 10/10, actual HTTP and dual checkpoint sealing/readback (generation 4→5, unchanged accountWatermark). CI 49140771568 9/10, account_history_podman_exit_125; Podman 5.7.0 rejects the applied tmpfs uid/gid options, but suppressed stderr prevents definitive original root-cause attribution. 994b685 fixed private tmpfs options preserving app.ini 0600; CI 49270221136 8/10 reached successful History promotion then KeyError recordDigest (seal CLI omits it), independent APT HTTP 403 before rootless tests. 92d6c1c fixed fixture using independently verified accountWatermark, signed Ubuntu APT source, explicit initial startup identity and named PVC mapping; full CI then passed.
- Native final-volume History preparation CI 48531886380 10/10, paired Sync prep CI 49018514371 10/10. Checkpoint has distinct account_sync_checkpoint purpose, schema 2 Sync livePvcUid, exact dual Git/age and signed role scans; independent History decrypt and same generation retry. Native History promotion preserves original Git inode/objects/refs, installs only verified Gitea SQLite and runtime hooks, removes verified staging, readback/remount. Startup identity path derives exact identity hashes from anchored checkpoint only in explicit initial mode; recovery requires non-null expected-identity. No third permanent copy.
- Actual HTTP E2E verified two API processes, separate native LVM and mount namespaces, installed restricted SSH, separate role keys, real Git/age HTTPS upload-pack, etcd/mTLS witness, native SMTP STARTTLS with lost DATA ACK, real ten-minute cooldown, API restart and same-link recovery, verification/login/old JWT rejection/password update, native remount, final-volume Sync and History. One disposable runner/kernel, no evidence of two independent providers, writer activation or production failover.
- Git-only account mode: canonical email, opaque HMAC alias, signed schema 2 closed account snapshot, exact dual Git CAS and accountWatermark; private watermarked alias reservation and dynamic account-enroll signed by independent allocation authorities, original final PVC/node UID, Ed25519/age/source URL; native binder, guarded LVM/remount, host-local key recovery. Bounded distributed 20/24h allocation, auth 60/60s global 10/source 10/alias, no raw IP/email; development allowlist, readyz=503, CanWrite=false, routingAllowed=false. Verification token recovery with independent HMAC key; two SMTP attempts, no exactly-once. Public register/verify/resend/login/account/tenant pending/password; pre-writer reads require exact dual ACK. Interrupted candidates recover only exact existing version; no reset/substitution. No production anti-enumeration/trusted ingress, verified-email-first, reclaim, measurements or independent full secret rotation.
- ProvisioningDb/tenants.sqlite removed; status projected from Kubernetes/Syncthing/Gitea. AppDb/accounts.sqlite and legacy backup remain preview-only. Stripe signed notifications current subscription/invoice validation, retry without ACK (preview SQLite). SMTP exact dual ref ACK and retry, limits 200 envelopes/512 MiB/100/day plus reserve, no production cleanup/fencing/watermark. Preserve existing native recovery/fencing/retention mechanisms and all ADRs. Strict Sync requires distinct data/live PVs, no third permanent full copy.
- Bloker: account_allocator.yaml still denies all workload admission, writer_fence.enroll rejects dynamic account, committed_role requires no writer; receipt is readiness only, not authorization. Need verified admission with exact workload spec, actor, pod UID/PVC/node binding and fresh native evidence; retain global restrictions, publish both strict startup records before any permit, consume/close handoff atomically so subsequent ordinary operations cannot be blocked indefinitely. Do not use account_pre_enrollment as handoff or bypass permits. Full live routing/sync and all remaining stage-2 gates open. No merge, paid resources or new PR.

### Szacunkowy postęp etapu 2 — 40% (2026-12-17)

Według stałej metody MVP-DELIVERY.md (5 bramek po 20%, oceny 0/25/50/75/100):
- Git-only config/routing/koordynacja/DB: 50% — native dual Git i publiczne pre-writer auth, brakuje admission, live operations, routing i usunięcia AppDb.
- Selective quota/retencja/purge: 50% — odrębne PVC, retention intent i offline dual Git primitives; brak pełnego native selective quota oraz live dual purge.
- SMTP/billing/admin: 50% — Git mail ledger, native SMTP verification/retry, Stripe preview; brak kompletnego docelowego live Git-only przepływu i dowodów sandbox/cleanup.
- Independent domains/HA/failover/storage: 25% — realne native LVM/recovery staging i witness; brak pełnej live aktywacji i niezależnych domen, failover i pomiarów.
- IAM/observability/secrets/security/runbook/cost: 25% — częściowe testy bezpieczeństwa i recovery role keys; brak kompletnego operacyjnego odbioru i kosztów.

Średnia 40%, wszystkie 5 bramek formalnie otwarte (0/5); poprzedni wynik 40%, delta 0 p.p.; anulowanie przeszło CI; CI 49841254045 8/10 PASS; storage-lvm PASS, kind fixture FAIL przed uruchomieniem sshd, rootless-preview FAIL na niespójnym indeksie APT. Nowe poprawki fixture i retry APT czekają na CI; nie zmieniają funkcjonalnej oceny bramek. Żadna bramka nie została zamknięta. To przybliżony stopień realizacji, nie prognoza czasu. Nie podnoś wyniku za samą aktualizację dokumentacji. Kolejna sesja ma zaktualizować oceny według dowodów i podać zmianę w p.p. Zawsze raportuj procent na końcu sesji.

Ostatni zweryfikowany head: 1baf5b17dc07b5bf35355eec844324df8846947b, [CI 49309448714](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/49309448714) **10/10 PASS**, w tym native storage-controller-kind, safety, images i rootless-preview. To zastępuje status CI pending dla signed pre-writer handoff readiness i freshness fix powyżej. Następny commit organizacyjny zmienia wyłącznie dokumentację, dlatego nie wpisuje własnego nieznanego SHA; sprawdź realny head. Brak zmian funkcjonalnych, architektury, wymagań i ceny.

Last confirmed exact-head CI: [49318926964](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/49318926964) **10/10 PASS** at ed4b5002c93e04afcd9a11fd147dd3bf9f02f1c9. Main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, only draft PR #64. The prepared 4d09b267 commit was already integrated; do not reapply.

Development 2026-12-15 — pre-admission handoff cancellation: private --close-writer-handoff uses the existing restricted SSH and coordinator mTLS path, requires the exact receipt digest and fresh independent native stopped-role proofs with a distinct signed purpose. The same watermarked CAS closes only the active receipt, preserves the anchor/checkpoint/watermark/allocation, records one signed closure bound to the anchor, and rejects old proof replay including clock skew. Exact lost-ACK retry returns the closure; a subsequent ordinary anchor removes the obsolete checkpoint and closure. No writer enrollment, admission release, permit, routing, new service/store, permanent replica or price change. Native HTTP E2E now exercises closure, wrong digest, retry, stale readiness replay and a real password change afterwards; real quorum test covers expiry, swapped proofs, reopening and old cancellation. New tests are unverified until exact-head CI. This is cancellation before admission, not successful admission consumption; the future reservation/consumption CAS must exclude cancellation once workload admission begins.

Next blocker: existing account allocator admission denies all Pods/StatefulSets; native runtime_empty and namespace_guard assume no workload. Strict startup needs actual Pod UID, and recovery bound_mounts expects PVC-UID path while allocator pins per-PV slot path. Existing preview TenantManifests creates unfenced workloads and must not be used as an admission exception. Integrate exact guarded workload spec with pinned image, restricted creator, immutable volumes/env and no uncontrolled init/exec/sidecars, reserve admission in witness before creating scheduling-gated pods, bind actual UID/node/PVC and fresh native proofs, publish both strict records before permit, consume receipt atomically; preserve recovery path. Ensure safe abort/retry with no writer and no broad unlock. Actual kind node mount propagation must be verified; existing E2E uses private host mount namespaces. No local Kubernetes/Podman tests in this session. Recheck exact HEAD and CI, fix actual failures and test reseal after account update if needed. No independent-provider evidence.

## 3. Następne priorytety

1. Verify main/head/open PR and exact-head CI. Last fully green implementation CI 49515462136; CI 49841254045 failed role-host mount propagation and APT mirror refresh (8/10 PASS). Verify the new peer-group isolation and bounded APT refresh in exact-head CI, diagnose any remaining actual failure from safe reason codes; verify all native mount assertions. Do not stop after the fixture fix or repeat already verified pre-writer work. Move directly into item 2 and continue through item 3 wherever unblocked.
2. Complete verified bootstrap-to-writer handoff using existing native startup/fencing: solve pod UID vs admission by admitting only verified guarded workloads, independent fresh host evidence at actual admission, exact original PVC/node and pod identities, publish strict startup records for both roles before permits, atomically consume/close handoff. No broad policy unlock, no account_pre_enrollment bypass, no admission or permit based solely on a receipt. Test real end-to-end enrollment, permit, routing and synchronization from registration, including wrong workload, stale/changed evidence, interrupted ACK, restart, retry and no third permanent copy.
3. Dokończ live account operations, AppDb/accounts.sqlite and legacy backup removal, selective quota, retention/purge/reauth/cancel/hold, SMTP cleanup/antyspam, billing/Stripe/admin, storage/autoscale, independent secret recovery and actual failover/replacement/cutover/scrub, IAM/observability/runbook. Independent providers need independent evidence; no paid resources. Close all MVP-DELIVERY gates only on actual tests.
4. Continue this SAME PR. Merge only after all acceptance criteria and exact-head green CI, confirm post-merge green CI on main and working functionality. Update this handoff and provide full copy-ready prompt if continuation is needed.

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
