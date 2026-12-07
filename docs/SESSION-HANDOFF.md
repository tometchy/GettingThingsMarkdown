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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-07

- Etap 1: PR #63 scalony, finalny head 1ebba4217f9e6e700816149af5e684589836a447, CI 47525451801 10/10 PASS. Main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, push CI 47559946086 10/10 PASS. Automatyczne kryteria etapu 1 zaliczone; odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte. OWNER-PREVIEW.md; tylko dane testowe.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch mvp/stage-2-backend, bez konfliktu z main przy kontroli. Sprawdź najnowszy head i jego rzeczywiste CI (ten commit aktualizuje również handoff).
- Dotychczas: kanonizacja email, prywatny HMAC alias; Stripe lookup subscription + latest_invoice i sprawdzanie UUID/customer/subscription/price, retry bez ACK (SQLite preview); SMTP exact dual ref ACK, dopięcie częściowej replikacji, blokada rozbieżności, retry i limity 200 kopert/512 MiB/100 na dobę + rezerwa fizyczna; brak cleanup/production fencing/watermark SMTP. Usunięto ProvisioningDb/tenants.sqlite i backup tej bazy, projekcja statusu z Kubernetes/Gitea/Syncthing. AppDb/accounts.sqlite i legacy backup kont nadal istnieją.
- Podpisany tenant.json.age schema 2 z zamkniętym account snapshot, AccountRegistration faktycznie używany przez register/verify/resend oraz AccountGitSnapshot (.NET/Python contract, trial null przed weryfikacją); exact reviewed dual Git CAS, niezależne age keys, idempotent retry, blokada rozbieżności. Prywatne alias-reserve/alias-status w witness, mTLS scope, podpis, quorum CAS i niezależny watermark, 15-min deadline nie zwalnia aliasu. Frozen-anchor-commit zatwierdza accountWatermark wraz z anchor po dwóch niezależnych scan proofs i odszyfrowaniu. Bootstrap generation 1, cztery wymagane refy, binding HMAC i dual anchor/watermark, pre-writer update przez stage/replicate/anchor (fixture).
- Dynamiczny account-enroll: dwa podpisane dowody alokacji, tenant/alias/role/cloud/PVC UID/node UID/Ed25519 public key/ageRecipient/HTTPS source URL/time/emptyBareGit/writersAbsent; CAS genesis i accountEnrollment w tym samym podpisanym watermarked state, odzyskanie trust po restarcie. Native static binder finalnych PVC z immutable admission bez workloadów, zdrowe sloty, osobne cloud/node, retry exact UID. Host wyprowadza inventory z bindera i stałych zaufanych slotów PV; native linear LV/ext4 UUID PVC, nigdy mkfs istniejącego LV, final bare Git, local keys atomowo bez overwrite.
- **Development 2026-12-07 — zintegrowany pre-writer bootstrap na finalnych mountach:** poprzedni exact head bdefe2a3a393b5eeb3a76b99ac8f8fd40aba894a [CI 47792586297](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47792586297) 10/10 PASS; 4aab72be CI 47791124969 9 PASS, images cancelled. Host-local Ed25519 i niezależne age X25519 w root-owned key root poza PVC, przypięte publiczne recipienty w podpisanym accountEnrollment. Nowy kod łączy istniejący allocator/enrollment, role-local bootstrap_source/target, wspólny locked_role (native binding, CRI, host lock i FD/flock), istniejący recovery_source HTTPS/mTLS i witness anchor/accountWatermark. Po enrollment brak LV blokuje zamiast tworzyć nowy; istniejący LV może zostać ponownie zamontowany bez formatowania. Sync używa tylko własnego klucza, utrzymuje blokadę podczas krótkotrwałego eksportu upload-pack; History pobiera dokładny commit i odszyfrowuje swoim kluczem. Eksport bootstrapu z RW mount jest chroniony guardem i brakiem writerów, nie jest fizycznym RO fencingiem recovery. Koordynator zamyka sesję źródła, przekazuje dwa podpisane dowody do istniejącego anchor i sprawdza aktualny podpisany watermark i bound alias; activationAllowed=false, routingAllowed=false. Retry po zatwierdzonym anchor wykorzystuje teraz prywatny dual read-and-compare (patrz aktualny przyrost poniżej), bez fałszywego ACK. Certyfikat hosta ma osobny scope tylko status/alias-status. Dodano regresje real loop-LVM Git/age source, real restricted OpenSSH (fixture forced command), real Git/age/mTLS z koordynatorem (fixture SSH), scope mTLS. Wyniki nowego exact-head CI nieznane przy commicie; sprawdź je. To jeszcze nie pełne E2E dwóch niezależnych hostów, produkcyjna instalacja SSH, trwały mount po restarcie, niezależne backup/rotation sekretów, hostowy pre-writer update, publiczne register/verify/resend/login, routing, live account operations ani usunięcie AppDb/accounts.sqlite. Żadna bramka etapu 2 nie jest zamknięta. Bez nowej stałej usługi, magazynu, kopii, płatnych zasobów ani zmiany cen.
- Zachowane mechanizmy #48–62: Git/age, RO LVM, native reconnect, świadectwa witness, generation binding, startup record, frozen anchor, pełne refs, split tmpfs, idle SIGKILL, paired binding i LVM, read-only re-verification. Limity checkpointu: 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych. Brak produkcyjnego remount/capture, native semantic proof, fizycznej niezależności dostawców, replacement enrollment i cutover.

- CI 47823473324 (696e17e016d211743ac9637d8e8b296b7059aade): real restricted OpenSSH PASS; real final LV remount/role-local Git/age/bootstrap/retry/keys/PVC/CRI checks PASS. Późniejszy istniejący test fencing FAIL freeze_identity_mismatch: nowy fixture nadpisał lokalną zmienną ch używaną przez starszy fixture. Poprawka izoluje nazwę bootstrap_challenge, bez zmiany asercji lub produkcyjnego fencing. Sprawdź najnowszy exact-head CI.

- Exact head ef26be76cd2843c8de9530c45482020c2dfb4d9f CI 47823695320: 8/10 PASS przy kontroli, w tym storage-lvm i safety; images/rootless-preview w toku. Development 2026-12-07: bound-alias read-only final allocation verification (no new claims/LV/keys), role-local guarded exact Git/age snapshot load on existing mounts, and coordinator dual read-and-compare against the same signed accountWatermark and unchanged witness state. Bootstrap retry after committed ACK returns success only for an identical version-1 technical/account payload; mismatch or subsequent update blocks. Private pinned SSH only; no public read or routing authorization, no extra service/store. Tests added for native kind binding, real final LV read/remount and wrong watermark/CRI, dual read and lost ACK with Git/age fixture. CI pending. No stage 2 gate closed; full two-host setup, persistent mounts, independent secret recovery/rotation, pre-writer update and live API remain open.

- Development 2026-12-07: wired the existing next-record stage/candidate/receive/scan protocol to the same final-volume role hosts and coordinator. Exact signed account_pre_enrollment challenge is explicitly scoped to the current anchor and existing alias; ordinary reads still block during challenge. One role stages or reuses only the identical next version, peer independently receives/validates and signs, coordinator commits the existing dual anchor/watermark. Exact expected previous version/digest and retry after target or final ACK loss; no new data store/service or private replica-key sharing. New native Git/age+mTLS fixture tests and host dispatch wiring await CI; no actual two independent host end-to-end proof, no public API, rotation, persistent mounts or writer admission. Poprzedni 99f99e44 CI 47824939156: storage-lvm i safety PASS, images FAIL account_enrollment_conflict (fixture używał surowego statusu); 0651d47e poprawka, CI 47825257869 w toku. Sprawdź najnowszy head.

- Exact head cf3d71e0835a03cf613646a3d748a5e831643834 [CI 47825693696](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47825693696) 10/10 PASS. Development 2026-12-07: root-only account_ssh_install.py installs a fixed role-local account_host wrapper and a dedicated OpenSSH authorized_keys file with restrict and a forced command. It validates root-owned paths, fixes arguments and clears inherited environment, refuses command changes or silent key replacement, and supports explicit compare-and-replace of the role's SSH transport public key. Existing sshd configuration is not changed automatically; operator must verify the effective dedicated file and restrictions. CI test uses the installer with a transport fixture, not two actual account hosts; no new service, store, price or data copy. Persistent guarded mounts, independent recovery/rotation of infrastructure and replica secrets, public API/routing/live account state and AppDb removal remain open. Previous exact head cf3d71e0835a03cf613646a3d748a5e831643834 CI 47825693696 10/10 PASS; new CI pending.

- SSH installer a67555e8763150da9d508d69ea2c79491da0938f [CI 47859578195](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47859578195): storage-lvm incl installed OpenSSH test PASS, 6/10 PASS at inspection, 4 pending. Development 2026-12-07: same enrolled pre-writer host now supports local root-only role identity export/restore through account_host, sharing the existing committed role/witness/Git/mount guard. Encrypt only that role’s Ed25519 and age identities to two distinct independent recovery recipients (not replica recipients); never log or transfer plaintext to coordinator. Restore only missing keys after validating exact tenant/alias/role, pinned public identities, native Git/age read and signed watermark; reject existing mismatches, allow exact partial retry, no writer permit or trust change. Same host/UID/PVC only, not provider replacement or age/Ed25519 rotation. Recovery recipients must be separately held and tested by operator; no automatic recovery store, new service, permanent data replica or price change. Real loop-LVM/age regression added with fixture witness/peer; new CI pending.

## 3. Następne priorytety

Kontynuuj TEN SAM PR etapu 2 aż do pełnej checklisty MVP-DELIVERY.md. Najpierw sprawdź exact-head CI instalatora restricted SSH oraz local role identity export/restore i napraw regresje. Zweryfikuj niezależne magazyny i odzyskanie pozostałych sekretów; nie utożsamiaj restore tej samej tożsamości z rotacją zaufania. Zweryfikuj rzeczywistą instalację na dwóch hostach zgodnie z runbookiem; nie uznawaj fixture za pełne E2E. Zweryfikuj nową ścieżkę account_coordinator.bootstrap -> dwa role-local account_host -> witness anchor na faktycznie odrębnych hostach/mountach (lokalne środowisko bez opłat), zainstaluj restricted SSH, trwałe mounty po restarcie, niezależne secret backup/rotation. Commit 99f99e44ed852215eaacf8f37532708cfb8362cd: CI 47824939156 uruchomione. Fixture retry musi używać rzeczywistej projekcji API status (nie surowego w.status bez activationAllowed); poprawiono. Sprawdź najnowsze exact-head CI dla hostowego odczytu i read-and-compare po niepewnym ACK. Zweryfikuj nowy hostowy pre-writer update na tych samych finalnych ścieżkach z istniejącym candidate_record/receive_candidate, niezależnym odszyfrowaniem i dual anchor; popraw regresje i dodaj pełny test dwóch hostów. Nie umieszczaj obu prywatnych kluczy w jednym produkcyjnym procesie. Następnie PRIORYTET: podłącz publiczne register/verify/resend/login do Git-only bootstrap/update/read, bez klientowskiego dostępu do ścieżek, authority keys lub dowodów hosta; użyj AccountRegistration/AccountGitSnapshot, istniejących alias-reserve/status, account-enroll, anchor/accountWatermark. Nie wysyłaj ACK przed dual Git i watermark. Kontrola kosztu/abuse przed rejestracją i bezpieczna obsługa przerwanych prób (timeout sam nie zwalnia aliasu). Dokończ rzeczywisty routing i live account operations z writer admission/handoff; usuń AppDb/accounts.sqlite i legacy backup dopiero przy pokryciu wszystkich operacji. Potem wszystkie pozostałe kryteria etapu 2, w tym selective quota, retention/purge, SMTP cleanup, billing, fencing/failover/scrub i storage/IaC. Nie twórz konkurencyjnych magazynów, kolejnych izolowanych prototypów ani nowych PR. Nie scalaj częściowej implementacji. Bez płatnych zasobów.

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
