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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-08

- Etap 1: PR #63 scalony, finalny head 1ebba4217f9e6e700816149af5e684589836a447, CI 47525451801 10/10 PASS. Main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, push CI 47559946086 10/10 PASS. Automatyczne kryteria etapu 1 zaliczone; odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte. OWNER-PREVIEW.md; tylko dane testowe.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch mvp/stage-2-backend, bez konfliktu z main przy kontroli. Poprzedni exact head f936c0ad426ce5c7f36e0121b6f0f270ae899fb8 [CI 47861157010](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47861157010) **10/10 PASS**, w tym storage-lvm i real Git/age/mTLS. Nowy commit aktualizuje również ten handoff; sprawdź rzeczywisty najnowszy head i CI, nie zakładaj PASS.
- Dotychczas: kanonizacja email, prywatny HMAC alias; Stripe lookup subscription + latest_invoice i sprawdzanie UUID/customer/subscription/price, retry bez ACK (SQLite preview); SMTP exact dual ref ACK, dopięcie częściowej replikacji, blokada rozbieżności, retry i limity 200 kopert/512 MiB/100 na dobę + rezerwa fizyczna; brak cleanup/production fencing/watermark SMTP. Usunięto ProvisioningDb/tenants.sqlite i backup tej bazy, projekcja statusu z Kubernetes/Gitea/Syncthing. AppDb/accounts.sqlite i legacy backup kont nadal istnieją w preview.
- Podpisany tenant.json.age schema 2 z zamkniętym account snapshot i AccountRegistration (.NET/Python contract, trial null przed weryfikacją); exact reviewed dual Git CAS, niezależne age keys, idempotent retry, blokada rozbieżności. Prywatne alias-reserve/alias-status w witness, mTLS scope, podpis, quorum CAS i niezależny watermark, 15-min deadline nie zwalnia aliasu. Frozen-anchor-commit zatwierdza accountWatermark wraz z anchor po dwóch niezależnych scan proofs i odszyfrowaniu. Bootstrap generation 1, cztery wymagane refy, binding HMAC i dual anchor/watermark.
- Dynamiczny account-enroll: dwa podpisane dowody alokacji, tenant/alias/role/cloud/PVC UID/node UID/Ed25519 public key/ageRecipient/HTTPS source URL/time/emptyBareGit/writersAbsent; CAS genesis i accountEnrollment w tym samym podpisanym watermarked state, odzyskanie trust po restarcie. Native static binder finalnych PVC z immutable admission bez workloadów, zdrowe sloty, osobne cloud/node, retry exact UID. Host wyprowadza inventory z bindera i stałych zaufanych slotów PV; native linear LV/ext4 UUID PVC, nigdy mkfs istniejącego LV, final bare Git, local keys atomowo bez overwrite.
- Zintegrowany finalny pre-writer bootstrap/read/update przez account_coordinator -> niezależny restricted SSH -> role-local account_host na finalnych mountach pod host lock/guard, HTTPS recovery_source, niezależne odszyfrowanie i dwa scan proofs, istniejący anchor/accountWatermark. Exact retry po niepewnym ACK, challenge scoped to anchor, no activation. Ed25519 i age X25519 lokalne w każdej roli, nigdy obie prywatne tożsamości w koordynatorze. Host mTLS status/alias-status only. 4aab72be, 696e17e0, 99f99e44, cf3d71e0 i poprawki; cf3d71e0 CI 47825693696 10/10 PASS. 
- a67555e8763150da9d508d69ea2c79491da0938f: instalator root-owned restricted SSH wrapper i explicit compare-and-replace transport public key, rzeczywisty disposable OpenSSH test. 37765eaaa03583a26c1fb902b05024cb30ad9e2f: lokalny backup/restore Ed25519 i age do niezależnych recovery recipientów, tylko brakujące klucze tej samej roli/hosta i exact committed Git/witness. f936c0ad: guarded systemd oneshot existing-only pre-writer mount restore, native inactive LV test. Exact CI 47861157010 10/10 PASS. Brak faktycznego reboot obu niezależnych hostów, pełnej rotacji zaufania i live writer mount admission.
- Nowy przyrost: Development 2026-12-07 — public auth contract on pre-writer Git: the existing ControlPlane register/verify/resend/login and authenticated account read share one IAccountAuthStore flow and existing AccountRegistration/AccountGitSnapshot. Explicit GTM_GIT_ACCOUNT_CONFIG in Development selects the actual one-shot account_coordinator --api-config (private bounded stdin/stdout, fixed executable, trusted operator paths, no replica private keys); SQLite and ProvisioningWorker are not registered or initialized in that mode, unfinished endpoints are not mapped, readyz remains 503 and CanWrite=false. The coordinator derives the HMAC alias, reserves one UUID, uses native static allocator/role-local bootstrap, independently reads both exact anchored Git/age snapshots and returns only the account/version/digest. Verify/resend preserve technical credentials and unrelated account fields, use expected version/digest and existing dual update/anchor/watermark, verify committed read before HTTP ACK or SMTP. Login/account read require matching UUID/email and dual read. Missing is only authenticated unreserved/absent; pending or ambiguous state never means absence or permits replacement. See signed-candidate resumption below. A bounded development-only allowlist (at most 20 synthetic emails), preallocated static pool, one local in-flight operation and existing auth rate limiter limit fixture allocation; they are NOT production distributed abuse/anti-enumeration/cost admission. No real paid provisioning, new service, permanent replica, business store, user-key access or price change. Exact head f662e3e6ff1f883589e17e58609aaa194b1a5356 [CI 47883390917](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47883390917) 10/10 PASS. Added HTTP contract fixture tests (no SQLite/failed ACK/verification/login/blocked live endpoints) and real Git/age/mTLS coordinator bridge tests (fixture SSH/allocation, lookup/resend/verify and exact retry), not a full HTTP-to-two-host or SMTP E2E. Public production registration, distributed abuse protection, routing/live writer admission, full live account operations, independent host/reboot/secret recovery and AppDb removal from preview remain open; no stage-2 gate closed.

- Development 2026-12-08 — the same private coordinator now resumes an already signed pre-writer Git candidate during public lookup (and pending registration retry). Only an existing alias/enrollment and account challenge are eligible; resume sends no replacement account/technical payload, uses the same role-local guards, independent decryption, exact previous/version/refs/recipient validation, two proofs and anchor/watermark CAS. It never creates or resets refs on Sync, credentials, alias or allocation; a registration retry can return conflict only after the original account is committed and dual-read, not issue a token to the new request. An expired unbound alias, missing enrollment, invalid signed candidate, ambiguity or divergence remains blocked. If a bound update was interrupted before any candidate was published, only an exact dual read of the OLD anchored refs and signed watermark under the existing signed account challenge may proceed. No mutation or early ACK; a subsequent auth update may use that challenge, which may be renewed after expiration. Missing bootstrap candidates remain blocked. SMTP token delivery after an interrupted ACK still requires resend after cooldown; empty/partially initialized bootstrap recovery and distributed abuse/cost admission remain open. Real Git/age/mTLS coordinator fixture tests cover pending bootstrap and loss before/after target update; a further test exercises an expired bound challenge without any candidate and checks unchanged refs/generation before the next update; actual HTTP/two independently installed hosts and SMTP E2E still unverified. No new service, permanent replica, database, price or trust boundary; recovery adds bounded host/verification work, cost to measure. First resume commit b03f291d0e967a57838860a7c0dcedd3261a5a0a CI 48041636190: 8/10 jobs passed, zero failures, real Git/age configuration step passed at inspection. New exact-head CI pending; no stage-2 gate closed.
- Zachowane mechanizmy #48–62: Git/age, RO LVM, native reconnect, świadectwa witness, generation binding, startup record, frozen anchor, pełne refs, split tmpfs, idle SIGKILL, paired binding i LVM, read-only re-verification. Limity checkpointu: 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych. Brak produkcyjnego remount/capture, native semantic proof, fizycznej niezależności dostawców, replacement enrollment i cutover.

## 3. Następne priorytety

Kontynuuj TEN SAM PR etapu 2 aż do pełnej checklisty MVP-DELIVERY.md. Najpierw sprawdź exact-head CI nowego signed-candidate resume public auth i napraw wszystkie regresje. Poprzedni head f662e3e6ff1f883589e17e58609aaa194b1a5356 ma 10/10 PASS. Zweryfikuj pełny HTTP register/verify/resend/login/account -> private coordinator -> real restricted SSH na dwóch niezależnych testowych hostach/mountach -> witness -> SMTP test, z utratą ACK oraz retry. Nie uznawaj fixture za pełne E2E. Obecny GTM_GIT_ACCOUNT_CONFIG jest Development-only, bez SQLite/provisioning/live endpointów, readyz 503, allowlist testowa, nie produkcja. Nie dodawaj nowego magazynu, serwisu lub kolejnego protokołu. Dokończ bezpieczne uzgodnienie przerwanych operacji bez zapisanego kandydata, wygasłych rezerwacji i dostarczenie SMTP po utracie ACK oraz distributed abuse/cost admission przed produkcyjną rejestracją (brak odpowiedzi/timeout nigdy nie zwalnia aliasu). Następnie rzeczywisty routing i live account operations, writer admission/handoff i live mount po restarcie; usuń AppDb/accounts.sqlite i legacy backup dopiero przy pokryciu wszystkich operacji. Zweryfikuj faktyczny restart niezależnych hostów, niezależne secret backup/rotation, w tym globalne authority/config/mTLS/SSH/routing i replica trust; nie utożsamiaj restore tej samej tożsamości z rotacją. Nie umieszczaj obu prywatnych kluczy replik w jednym procesie. Potem wszystkie pozostałe kryteria etapu 2, w tym selective quota, retention/purge, SMTP cleanup, billing, fencing/failover/scrub i storage/IaC. Nie twórz konkurencyjnych magazynów, kolejnych izolowanych prototypów ani nowych PR. Nie scalaj częściowej implementacji. Bez płatnych zasobów.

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
