# Trzy etapy ukończenia GTMD

Decyzja właściciela 2026-12-04. Autorytatywne wymagania: [MVP-SPECIFICATION.md](MVP-SPECIFICATION.md).
Nie zmieniamy wymagań, bezpieczeństwa, cen, provider-agnostic ani kryteriów
samodzielnej obsługi. Celem jest jeden duży PR na etap; kontynuacja sesji
nie oznacza nowego PR. Testy i dokumentacja są częścią każdego etapu.
Nie oznaczaj checkboxa jako ukończony bez konkretnego dowodu.

## Etap 1 — produkt do testów właściciela (automatyczne kryteria zaliczone)

Lokalne środowisko rootless Podman/kind i desktop, dane testowe. Żadnych
płatnych zasobów ani prawdziwych danych. To nadal engineering preview.

- [x] Jedno udokumentowane uruchomienie lokalnego backendu i klienta, z
  diagnostyką i bez zmian w innych klastrach; przetestować Linux x64/ARM64
  tam, gdzie sprzęt jest dostępny.
- [x] Rejestracja i logowanie w UI, provisioning, status, parowanie i
  synchronizacja E2EE; rzeczywisty test od utworzenia pliku do obu Git.
- [x] Przeglądanie/edycja Markdown, podstawowe automatyzacje, historia i
  lokalne odtworzenie wersji bez nadpisywania źródeł.
- [x] Sejf i niezależny klucz recovery: eksport, weryfikacja i odzyskanie
  w czystym profilu. Brak kluczy użytkownika na backendzie.
- [x] Konto i podstawowy przepływ subskrypcji testowej; brak live charges
  (prawdziwy API, syntetyczny transport Stripe, CI 47500189876 .NET PASS).
- [x] Powtarzalny end-to-end smoke plus instrukcja dla właściciela,
  lista ograniczeń, wyniki CI i samodzielna diagnoza (instrukcja, nie dowód
  samodzielnego odbioru przez właściciela).

Automatyczne kryteria etapu 1 zaliczone: dokładny head `de5311d3e79f381b4c49a0864f9d984f15efa35e`,
[CI 47500509636](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47500509636)
**10/10 PASS**, .NET 91/91. Job rootless-preview 145613311757 uruchomił
rzeczywisty `./dev.sh preview` na Podman 4.9/kind (Ubuntu x64), okno Avalonia,
rejestrację, eksport kodu, odmowę błędnego kodu, parowanie, edycję/podgląd
i lokalne odtworzenie w czystym profilu. Job images 145613311606 potwierdził
dwa identyczne zaszyfrowane commity Git, zaszyfrowany sejf w obu Git,
automatyczne archiwum zadania, dokładne odszyfrowanie obu wersji i
nienaruszone źródło, blokadę płatności API oraz SMTP STARTTLS dual Git.
Osobne rzeczywiste Ubuntu x64/ARM64 jobs potwierdziły SHA-256 i start
natywnego Syncthing 2.1.7 oraz okna Avalonia. Nie jest to pełne E2E ARM64
ani odbiór fizycznego sprzętu właściciela. Test GUI korzysta z routed Click
na rzeczywistych kontrolkach X11; systemowy picker i ergonomia wymagają
ręcznej próby. BillingFlowTests używa syntetycznego transportu Stripe,
bez rzeczywistego sandbox checkout lub opłat.
Wszystkie sześć kryteriów engineering preview potwierdzone automatycznie.
Instrukcja: [OWNER-PREVIEW.md](OWNER-PREVIEW.md). Odbiór użytkownika na
własnym sprzęcie pozostaje otwarty i nie jest deklarowany w jego imieniu.
Pełna niezależność chmur, selective quota, retention/purge, Git-only
tenant state, pełny Stripe sandbox, PDF/keystore, mail keys, rotacja,
rollback oraz produkcyjne gwarancje pozostają w etapach 2/3.
Nie używać prawdziwych danych. PR #63 scalony po finalnym CI 47525451801 (10/10 PASS), head 1ebba4217f9e6e700816149af5e684589836a447; potwierdzony main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b. Dokumentacyjny head d2c24e32 (CI 47504375888)
9/10: images i rootless-preview ponownie PASS; storage-controller-kind FAIL
na race testu namespace-fence-kind.py (pod/sync-0 jeszcze nie istniał).
Naprawiono wyłącznie synchronizację fixture: bounded rollout status StatefulSet
przed wait konkretnego poda. Wszystkie asercje fencing pozostają bez zmian.
Finalne CI po tej poprawce zaliczone.


## Etap 2 — pełny backend MVP

- [ ] Git-only tenant config, routing, unikalność i koordynacja, bez
  centralnych prototypowych baz i niepotrzebnych LFS/S3.
- [ ] Twarde selective quota, bezpieczna retencja 7 dni i dual purge,
  reauth/cancel/hold, logiczne rozliczanie historii.
- [ ] SMTP Git-only z dual ACK, attachment, cleanup i antyspam; Stripe
  reconciliation, trial, billing i administracja.
- [ ] Dwie niezależne domeny, wszystkie współdzielone usługi active-active,
  automatyczny failover A↔B, replacement enrollment, fencing, routing,
  cutover i bezpieczna emerytura repliki, pełny storage/autoscale,
  realne pomiary recovery/retencji/transferu i limity checkpointu.
- [ ] IAM, obserwowalność, niezależne sekrety i watermark, bezpieczeństwo,
  testy awarii i koszt, kompletny runbook. Produkcyjne dowody zależne od
  autoryzacji zasobów; nie zastępować ich symulacją.

Przyrost etapu 2: poprzedni head b008ca7c492fed43b3aae644f383a672ff396e03
CI 47560891265 10/10 PASS; main CI 47559946086 10/10 PASS. Dodano schema 2
podpisanego account snapshot i replikację dokładnego kandydata w istniejącym
Git/age (frozen development, CI 47571022943 safety i dotnet PASS, 9/10 przy kontroli). Następny commit usuwa działającą bazę provisioningu i zastępuje ją obserwacją native; backup preview zawiera tylko accounts.sqlite. Nowe testy statusu i kind oczekują na CI. Dodano prywatną rezerwację aliasu w istniejącym witnessie: podpis, quorum CAS, niezależny watermark i osobny scope mTLS; timeout nie zwalnia aliasu. Testy realnego etcd/mTLS: safety PASS CI 47572502879. Wydzielono wspólną faktycznie używaną logikę register/verify/resend oraz adapter closed account snapshot (null trial przed weryfikacją, identyczny kontrakt Python/.NET). CI 47572858128 10/10 PASS dla f40e9e2. Następny commit integruje zatwierdzanie accountWatermark w tym samym frozen-anchor CAS z dwoma niezależnymi podpisanymi odczytami Git/age; odczyt i kolejny zapis wymagają zgodnego watermarka. Następny commit: bootstrap generation 1 w dwóch istniejących bare Git na podstawie rezerwacji aliasu, bez writerów, zatwierdzenie przez dotychczasowe challenge/anchor i watermark, odczyt oraz update weryfikacji przed enrollmentem. Test real Git/age + lokalny CAS; poprzedni head c2562362 CI 47654074103 10/10 PASS. Dynamiczny trust enrollment account-enroll w istniejącym witness API: podpisy niezależnych authority, powiązanie z aliasem i alokacją, exact genesis CAS i trust odtwarzany z watermarked state, bez statycznego wpisu tenanta. CI 47658194181 safety real etcd/mTLS PASS; 9/10 przy kontroli. Testy alokacji używają syntetycznych obserwacji. Bootstrap source/target współdzieli dotychczasowe operacje Git/age i scan proof; odbiorca pobiera z HTTPS URL enrollmentu i używa wyłącznie swojego klucza. Test real Git/age i mTLS PASS w CI 47661943740. Aktualizacja przed writer enrollment: wspólny candidate_record/review_candidate/receive_candidate w tenant_config, verify_update_source dla RO Git i account_update_target z enrolled HTTPS URL. Odbiorca sprawdza poprzedni podpisany accountWatermark i podpis/parent/tree/generation następnego rekordu przed CAS, retry bez ACK; dopiero dotychczasowe dwa scan proofs i anchor potwierdzają nową wersję. Wspólny fetch_candidate dla bootstrap i update, bez dwóch prywatnych kluczy w role-local funkcjach. Wrapper replicate_candidate wyłącznie fixture. Test mTLS z błędnym age key i digest oraz retry; exact-head CI 47662684670 10/10 PASS. Dodano rzeczywistą jednorazową alokację finalnych PVC przez istniejący storage-controller: pending alias, static PV binder, zdrowie i osobne cloud/node, opcjonalny sync-live, immutable bootstrap admission bez workloadów i retry exact UID. Test real kind dodany, CI oczekuje; syntetyczny alias fixture, brak fizycznego mountu, bare Git i podpisu hosta. Brak hostowej izolacji wykonania ról i podłączenia rezerwacji/dual bootstrap do register/verify/resend/login, DNS, bezpiecznego zwalniania, live writer flow i usunięcia AppDb. Żadna bramka
etapu 2 nie jest jeszcze ukończona: live bootstrap, routing, koordynacja i
usunięcie SQLite pozostają obowiązkowe.

**Development 2026-12-07 — zintegrowany pre-writer bootstrap na finalnych mountach:** poprzedni exact head bdefe2a3a393b5eeb3a76b99ac8f8fd40aba894a [CI 47792586297](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47792586297) 10/10 PASS; 4aab72be CI 47791124969 9 PASS, images cancelled. Host-local Ed25519 i niezależne age X25519 w root-owned key root poza PVC, przypięte publiczne recipienty w podpisanym accountEnrollment. Nowy kod łączy istniejący allocator/enrollment, role-local bootstrap_source/target, wspólny locked_role (native binding, CRI, host lock i FD/flock), istniejący recovery_source HTTPS/mTLS i witness anchor/accountWatermark. Po enrollment brak LV blokuje zamiast tworzyć nowy; istniejący LV może zostać ponownie zamontowany bez formatowania. Sync używa tylko własnego klucza, utrzymuje blokadę podczas krótkotrwałego eksportu upload-pack; History pobiera dokładny commit i odszyfrowuje swoim kluczem. Eksport bootstrapu z RW mount jest chroniony guardem i brakiem writerów, nie jest fizycznym RO fencingiem recovery. Koordynator zamyka sesję źródła, przekazuje dwa podpisane dowody do istniejącego anchor i sprawdza aktualny podpisany watermark i bound alias; activationAllowed=false, routingAllowed=false. Retry po zatwierdzonym anchor wykorzystuje teraz prywatny dual read-and-compare (patrz aktualny przyrost poniżej), bez fałszywego ACK. Certyfikat hosta ma osobny scope tylko status/alias-status. Dodano regresje real loop-LVM Git/age source, real restricted OpenSSH (fixture forced command), real Git/age/mTLS z koordynatorem (fixture SSH), scope mTLS. Wyniki nowego exact-head CI nieznane przy commicie; sprawdź je. To jeszcze nie pełne E2E dwóch niezależnych hostów, produkcyjna instalacja SSH, trwały mount po restarcie, niezależne backup/rotation sekretów, hostowy pre-writer update, publiczne register/verify/resend/login, routing, live account operations ani usunięcie AppDb/accounts.sqlite. Żadna bramka etapu 2 nie jest zamknięta. Bez nowej stałej usługi, magazynu, kopii, płatnych zasobów ani zmiany cen.

Development 2026-12-07: root-only account_ssh_install.py installs a fixed role-local account_host wrapper and a dedicated OpenSSH authorized_keys file with restrict and a forced command. It validates root-owned paths, fixes arguments and clears inherited environment, refuses command changes or silent key replacement, and supports explicit compare-and-replace of the role's SSH transport public key. Existing sshd configuration is not changed automatically; operator must verify the effective dedicated file and restrictions. CI test uses the installer with a transport fixture, not two actual account hosts; no new service, store, price or data copy. Persistent guarded mounts, independent recovery/rotation of infrastructure and replica secrets, public API/routing/live account state and AppDb removal remain open. Previous exact head cf3d71e0835a03cf613646a3d748a5e831643834 CI 47825693696 10/10 PASS; new CI pending.

Development 2026-12-07: same enrolled pre-writer host now supports local root-only role identity export/restore through account_host, sharing the existing committed role/witness/Git/mount guard. Encrypt only that role’s Ed25519 and age identities to two distinct independent recovery recipients (not replica recipients); never log or transfer plaintext to coordinator. Restore only missing keys after validating exact tenant/alias/role, pinned public identities, native Git/age read and signed watermark; reject existing mismatches, allow exact partial retry, no writer permit or trust change. Same host/UID/PVC only, not provider replacement or age/Ed25519 rotation. Recovery recipients must be separately held and tested by operator; no automatic recovery store, new service, permanent data replica or price change. Real loop-LVM/age regression added with fixture witness/peer; new CI pending.

Development 2026-12-07: explicit one-shot boot mount restoration reuses root-pinned pool inventory, native bound primary PV and authenticated witness; only existing committed pre-writer role, no create/format/reset, no fstab auto-RW mount or live writer admission. Same role-local guarded remount and signed Git/age read; safe counts, skips pending/live/challenge/repair/handoff. Optional systemd unit is oneshot in host mount namespace, disabled until operator installs/enables it. Real inactive LV and lost-mount regression added, API/witness/CRI fixtures; no actual reboot or independent-host evidence. Previous 37765ea CI 47860313762 storage-lvm incl real OpenSSH and native age role identity recovery PASS, safety PASS; full CI not finished at inspection. No new resident service, data store, replica or price change. Live writer mount admission, independent full secret recovery/rotation, actual two hosts, public API/routing/live account state and AppDb removal remain open.

Development 2026-12-07 — public auth contract on pre-writer Git: the existing ControlPlane register/verify/resend/login and authenticated account read share one IAccountAuthStore flow and existing AccountRegistration/AccountGitSnapshot. Explicit GTM_GIT_ACCOUNT_CONFIG in Development selects the actual one-shot account_coordinator --api-config (private bounded stdin/stdout, fixed executable, trusted operator paths, no replica private keys); SQLite and ProvisioningWorker are not registered or initialized in that mode, unfinished endpoints are not mapped, readyz remains 503 and CanWrite=false. The coordinator derives the HMAC alias, reserves one UUID, uses native static allocator/role-local bootstrap, independently reads both exact anchored Git/age snapshots and returns only the account/version/digest. Verify/resend preserve technical credentials and unrelated account fields, use expected version/digest and existing dual update/anchor/watermark, verify committed read before HTTP ACK or SMTP. Login/account read require matching UUID/email and dual read. Missing is only authenticated unreserved/absent; pending or ambiguous state never means absence or permits replacement. See signed-candidate resumption below. A bounded development-only allowlist (at most 20 synthetic emails), preallocated static pool, one local in-flight operation and existing auth rate limiter limit fixture allocation; they are NOT production distributed abuse/anti-enumeration/cost admission. No real paid provisioning, new service, permanent replica, business store, user-key access or price change. Exact head f662e3e6ff1f883589e17e58609aaa194b1a5356 [CI 47883390917](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47883390917) 10/10 PASS. Added HTTP contract fixture tests (no SQLite/failed ACK/verification/login/blocked live endpoints) and real Git/age/mTLS coordinator bridge tests (fixture SSH/allocation, lookup/resend/verify and exact retry), not a full HTTP-to-two-host or SMTP E2E. Public production registration, distributed abuse protection, routing/live writer admission, full live account operations, independent host/reboot/secret recovery and AppDb removal from preview remain open; no stage-2 gate closed.

Development 2026-12-08 — the same private coordinator now resumes an already signed pre-writer Git candidate during public lookup (and pending registration retry). Only an existing alias/enrollment and account challenge are eligible; resume sends no replacement account/technical payload, uses the same role-local guards, independent decryption, exact previous/version/refs/recipient validation, two proofs and anchor/watermark CAS. It never creates or resets refs on Sync, credentials, alias or allocation; a registration retry can return conflict only after the original account is committed and dual-read, not issue a token to the new request. An expired unbound alias, missing enrollment, invalid signed candidate, ambiguity or divergence remains blocked. If a bound update was interrupted before any candidate was published, only an exact dual read of the OLD anchored refs and signed watermark under the existing signed account challenge may proceed. No mutation or early ACK; a subsequent auth update may use that challenge, which may be renewed after expiration. Missing bootstrap candidates remain blocked. SMTP token delivery after process loss still requires resend after cooldown; empty/partially initialized bootstrap recovery and distributed abuse/cost admission remain open. Real Git/age/mTLS coordinator fixture tests cover pending bootstrap and loss before/after target update; a further test exercises an expired bound challenge without any candidate and checks unchanged refs/generation before the next update; actual HTTP/two independently installed hosts and SMTP E2E still unverified. No new service, permanent replica, database, price or trust boundary; recovery adds bounded host/verification work, cost to measure. First resume commit b03f291d0e967a57838860a7c0dcedd3261a5a0a CI 48041636190: 8/10 jobs passed, zero failures, real Git/age configuration step passed at inspection. Exact head 8ca8e018e331a5a4507cd9efce9cf8397e5cf5f9 CI 48042621096 finished 10/10 PASS; no stage-2 gate closed.

Development 2026-12-08 — distributed pre-allocation admission: the existing alias-reserve path now consumes one slot on the same signed, independently watermarked etcd quorum BEFORE any new alias or native PVC allocation. One fixed coordination key registration-admission stores at most 20 timestamps over a rolling 24-hour window (provisional development limit, not a commercial capacity decision). Same UUID/alias retry does not charge again or extend its deadline; competing CAS, uncertain responses and clock rollback block, and a charged slot is never refunded after an ambiguous alias write. Expiry never frees the alias. A bound registration retry also requires an exact dual Git read before conflict, not a bare alias claim. No new service, business database, tenant data copy, role private keys or price change. Existing Development-only allowlist/static pool/readyz=503/CanWrite=false remain. This is a global allocation-attempt ceiling, not production per-IP/email abuse protection, anti-enumeration, verified-email-first admission, outstanding-reservation reclaim or measured fleet capacity. Real three-member etcd regression added for independent callers, last-slot race, retry, rollback, rolling expiry and no alias reuse; native Git/age regression added for confirmed conflict. Exact-head tests pending. No stage 2 gate closed.

Development 2026-12-08 — verification SMTP ACK: the actual shared EmailVerificationService now uses a fresh STARTTLS connection for at most one retry of the SAME already committed verification token on uncertain/temporary SMTP failure or a 12-second attempt deadline. Permanent SMTP rejection and HTTP cancellation are not retried. No additional Git update, persisted plaintext token, outbox, service or store; duplicate delivery carries the same link. If both attempts fail, the public API still returns 503, and any accepted link remains valid; the existing 10-minute resend cooldown remains. If the HTTP process dies before delivery, the random token cannot be recovered from SHA-256; subsequent resend after cooldown remains necessary. This is bounded in-process ACK handling, not exactly-once SMTP or a durable cross-process delivery guarantee. HTTP contract tests with account store and accepted-DATA/lost-ACK transport fixtures check exact token, one committed update, double failure, cooldown and verification; permanent rejection/cancellation regression added. Actual native two-host HTTP/STARTTLS E2E and cross-process delivery recovery remain open. No stage 2 gate closed; no price change or paid resources.

## Etap 3 — komplet klienta i odbiór MVP

- [ ] Avalonia: Windows, Linux x64/ARM64 Flatpak, Android, iOS i WWW,
  native bridges, keystore, bezpieczny recovery, pełny UX i parytet
  z jawnymi ograniczeniami platform, PL/EN.
- [ ] Historia, purge, rozliczenia, konta, mail, synchronizacja, automatyzacje,
  billing i zarządzanie planem na platformach; testy utraty urządzenia.
- [ ] Pakiety instalacyjne i podpisy, pełne E2E i bezpieczeństwo,
  rzeczywiste testy platform, awarii chmur i wydajności, instrukcje
  użytkownika/operatora, odbiór bez AI oraz koszt.
- [ ] Wszystkie wymagania specyfikacji i release acceptance sprawdzone
  indywidualnie, nie tylko powyższa skrócona lista.

## Warunki pracy

Przed każdym ref update sprawdź main i head, CAS. Utrzymuj jeden aktywny
PR, aktualizuj handoff i checklistę, naprawiaj CI na tej samej gałęzi.
Nie scalaj etapu 1 tylko dlatego, że launcher lub pojedynczy test działa.
Etap 1 pozwala zacząć testy wcześniej, ale nie jest ukończonym MVP.


**Development — finalny LV i host enrollment Git (2026-12-06):** exact head 24739d85b82763297f4ef8078d4e0fb31171d230 [CI 47680129524](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47680129524) 10/10 PASS (real kind native binder/admission, loop-backed LV/Git/Ed25519 z fixture API/CRI). account_host.py nadal używa read-only native allocation, wspólnego guard PV/LV/mount, przypiętego FD/flock, CRI i braku workloadów. Nowy jawnie development-only tryb `--prepare-development-volumes` dla root-owned inventory z lvUuid=null: przypięty VG UUID z jednym PV, dokładna capacity finalnego PV, linear LV nazwany PVC UID i ownership tags, mkfs wyłącznie na LV utworzonym w tym samym wywołaniu, ext4 UUID=PVC UID, native mount i ponowne sprawdzenie LV/PVC/node/alias przed podpisem. Retry nie formatuje, nie usuwa, nie zwalnia i nie retargetuje; pusty LV po przerwanym mkfs bez poprawnego UUID blokuje się. Host lock; funkcja podpisująca otrzymuje tylko publiczny klucz jednej repliki. account_coordinator.py łączy istniejący allocator, przypięte niezależne SSH forced commands według node UID i istniejące account-enroll. Host przyjmuje wyłącznie tenant/alias na stdin; nowy pool_config wyprowadza finalne bindingi z tego samego read-only bindera i stałych root-owned slotów PV UID→pvName/mount/VG UUID, bez ręcznego per-tenant inventory. Host-local Ed25519 tworzone raz w niezależnym root-owned 0700 key root poza PVC, atomic create bez overwrite; signer otrzymuje tylko public DER, coordinator tylko podpisany proof. Witness weryfikuje dwa podpisy, retry odczytuje istniejący enrollment zamiast generować nowe dowody. Brak nowego protokołu biznesowego, serwisu, stałej kopii i zmiany cen. Dodano real LVM test create/mount/remount/dirty retry, kind coordinator z fixture SSH/witness oraz real mTLS rozróżnienie missing od błędu status. CI 47686464596 FAIL storage-lvm (placeholder UUID); poprawka dbd31460 CI 47686587143 dotarła do podpisu, FAIL asercji LF fixture; f3c2a755 CI 47686716441 8/10 PASS przy kontroli (real LVM create/mount/remount i dirty preservation, kind coordinator/binder, safety mTLS PASS), images/rootless-preview w toku. Nowy test real host local key retry/permissions i kind pool slot substitution oczekuje exact-head CI. Nadal potrzebne instalacja restricted SSH, rzeczywiste dwa hosty, niezależne secret stores i backup/rotation, age identities, Git/age bootstrap i pre-writer update na finalnych mountach, publiczne API, routing i writer handoff, kontrola kosztu/abuse przed rejestracją i usunięcie AppDb. Nie zamyka żadnej bramki etapu 2 ani nie zezwala na produkcję. Runbook zawiera diagnozę.


Development 2026-12-07: bound-alias read-only final allocation verification (no new claims/LV/keys), role-local guarded exact Git/age snapshot load on existing mounts, and coordinator dual read-and-compare against the same signed accountWatermark and unchanged witness state. Bootstrap retry after committed ACK returns success only for an identical version-1 technical/account payload; mismatch or subsequent update blocks. Private pinned SSH only; no public read or routing authorization, no extra service/store. Tests added for native kind binding, real final LV read/remount and wrong watermark/CRI, dual read and lost ACK with Git/age fixture. CI pending. No stage 2 gate closed; full two-host setup, persistent mounts, independent secret recovery/rotation, pre-writer update and live API remain open.


Development 2026-12-07: wired the existing next-record stage/candidate/receive/scan protocol to the same final-volume role hosts and coordinator. Exact signed account_pre_enrollment challenge is explicitly scoped to the current anchor and existing alias; ordinary reads still block during challenge. One role stages or reuses only the identical next version, peer independently receives/validates and signs, coordinator commits the existing dual anchor/watermark. Exact expected previous version/digest and retry after target or final ACK loss; no new data store/service or private replica-key sharing. New native Git/age+mTLS fixture tests and host dispatch wiring await CI; no actual two independent host end-to-end proof, no public API, rotation, persistent mounts or writer admission.
