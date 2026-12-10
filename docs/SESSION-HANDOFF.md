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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-10

- Etap 1: PR #63 scalony, finalny head 1ebba4217f9e6e700816149af5e684589836a447, CI 47525451801 10/10 PASS. Main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, push CI 47559946086 10/10 PASS. Odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte; OWNER-PREVIEW.md, tylko dane testowe.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch mvp/stage-2-backend, main unchanged, mergeable przy kontroli. Last verified exact head bbf0a8de9591a060b67d5e31e59b0bf53f5186d3, [CI 48392401996](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/48392401996) **10/10 PASS**, including real HTTP/password E2E. Latest inspected head ab42a7b438c9a989fdd3ed13e18b1c6813cc4458, CI 48483761571 **8/10 PASS**; fast native History preflight and desktop pairing failed. The current commit changes native shutdown/diagnostics and fixed-work pairing validation; recheck actual head and exact CI before proceeding.
- Development-only native History preparation: an explicit local root-only account_host --prepare-history-image sha256:<local image ID> reuses the enrolled final LVM mount and committed pre-writer account guard, requires verified email and empty main, bounds the bootstrap repository to 4 MiB and requires 32 MiB free, then runs the existing native Gitea metadata rebuild in a one-shot network-none Podman container with read-only source and dedicated temporary staging on the same History PVC. It verifies exact refs, Gitea permissions including denied reader push, clean SQLite technical metadata, original mount identities and unchanged committed account. The authoritative bare repository is untouched. No new permanent service, data replica or price change. A repeated/partial stage blocks rather than overwriting. No promotion, startup path migration, Sync checkpoint, writer admission, routing or activation is authorized. Exact-head CI 48414731061 (25db1dbacb00e48ae0c0dfb37ec80423736ca44b) completed 9/10 PASS; storage-controller-kind failed during native Gitea preparation after successful earlier HTTP phases. The original generic error did not establish the cause. The same one-shot invocation now uses explicit writable temporary HOME on its otherwise read-only container filesystem; Podman exit 125/126/127 and bounded native source-line/category diagnostics distinguish runtime and preparation failures without printing credentials or raw output. A fast real Podman empty-main regression runs before the long integrated HTTP test, using the same invocation; the original E2E assertions remain unchanged. Exact-head CI 48483761571 (ab42a7b438c9a989fdd3ed13e18b1c6813cc4458) completed 8/10 PASS: storage-controller-kind failed in the fast native History preflight at history_metadata_rebuild.py line 156 (child.send_signal(SIGTERM)); cleanup could have masked an earlier failure. The HOME change alone did not resolve it. The images job independently failed on a real HTTP pairing request with RegexMatchTimeoutException in SyncthingTenantApi.ValidId. The existing Gitea rebuild now requests native authenticated manager shutdown using its explicit isolated loopback URL and requires the actual child to exit successfully before offline Git/SQLite verification; failed-stage process cleanup cannot replace the original exception, and a bounded allowlist of errno names distinguishes native IO failures. No new privileges or network access. The existing pairing validator now checks the exact 63-character ASCII format in fixed work without regex or timeout; new unit regression covers malformed groups, separators, Unicode and trailing newline. Neither fix has been executed in this session; exact-head native preflight, full account HTTP E2E and real desktop pairing CI remain required. No gate closed, no admission or routing change, no extra service, data copy or price change.
- Exact-head [CI 48351017698](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/48351017698) (`e8ea5b2757899db065550e44beff6d48b8c1337a`) completed **10/10 PASS**. The storage-controller-kind job explicitly passed `account-http-e2e.py`: two real API processes, restricted SSH, separate native LVM/mount namespaces, dual Git/age, witness mTLS/quorum, actual STARTTLS with both DATA ACKs lost, real cooldown and API restart, same-link recovery, verification/login and existing-only remount following History outage. No SQLite or writers. One disposable runner/kernel, not independent cloud providers or live failover.
- Development pre-writer account operation (commit `e6496f78083e2018cd016a95c05ad8addf31ac8f`): authenticated `GET /api/tenant` returns Pending with no device or route, after verified dual account read. `POST /api/account/password` requires verified email, current password, bounded new password (12–1024 characters), existing distributed per-source/per-alias admission and exact dual Git version/digest CAS. The private coordinator permits only passwordHash in this operation; verification updates still cannot change it. JWTs carry a domain-separated HMAC credential stamp (no password/hash disclosure), validated against the current committed snapshot for every Git-mode authenticated route, including the password operation. Old sessions, including legacy tokens without the stamp, require login; preview mode does not enforce the stamp. No claim of cancelling requests already in flight; no user E2EE keys changed. The new session is returned only after dual ACK. Same candidate retry and recovery use the existing path. Added HTTP and native Git regression cases, including lost target ACK, unrelated-field rejection, cross-API stale JWT denial and old/new password login. Exact-head CI 48392401996 PASS. This is not live writer admission, routing publication or full account migration. No new service, permanent replica, database, paid resource, price or trust boundary; per-request authenticated dual read is retained and password change adds the existing quorum admission and dual update.
- Wcześniejszy stan: kanonizacja email, prywatny HMAC alias; Stripe subscription/latest_invoice i weryfikacja UUID/customer/subscription/price, retry bez ACK (SQLite preview); SMTP exact dual ref ACK, częściowa replikacja, blokada rozbieżności, retry i limity 200 kopert/512 MiB/100 na dobę + rezerwa fizyczna; brak cleanup/production fencing/watermark SMTP. Usunięto ProvisioningDb/tenants.sqlite i backup tej bazy, projekcja statusu z Kubernetes/Gitea/Syncthing. AppDb/accounts.sqlite i legacy backup kont nadal istnieją w preview.
- Podpisany tenant.json.age schema 2 z zamkniętym account snapshot; exact dual Git CAS, niezależne age keys, signed accountWatermark i dwa scan proofs, binding HMAC/UUID, cztery refy; prywatny alias-reserve/alias-status, mTLS scope, podpis, quorum CAS i niezależny watermark, 15-min deadline nie zwalnia aliasu. Dynamiczny account-enroll: dwa podpisane dowody alokacji, PVC/node UID, Ed25519 public key/age recipient/HTTPS URL; native binder i role-local final LVM/ext4, guarded remount, restricted SSH, niezależne Git/age i witness. Retry weryfikuje exact candidate/anchor, nigdy reset lub podmiana UUID. Host-local key backup/restore dla tej samej tożsamości i mount restore systemd oneshot; nie jest to rotacja, niezależny reboot ani live writer admission.
- Development-only GTM_GIT_ACCOUNT_CONFIG: register/verify/resend/login/account/tenant pending/password; brak AppDb i ProvisioningWorker w tym trybie, testowa allowlista, readyz 503, CanWrite=false, routingAllowed=false. Bounded distributed 20/24h allocation attempts i auth admission 60/60s global, 10/source, 10/alias, brak surowych IP/mail, HMAC. Brak produkcyjnej ochrony anti-enumeration/trusted ingress, verified-email-first, reclaim i pomiarów. Keyed verification recovery przez niezależny GTM_VERIFICATION_TOKEN_KEY, dwa SMTP STARTTLS attempts, identyczny token i expiry, 10-min cooldown. Nie jest to exactly-once. Przerwane bootstrapy bez kandydata i expired pending pozostają zablokowane; bound update bez kandydata pozwala tylko na dokładny stary odczyt pod signed challenge.
- Zachowane mechanizmy #48–62: Git/age, RO LVM, native reconnect, świadectwa witness, generation binding, startup record, frozen anchor, pełne refs, split tmpfs, idle SIGKILL, paired binding i LVM, read-only re-verification. Limity checkpointu: 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych. Brak produkcyjnego remount/capture, native semantic proof, fizycznej niezależności dostawców, replacement enrollment i cutover.
- Bloker następny: account_allocator.yaml blokuje wszystkie workloady w namespace bootstrap, writer_fence.py odrzuca dynamiczny enrollment konta, a committed_role jest pre-writer-only. Nie zdejmuj blokady ani nie zmieniaj routingAllowed bez zweryfikowanego handoffu. Bootstrap zawiera bare Git i technical historyPasswords; strict startup potrzebuje rzeczywistej tożsamości Sync, checkpointu, powiązanych wolumenów, native Gitea metadata, właściwych tożsamości podów i permitu. Użyj istniejącego native rebuild/startup/fencing, nie twórz drugiego protokołu. Po potwierdzeniu nowego CI dokończ rzeczywiste przygotowanie Sync i bezpieczną promocję History (konfiguracja i hooks z /stage/history do docelowych ścieżek, ponowna weryfikacja aktualnego anchor), dopiero wtedy enrollment/permit/routing. Nie pozostawiaj trzeciej kopii po handoffie.
- Żadna pełna bramka etapu 2 nie jest zamknięta. Nowych testów nie wykonano lokalnie: środowisko edycji przez GitHub connector, brak dotnet i dostępu do klonowania repo. Zweryfikuj dokładny CI; nie deklaruj PASS na podstawie kodu.

## 3. Następne priorytety

1. Sprawdź najnowszy head i wszystkie joby exact-head CI, szczególnie rozszerzone account-http-e2e.py, native tenant-config.py i .NET GitAccountAuthModeTests. Napraw pozostałą faktyczną regresję, bez zmiany asercji. W pierwszej kolejności sprawdź native preflight (graceful manager shutdown, pierwotna przyczyna z nowym kodem errno) oraz images (pairing/ValidId).
2. Priorytet: rzeczywisty verified bootstrap-to-writer handoff, native przygotowanie Sync/Gitea z zatwierdzonych Git na finalnych wolumenach, startup identity/checkpoint/permit/fencing, routing i realna synchronizacja od rejestracji. Zintegruj istniejące mechanizmy, nie dodawaj izolowanych prototypów. Potem live account reads/writes przy współbieżności main/mail, rotacja aliasów, globalne i role-local secrets, restart, production abuse/cost admission i usunięcie AppDb/accounts.sqlite oraz legacy backup po pokryciu wszystkich operacji.
3. Dokończ wszystkie bramki MVP-DELIVERY: selective quota, siedmiodniowa retencja, purge/reauth/cancel/hold, SMTP cleanup i attachment/antyspam, billing/Stripe/admin, storage/autoscale, fencing/failover/replacement/cutover/scrub, IAM/observability, testy i runbook. Niezależność dostawców wymaga niezależnych dowodów, nie symulacji. Bez płatnych zasobów.
4. Nie twórz nowego PR-a, nie scalaj częściowej implementacji. Pracuj możliwie długo w tej samej sesji; przed przekazaniem aktualizuj handoff i podaj kompletny prompt.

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
