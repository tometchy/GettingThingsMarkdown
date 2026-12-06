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

## 2. Aktualny stan prac — punkt kontrolny 2026-12-06

- Etap 1: PR #63 scalony, finalny head 1ebba4217f9e6e700816149af5e684589836a447, CI 47525451801 10/10 PASS. Main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b, push CI 47559946086 10/10 PASS. Automatyczne kryteria etapu 1 zaliczone; odbiór właściciela, picker, pełne ARM64 E2E i produkcja nadal otwarte. OWNER-PREVIEW.md; tylko dane testowe.
- Etap 2: jedyny otwarty draft [PR #64](https://github.com/tometchy/GettingThingsMarkdown/pull/64), branch mvp/stage-2-backend, bez konfliktu z main przy kontroli. Poprzedni head c25623629a8f1f96fa34dd1e0dd394b815119d41: [CI 47654074103](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47654074103) 10/10 PASS.
- Implementacja etapu 2 dotąd: wspólna kanonizacja email, prywatny HMAC alias; Stripe lookup subscription + latest_invoice i sprawdzanie UUID/customer/subscription/price, retry bez ACK (SQLite preview); SMTP exact dual ref ACK, dopięcie częściowej replikacji, blokada rozbieżności, retry i limity 200 kopert/512 MiB/100 na dobę + rezerwa fizyczna; brak cleanup/production fencing/watermark SMTP. Usunięto ProvisioningDb/tenants.sqlite i backup tej bazy, projekcja statusu z Kubernetes/Gitea/Syncthing. AppDb/accounts.sqlite i legacy backup kont nadal istnieją.
- Podpisany tenant.json.age schema 2 z zamkniętym account snapshot, AccountRegistration faktycznie używany przez register/verify/resend oraz AccountGitSnapshot (.NET/Python contract, trial null przed weryfikacją); exact reviewed dual Git CAS, niezależne age keys, idempotent retry, blokada rozbieżności. Prywatne alias-reserve/alias-status w istniejącym witness API, osobny mTLS scope, podpis, quorum CAS i niezależny watermark, 15-min deadline nie zwalnia aliasu. Frozen-anchor-commit zatwierdza accountWatermark wraz z anchor po dwóch niezależnych scan proofs i odszyfrowaniu, odczyt i następny zapis wymagają zgodnego watermarka. Bootstrap generation 1 na dwóch prealokowanych bare repo bez writerów, cztery wymagane refy, binding HMAC i dual anchor/watermark, pre-writer update weryfikacji przez stage/replicate/anchor. Alias bound nie jest routingiem.
- Commity abce81db0a331a5126946eb8b557513701c6c67d i a90dacfffd1392f0378327d9ab9584bc67f1f5c4: dynamiczny trust enrollment przez rzeczywistą prywatną operację account-enroll istniejącego witnessa. Pinned niezależne klucze alokacji, dwa podpisane dowody tenant/alias/role/cloud/PVC UID/node UID/Ed25519 public key/HTTPS source URL/time/emptyBareGit/writersAbsent; zgodna aktualna rezerwacja; CAS genesis i accountEnrollment w tym samym podpisanym watermarked state, odzyskanie trust po restarcie bez statycznej konfiguracji tenanta, ścisły idempotent retry, alias-bound challenge retry bez przedłużania. Statyczny development trust zachowany. Dodano regresje real etcd, mTLS i Git/age (fixture lokalnych repo i syntetycznych dowodów alokacji). CI 47658194181: 9/10 PASS przy kontroli (safety z realnym etcd/mTLS, .NET, rootless-preview, browser, oba desktop, LVM, infrastructure, kind); images w toku. [CI](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47658194181). Po commicie dokumentacji sprawdź faktyczny najnowszy head i jego CI.
- Head 5ec9f9c95cbbfcfe5444fb7051f5bc45e9f61388 CI 47658985865 10/10 PASS; main i jedyny draft #64 bez konfliktów. Kolejny commit rozdziela bootstrap_source i bootstrap_target, wykorzystuje dotychczasowe Git CAS, replica_scan, publiczne bindingi enrollmentu w prywatnym statusie witnessa oraz istniejący mTLS upload-pack. Dodano test real Git/age/mTLS na loopback i odrzucenia złego klucza/proof; Commit 121c99fb60824da276512d5ddec1c75b15d670a0: CI 47661943740, 9/10 PASS przy ostatniej kontroli, real Git/age/mTLS PASS; images: cancelled. Nie jest to hostowa izolacja, alokacja ani live API. Wrapper dwóch kluczy wyłącznie fixture.
- Head implementacyjny 377d242a5676da393a998c5b7bc41db772a6735e: wspólny candidate_record/review_candidate/receive_candidate, pre-writer account_update_target pobiera exact commit z enrolled HTTPS source, odszyfrowuje i weryfikuje poprzedni watermark lokalnie przed Git CAS. Bootstrap i update współdzielą fetch_candidate, dotychczasowe wrappery z dwoma kluczami tylko fixture. Test mTLS w dynamicznym enroll rozszerzono o update, błędny klucz/digest i retry bez ACK. CI 47662527491 tego commitu oczekuje na sprawdzenie; następny commit wyłącznie dokumentacyjny, sprawdź jego dokładny head i CI. Nadal brak realnych hostów/PVC i integracji API.
- Exact head 137699c3ab30e3078c0148d26f37c41497a149e6 CI 47662684670 10/10 PASS; 377d242 CI 47662527491 5 PASS/5 cancelled. Następny przyrost w tym samym PR: account_allocator.py w istniejącym storage-controller rzeczywiście tworzy finalną namespace UUID i PVC sync-data/history-data (+ sync-live) przez native static binder, tylko pending rezerwacja, zdrowe inventory, exact UID, role w różnych cloud/node, retry bez retargetu, wspólne sprawdzenie overlap z repair allocator. Opcjonalny Helm actor i admission bez writerów, immutable marker/claim, domyślnie wyłączony. Head f9b448c96b54d9fe6e7101df82d2ce91bfce6972, [CI 47679266223](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47679266223) 9/10 PASS przy kontroli, real kind final allocation/admission PASS, images w toku; sprawdź stan końcowy. Sam wynik allocated nie jest enrollment proof. Brak bezpiecznej obsługi kosztu/abuse/reclaim przed weryfikacją; nie uruchamiaj produkcji.
- Exact head 24739d85b82763297f4ef8078d4e0fb31171d230: CI 47680129524 10/10 PASS, w tym storage-lvm i kind. account_host.py przygotowuje finalny bare Git i podpis jednej roli (read-only native allocation, LVM/mount guard, CRI, flock, brak prywatnego klucza repliki).
- Najnowszy przyrost w tym samym PR: account_host.py --prepare-development-volumes z root-owned inventory lvUuid=null, native linear LV w przypiętym single-PV VG, ext4 UUID PVC, bez formatowania istniejącego LV, remount/retry i brak cleanup. Wspólny verify_pv z istniejącym stagingiem, host_lock. account_coordinator.py wywołuje oba hosty przez istniejący OpenSSH, pinned host keys i oddzielne restricted forced commands; stdout podpisy trafiają do istniejącego witness account-enroll. Odczyt mTLS rozróżnia wyłącznie jawny witness_state_missing, retry enrollment bez ponownego podpisywania. Test real LVM create/mount/remount/dirty retry, kind coordinator z fixture transport/witness, mTLS status w safety. Head 0c9f6fed CI 47686464596: storage-lvm FAIL przed lvcreate (zastępczy UUID był niezgodny z regex LVM); poprawka usuwa zastępczy UUID, jawny allow_unallocated tylko dla nowego host inventory i nadal waliduje faktyczny UUID po lvcreate. Poprawiono też błędny fixture UUID. Head dbd31460 CI 47686587143: real lvcreate/mkfs/mount i podpis dotarły do sprawdzenia HEAD, FAIL w fixture z literalnym backslash-n zamiast LF; poprawiono asercję bytes. Head f3c2a7556174321e9e2ad95cb52af57212d365e6 CI 47686716441 8/10 PASS przy kontroli: storage-lvm (real LV creation/remount/dirty retry), storage-controller-kind (real binder + fixture coordinator) i safety (mTLS status) PASS, images/rootless-preview w toku. Kolejny przyrost: pool_config wyprowadza host inventory z real bindera i stałych PV UID→pvName/mount/VG UUID slotów zaufanego hosta; eliminuje ręczny per-tenant inventory. Host generuje atomowo jeden lokalny Ed25519 private key w root-only 0700 poza PVC i przekazuje signerowi tylko public DER; retry nie nadpisuje. Dodano real LVM test key retry/permissions i kind pool slot substitution. Sprawdź najnowszy exact-head CI; żadna bramka jeszcze nie zamknięta.
- Główne blokery: stały trusted pool inventory i restricted SSH nadal wymagają instalacji infrastrukturalnej; brak rzeczywistego wdrożenia SSH na obu hostach, niezależnego secret store/backup/rotation, age identities i trwałego mount po restarcie. Dokończ tę ścieżkę, role-local Git/age na tych samych finalnych mountach, publiczne register/verify/resend/login i routing/live account operations, usunięcie AppDb. Nie zwalniaj aliasu po timeout i nie formatuj istniejącego LV. Dynamiczny writer enrollment/handoff jawnie blokowany do zweryfikowanego admission/handoff. Nie scalaj częściowej implementacji. Brak płatnych zasobów.
- Zachowane prymitywy #48–62: Git/age, RO LVM, native reconnect, świadectwa Witness, generation binding, startup record, frozen anchor, pełne refs, split tmpfs, idle SIGKILL, paired binding i LVM, read-only re-verification. Limity checkpointu: 32 MiB compressed, 128 MiB expanded, 20 tys. wpisów, 4 MiB metadanych. Brak produkcyjnego remount/capture, native semantic proof, fizycznej niezależności dostawców, replacement enrollment i cutover.

## 3. Następne priorytety

Kontynuuj TEN SAM PR etapu 2 aż do pełnej checklisty MVP-DELIVERY.md. Najpierw sprawdź exact-head CI i napraw regresje. PRIORYTET: podłącz publiczne register/verify/resend/login do rzeczywistego Git-only bootstrap i pre-writer aktualizacji. Użyj istniejącego witness alias-reserve/status, account-enroll i challenge/anchor/accountWatermark oraz AccountRegistration/AccountGitSnapshot. Użyj account_allocator.py do finalnych PVC bez pełnych workloadów i account_host.py do fizycznego mount/LV guard, finalnego bare Git i podpisów hostów, po weryfikacji exact-head CI. Wykorzystaj nowy account_coordinator.py i account_host.py --prepare-development-volumes: użyj nowego pool_config i host-local Ed25519, dokończ niezależne age identities, backup/rotation infrastrukturalnych kluczy, zainstaluj i przetestuj rzeczywiste restricted SSH na niezależnych hostach, trwałe mount po restarcie oraz role-local uruchomienie istniejącego Git/age na tych samych finalnych ścieżkach, bez kopiowania do innego repo. Nie rozszerzaj publicznego API o możliwość przekazywania ścieżek/authority keys lub dowodów hosta. Podpisy alokacji muszą wynikać z rzeczywistego sprawdzenia bindingu, pustego bare Git i braku writerów; nie przyjmuj dowodów od publicznego klienta. Rozdziel wykonanie Git/age między role, nie umieszczaj obu prywatnych age/replica keys w ControlPlane ani jednym wspólnym produkcyjnym procesie. Zachowaj dokładnie ten sam protokół bootstrap_candidate/stage/replicate/anchor; refaktoruj go dla niezależnych wykonawców zamiast tworzyć konkurencyjny protokół lub magazyn. Nie ACK rejestracji przed dual anchor/watermark, nie zwalniaj aliasu po samym timeout. Dokończ routowalną projekcję aliasu, bezpieczną zmianę email, normalny live writer/account operations, usuń AppDb/accounts.sqlite i backup. Nie twórz kolejnych izolowanych prototypów. Potem selective quota, retention/purge, SMTP, billing (okresowe reconciliation, dual Git CAS płatności i testy sandbox), recovery A↔B, replacement enrollment, fencing, routing, cutover, storage i realna niezależność. Etap 3: platformy klienta, UI, pakiety, PL/EN i pełny odbiór. Bez porzucania wymagań i bez produkcji/płatnych zasobów bez zgody.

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
