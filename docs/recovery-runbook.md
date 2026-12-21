# GTMD — instrukcja diagnozowania i odzyskiwania

**Cel:** operator ma móc samodzielnie ustalić, co jest nie tak, bez czytania
całego kodu i bez AI. To instrukcja dla aktualnych mechanizmów
deweloperskich, nie gotowa procedura produkcyjnego cutover.

## 1. Model w pięciu zdaniach

- Sync przyjmuje zaszyfrowane pliki Syncthing i zapisuje je do Git.
- History ma drugą pełną kopię Git oraz odtwarzalne metadane Gitea.
- Git jest źródłem danych i historii; witness przechowuje tylko metadane
  ostatniego zatwierdzonego stanu, retencji oraz prawa do zapisu.
- Obie kopie muszą się zgadzać przed zatwierdzeniem nowej generacji.
- Awaria nie uprawnia do nadpisania którejkolwiek kopii ani wznowienia
  Syncthing z pustym indeksem.

## 2. Najpierw diagnoza, bez zmiany danych

W izolowanym środowisku testowym, ze zweryfikowanymi ścieżkami do kopii
i aktualnym witness, po potwierdzonym zatrzymaniu obu writerów:

```bash
python3 server/integrity/diagnose_replicas.py \
  --sync "$SYNC_REPO" --history "$HISTORY_REPO" \
  --endpoint "$WITNESS_URL" --ca "$WITNESS_CA" \
  --cert "$WITNESS_CERT" --key "$WITNESS_KEY" \
  --public-key "$WITNESS_PUBLIC_KEY" --tenant "$TENANT"
```

Zmienne oznaczają lokalne ścieżki do obu repozytoriów i plików
certyfikatów/kluczy, adres HTTPS i techniczne ID tenanta. Nie umieszczaj
zawartości kluczy w terminalu, zgłoszeniu ani logach. CLI nie przyjmuje
samego zapisanego anchor jako dowodu aktualności. Błędy
`recovery_status_missing_retention_digest` lub `recovery_status_missing_manifest`
oznaczają niezgodną wersję API witness, a nie uszkodzenie Git: sprawdź wersje
obu komponentów przed ponowieniem. Nie omijaj kontroli. Nie uruchamiaj go
na aktywnych writerach. Nie dowodzi fizycznej niezależności dysków;
mount binding i niezależne scan proofs nadal są obowiązkowe.

| Wynik | Co oznacza | Co robić |
| --- | --- | --- |
| anchored_equal | Obie kopie odpowiadają bieżącemu anchor | Sprawdź stan roli, mounty i uprawnienia; nie uruchamiaj writerów na podstawie samego wyniku. |
| candidate_unreplicated | Jedna kopia ma dodatkowe append-only commity, druga jest zatwierdzona | Zachowaj obie, sprawdź różnice i niecommitowane dane; nie cofaj nowszej kopii. |
| candidate_replicated_unanchored | Obie kopie mają ten sam nowszy manifest | Rozważ istniejące frozen final anchor po niezależnych scan proofs; to nie jest automatyczne zatwierdzenie. |
| blocked | Niezgodność, uszkodzenie, zmiana stanu lub nieznany przypadek | Zachowaj obie kopie, wyjaśnij przyczynę, nie wykonuj automatycznej naprawy. |

Kody `ref_set_changed`, `protected_ref_changed`, `history_not_append_only`
wskazują etap porównania. `git_merge_base_exit_128` oznacza błąd samego Git
lub brak obiektu, nie zwykłą rozbieżność historii. `recovery_state_changed`
oznacza, że witness zmienił się w czasie kontroli; nie wykorzystuj wyniku.

## 3. Przygotowanie brakującej kopii kandydata (tylko development)

Jeżeli wynik to `candidate_unreplicated`, operator może po sprawdzeniu
stanu źródeł przygotować **nową izolowaną kopię**. Użyj tego samego
polecenia z sekcji 2 z dodatkowymi argumentami:

```bash
python3 server/integrity/diagnose_replicas.py \
  --sync "$SYNC_REPO" --history "$HISTORY_REPO" \
  --endpoint "$WITNESS_URL" --ca "$WITNESS_CA" \
  --cert "$WITNESS_CERT" --key "$WITNESS_KEY" \
  --public-key "$WITNESS_PUBLIC_KEY" --tenant "$TENANT" \
  --stage-candidate "$NEW_STAGE_REPO" \
  --expected-candidate-digest "$REVIEWED_CANDIDATE_DIGEST"
```

`REVIEWED_CANDIDATE_DIGEST` to dokładna wartość candidateDigest z poprzedniej
diagnozy; nie jest to hasło ani uprawnienie do naprawy. NEW_STAGE_REPO musi
być nieistniejącym katalogiem na zweryfikowanej przestrzeni staging,
poza oboma repo. Sprawdź wolne miejsce i brak aktywnych writerów.
`candidate_staged` oznacza zgodność nowej kopii Git; **obie stare kopie
pozostają nietknięte**. Wymagane osobne potwierdzenie stanu Sync/History,
mountów, retencji i niezależne scan proofs przed final anchor.
Nie uruchamiaj usługi na podstawie tego wyniku. Nie używaj opcji przy
rozbieżnych nowszych historiach. Jeśli witness/refs zmieniły się podczas
kopiowania, wynik jest zablokowany; nie nadpisuj katalogu po nieudanej
próbie, zachowaj go w izolacji i powtórz diagnozę.

## 4. Niecommitowane pliki po zatrzymaniu Sync (development)

Jeśli diagnoza zwraca `syncPreservationDigest`, a oryginalny katalog
zaszyfrowanych danych jest dostępny i zweryfikowany, można zachować
obserwowane bajty w nowym Git. Użyj polecenia staging z sekcji 3,
podając wartość `syncPreservationDigest` jako expected-candidate-digest
i dodatkowo `--preserve-sync-worktree "$STOPPED_SYNC_FILES"`.
Nie myl tego skrótu z hashem treści plików: identyfikuje przejrzany stan
Git/witness. Katalog źródłowy musi być niezmienny, z natywnym
`.stfolder`, poza repozytoriami i staging. Wcześniejszy commit pozostaje
rodzicem; zmiany, nowe pliki i usunięcia trafiają wyłącznie do kandydata.
Wynik podaje liczbę i bajty zweryfikowanych plików, stagedRefsDigest
i `nativeIndexVerified=false`. Sam wynik nie potwierdza, czy dane
są prawidłowe lub usunięcia zamierzone. Marker należy do odrębnego
natywnego checkpointu; nie zapisuj go jako dane klienta.
`unexpected_sync_technical_path`, `sync_marker_missing_or_unsafe`,
`non_regular_worktree_file`, `worktree_blob_mismatch` oznaczają blokadę:
zachowaj źródło, sprawdź stan mounta i natywnego silnika; nie usuwaj
nieznanych plików aby wymusić przejście. Nie wznawiaj synchronizacji.
Gdy tylko History wyprzedza Sync lub historie są rozbieżne, ten tryb
jest niedostępny; zachowaj oba źródła.

## 5. Natywne narzędzia do potwierdzenia

Tylko w izolowanej kopii, ze sprawdzonymi ścieżkami:

```bash
git --git-dir="$SYNC_REPO" fsck --full --strict --no-dangling
git --git-dir="$HISTORY_REPO" fsck --full --strict --no-dangling
git --git-dir="$SYNC_REPO" for-each-ref --format='%(refname) %(objectname)'
git --git-dir="$HISTORY_REPO" for-each-ref --format='%(refname) %(objectname)'
```

Pierwsze dwa polecenia sprawdzają obiekty, kolejne pozwalają porównać
referencje. Nie publikuj surowych danych diagnostycznych klientów.
Nie stosuj `reset --hard`, `push --force`, `gc --prune=now` ani
usuwania PVC jako sposobu na usunięcie błędu.

## 6. Kontrola właściwego wolumenu i czystego History

Na zaufanym hoście, tylko do odczytu:

```bash
findmnt --mountpoint "$TARGET_MOUNT" -o TARGET,ID,MAJ:MIN,FSROOT,FSTYPE,OPTIONS
findmnt -R "$TARGET_MOUNT" -o TARGET,ID,MAJ:MIN,FSROOT,FSTYPE,OPTIONS
```

Porównaj z zaufanym inventory i właściwym PVC/LV UUID, nie z samą nazwą
katalogu. Dokładny mount ext4/XFS, root filesystemu i brak zagnieżdżonych
mountów są wymagane. W Sync oczekiwany drugi mount /data/files jest
jedynym wyjątkiem w podzie. Mount ID porównuje się w tej samej przestrzeni
nazw; host i pod mogą mieć różne ID. Nie używaj wartości z innego namespace.
Stage runner sprawdza mnt_id otwartego katalogu w /proc/self/fdinfo.
`staging_mount_changed`, `unexpected_nested_startup_mount`,
`startup_binding_changed`, `startup_external_state`: nie wysyłaj receipt,
nie uruchamiaj usługi; sprawdź binding, mountinfo i nieoczekiwane symlinki.
Nie odmontowuj automatycznie cudzego urządzenia.

History przed startem sprawdza zatrzymaną bazę SQLite. Błędy
`history_startup_database_not_clean`, `history_startup_database_unreadable`,
`history_startup_database_integrity_failed`, `history_startup_database_schema_missing`
oznaczają blokadę. Zachowaj DB razem z WAL/SHM/journal, nie usuwaj ich dla
przejścia testu; odtwórz metadane z poprawnego Git w izolowanej kopii.
Kontrola SQLite nie zastępuje testu uprawnień natywnego Gitea.

## 7. Checkpoint natywnego indeksu przed startem Sync

Dotychczasowe polecenie hosta `sync_startup_record.py` w trybie Sync
wymaga dodatkowo `--checkpoint-age-key "$AGE_KEY"` oraz
`--checkpoint-engine-version "$ENGINE_VERSION"`. Wartość wersji to
dokładnie drugi token `syncthing --version` z docelowego obrazu.
Uruchom najpierw bez `--apply-development-publish` (tylko odczyt).
Klucz age ma być jednorazowo dostępny na zaufanym hoście jako plik 0600,
nigdy montowany do poda. Nie drukuj archiwum ani prywatnego klucza.

Host sprawdza aktualny anchor/enrollment i stan odzyskanych katalogów;
do istniejącego startup.json trafiają trzy skróty i wersja. Pod ponownie
porównuje cały native home, .stfolder, pliki/katalogi i ich mtime oraz
surowe bajty z tym rekordem i Git. Brak checkpointu lub jego
niezgodność oznacza blokadę, nie polecenie resetowania indeksu.

| Kod | Co sprawdzić |
| --- | --- |
| checkpoint_native_index_missing | Czy oryginalny zatrzymany indeks zawiera DB główne i folderu; sama tożsamość nie wystarcza. |
| checkpoint_binding_mismatch | Czy checkpoint należy do dokładnej bieżącej generacji, main, rodzica tenant i wersji silnika. |
| checkpoint_home_mismatch | Czy odtworzono wszystkie natywne pliki, nie tylko cert/key/config. |
| checkpoint_marker_mismatch | Czy marker jest oryginalny i kompletny. |
| checkpoint_files_metadata_mismatch | Czy odtworzono wszystkie bajty, katalogi, tryby i mtime. |
| checkpoint_engine_version_mismatch | Czy obraz uruchamia tę samą wersję Syncthing. |
| checkpoint_unsafe_archive_member / checkpoint_archive_expansion_limit | Zachowaj źródło; nie wypakowuj niezweryfikowanego archiwum. |

Nie uruchamiaj nowego indeksu na pustym home i nie usuwaj markerów ani
tombstone. Kontrola bajtów nie dowodzi poprawności semantycznej DB ani
bezpiecznego zatrzymania źródła. Nie jest autoryzacją cutover.

## 8. Odtworzenie checkpointu w stagingu

W istniejącym poleceniu stage_runner.py po zapisanym receipt dodaj
`--sync-inventory "$SYNC_INVENTORY" --sync-age-key "$AGE_KEY" --sync-engine-version "$ENGINE_VERSION"`.
Wymagane wszystkie trzy argumenty, zaufany host i przypięty binarny
Syncthing w tej samej wersji. Wynik sync_checkpoint_prepared oznacza
wyłącznie gotowy stan w izolowanym sync-state, nie zezwolenie na start.
Nie przenoś samodzielnie plików do aktywnego PVC. Jeżeli katalog istnieje
bez zgodnego ready.json, zachowaj go i rozpocznij nową autoryzowaną próbę.
Nie nadpisuj go. Błąd sync_checkpoint_repair_state_changed oznacza
zmianę witness podczas operacji; sprawdź stan i nie używaj wyniku.
Brak checkpointu nie może prowadzić do odtworzenia samej tożsamości.

Wspólna funkcja restore_checkpoint_tree potrafi przygotować dwa nowe
katalogi na odrębnych systemach plików. `checkpoint_restore_split_volumes_required`
blokuje pozorny rozdział na jednym urządzeniu lub zagnieżdżone cele.
`insufficient_sync_home_capacity` / `insufficient_sync_live_capacity` wskazują
konkretną stronę, przed utworzeniem któregokolwiek drzewa. Sprawdź `findmnt`,
`df -h` i `df -i` obu mountów; zachowaj istniejący stan, nie omijaj rezerwy.
CI używa dwóch tmpfs w network-none crash fixture; nie jest to dowód LVM/PVC.
Stage runner obsługuje parę autoryzowanych mountów. Allocator dla zamrożonego
Sync z dwoma PVC rezerwuje dwa różne static PV na tym samym zdrowym węźle:
repair-<digest> i repair-<digest>-live. Sprawdź oba przez `kubectl -n gtm-recovery get pvc`
i oba odpowiadające PV; plan witness musi zawierać targetPvcUid i targetLivePvcUid
w tej samej generacji. Przy waiting_for_capacity lub waiting_for_binding nie kasuj
ani nie zamieniaj częściowej rezerwacji; ponów tę samą operację. Błędy
original_claim_set_mismatch, repair_target_pair_mismatch, existing_repair_plan_conflict
wymagają diagnozy tożsamości, nie retarget. Nie wywołuj prymitywu ręcznie na
wolumenach tenantów. Dla pary dodaj do istniejącego polecenia stage_runner.py
`--live-binding-inventory "$LIVE_BINDING"` z osobnym root-owned inventory tego samego
hosta/incydentu (analogiczne pola jak primary). Oba LV muszą być pełnymi RW ext4/XFS
bez aliasów i nested mountów. `staging_live_inventory_required`, `staging_live_plan_mismatch`,
`staging_live_target_identity_mismatch`, `staging_live_mount_alias` lub `staging_mount_changed`
blokują operację; porównaj UID z witness, `kubectl get pv`, `lvs -o vg_uuid,lv_uuid,lv_tags`,
`findmnt`; nie omijaj kontroli. Po receipt i podaniu trzech argumentów Sync wynik
schema 3 ready.json w primary <attempt>/sync-state wskazuje live UID; ciphertext jest
w live <attempt>/files. Przy niekompletnej próbie nie kasuj, nie nadpisuj, nie startuj.
Brak autoryzacji activation; PR #60 CI 47309896292 7/7 potwierdził testy LVM/placement. Nowy test integracyjny storage-lvm wykorzystuje tę samą procedurę z rzeczywistym Syncthing i mTLS Git na dwóch jednorazowych LV; wyłącznie GitHub Actions runner w prywatnym mount/network namespace. Nie uruchamiaj go na hostach tenantów. Sprawdź log PASS actual signed repair ticket oraz checkpoint_reconnect_verified; failure oznacza brak pełnego dowodu. Test nie zastępuje produkcyjnego fencing ani enrollment. PR #61 CI 47322176030: 7/7.

Przed przyszłym enrollment powtórz dokładne polecenie stage_runner z tymi samymi zaufanymi parametrami pary, checkpointu i operation, dodając `--verify-prepared-sync` i pomijając `--target-key` (klucz podpisujący receipt nie jest potrzebny). Wynik `sync_checkpoint_reverified` oznacza ponowną weryfikację istniejącego stanu, nie zgodę na start. `prepared_sync_stage_lock_missing` lub `prepared_sync_checkpoint_required`: zachowaj oba wolumeny, sprawdź wcześniejszy receipt i gotowy marker; nie uruchamiaj odtwarzania w celu obejścia odmowy. `prepared_sync_checkpoint_changed`: zatrzymaj procedurę i sprawdź stabilność źródła. Tryb nie wydaje ticketu, nie publikuje receipt ani ready.json; nie zmienia enrollment. Test w storage-lvm oczekuje CI.

## 9. Utworzenie checkpointu zatrzymanego Sync (development)

Po potwierdzeniu obu stop proofs i dokładnej bieżącej generacji (bez
repair/handoff) jednorazowo na zaufanym hoście można utworzyć kandydata
w izolowanej aktualnie zakotwiczonej kopii bare Git. Stary Sync musi
pozostać zatrzymany. Operator zapewnia pełne źródłowe mounty RO w
katalogach według PVC UID z niezależnego inventory, LV RO z activationSkip.
Skrypt nie aktywuje, nie montuje ani nie zmienia LVM; nie używaj
zapisywalnego montowania i nie omijaj bariery admission. Weryfikuj
identyfikator PVC data niezależnie, nie zgaduj z nazw katalogów.

```bash
PYTHONPATH=server/integrity:server/storage-controller \
  python3 server/integrity/sync_checkpoint.py \
    --source-inventory "$LVM_INVENTORY" --mount-root "$SOURCE_ROOT" \
    --data-pvc-uid "$SYNC_DATA_PVC_UID" --repository "$ISOLATED_GIT" \
    --device-id "$DEVICE_ID" --folder-id "$FOLDER_ID" \
    --engine-version "$ENGINE_VERSION" \
    --recipient "$AGE_RECIPIENT_A" --recipient "$AGE_RECIPIENT_B" \
    --endpoint "$WITNESS_ENDPOINT" --ca "$WITNESS_CA" --cert "$WITNESS_CERT" \
    --key "$WITNESS_KEY" --public-key "$WITNESS_PUBLIC" \
    --kube-endpoint "$KUBE_ENDPOINT" --kube-ca "$KUBE_CA" --kube-token "$KUBE_TOKEN"
```

Wymaga roota, zaufanych plików, przypiętej wersji Syncthing i niezależnej
kontroli dwóch LV. Jeśli źródło ma ostatnie niecommitowane zaszyfrowane pliki, a obie kopie
Git odpowiadają aktualnemu anchor, po ich diagnozie dodaj jawnie
`--preserve-uncommitted` do powyższego polecenia. Wspólny Git CAS
publikuje main i checkpoint razem; `mainChanged` informuje o zmianie.
Bez tej flagi niezgodność plików blokuje capture. W razie zmiany mounta
lub witness przed CAS oba refs pozostają na bazie; mogą pozostać
nieosiągalne obiekty w staging. Nie resetuj i nie kasuj źródła.
Wynik nie dowodzi semantycznej spójności indeksu po awarii ani
zamierzonego charakteru usunięć. Jeśli Git wyprzedza anchor lub kopie
się różnią, wróć do diagnozy z sekcji 2–4.
checkpoint_candidate_staged nie oznacza zatwierdzenia:
zachowaj źródło i obie kopie, dopiero odrębne scan proofs i frozen anchor
mogą zatwierdzić nową generację. Nie resetuj refów po niejednoznacznym
wyniku CAS. Błędy checkpoint_source_lvm_not_read_only,
checkpoint_source_mount_mismatch, checkpoint_source_binding_changed
oznaczają zatrzymanie operacji. Sprawdź findmnt, lvs i inventory.
checkpoint_capture_changed lub checkpoint_home_mismatch oznacza
niezgodność natywnego stanu, nie uruchamiaj go. Nie omijaj limitów
archiwum; brak jeszcze pełnej produkcyjnej procedury remount/capture
po nieczystym wyłączeniu. Po awarii zachowaj cały native home, w tym
SQLite .db-wal, .db-shm i .db-journal. `checkpoint_orphan_or_invalid_sqlite_sidecar`
oznacza niekompletny lub nieprawidłowy zestaw — nie usuwaj plików dla
przejścia walidacji. Nie używaj SQLite immutable=1 na brudnej bazie;
może pominąć WAL. Próba natywnego odzyskania tylko na odizolowanej
kopii, bez uruchomienia produkcyjnej synchronizacji. `nativeIndexVerified=false`
pozostaje jawne nawet przy prawidłowych hashach. Test deweloperski SIGKILL
jest uruchamiany w CI w izolacji `--network none`, oba peery zatrzymane
przed awarią; odbiornik crash działa jako bezpośredni worker (wewnętrzne
STMONITORED=yes w przypiętym v2.1.7), test sprawdza pojedynczy proces,
zabija jego prywatną grupę i sprawdza /proc niezależnie po argumencie home.
`native_fixture_home_process_survived` lub `native_fixture_port_not_released_...`
blokuje capture/start; sprawdź procesy i nasłuchy w izolowanym kontenerze.
Przy zmianie home test wypisuje tylko liczbę zmienionych/brakujących/dodanych
plików wg kategorii DB/WAL/SHM/journal/inne, nie nazwy ani skróty. Nie usuwaj
sidecars ani nie omijaj kontroli. Samo zakończenie monitora nie dowodzi
zatrzymania silnika. To test fixture, nie produkcyjny fencing; nie dowodzi bezpieczeństwa podczas aktywnego zapisu.

## 10. Replikacja i zatwierdzenie checkpointu (development)

Dwie odizolowane kopie bare Git, obie na zatrzymanym, zweryfikowanym
storage. Nie wskazuj aktywnych repozytoriów. Zapisany checkpoint musi być jedyną zmianą gtm-tenant bezpośrednio
względem bieżącego anchor; main może również mieć dokładnie jednego
bezpośredniego potomka z jawnego zachowania ciphertext. Pozostałe
refs muszą być identyczne. Oba zmienione refs używają jednej natywnej transakcji Git. Nie jest to
gwarancja atomowości po utracie zasilania w trakcie commit ani dla
równoległych czytelników. Przy `git_update_ref_exit_128` sprawdź blokady
na izolowanym repo, zatrzymanie procesów, pełne refs i witness.
Nie usuwaj blokady bez potwierdzenia jej pochodzenia i braku procesu.
`git_fsck_failed` także może wystąpić przed próbą zapisu, np. przy
nieoczekiwanym pliku blokady. Nie omijaj fsck. Na zaufanym hoście
sprawdź pełny fsck i wszystkie refs według sekcji 5; surowy wynik
pozostaje prywatny. Mieszany manifest main/gtm-tenant (jeden nowy,
drugi stary) nie odpowiada ani bazie, ani kompletnemu kandydatowi:
`checkpoint_replica_diverged` blokuje replikację, a
`recovery_refs_not_current_anchor` blokuje odczyt. Zachowaj kopie;
nie naprawiaj ich przez ręczne przestawienie ref.
Po niejednoznacznym przerwaniu zachowaj źródła, diagnozuj wszystkie refs;
nie uruchamiaj usług ani nie resetuj repo.
Digest oczekiwanego pełnego zestawu refs pochodzi z wyniku capture
(oblicz przez recovery_crypto.digest na polu refs), nie z ręcznie
wybranego commitu. Na zaufanym hoście:

```bash
PYTHONPATH=server/integrity python3 server/integrity/sync_checkpoint.py replicate \
  --source "$ISOLATED_A" --target "$ISOLATED_B" --tenant "$TENANT" \
  --expected-refs-digest "$REVIEWED_REFS_DIGEST" \
  --engine-version "$ENGINE_VERSION" --age-key "$AGE_KEY" \
  --endpoint "$WITNESS_ENDPOINT" --ca "$WITNESS_CA" --cert "$WITNESS_CERT" \
  --key "$WITNESS_KEY" --public-key "$WITNESS_PUBLIC" --apply-development
```

checkpoint_candidate_replicated nie oznacza zatwierdzenia. Porównaj
refsDigest z wynikiem capture. checkpoint_replica_diverged oznacza
zachowanie obu kopii i diagnozę, nigdy reset lub force push. W razie
przerwy powtórz dokładnie ten sam transfer; jeśli anchor już się zmienił,
sprawdź status zamiast powtarzać CAS.

Istniejące prywatne mTLS API:
- frozen-anchor-challenge (tenant, action): pobierz podpisany challenge.
- Na każdym niezależnym hoście użyj istniejącego replica_evidence.py
  attest z tym samym challenge, osobnym kluczem i właściwym repo/role/cloud.
- frozen-anchor-commit (tenant, action, challenge, sync, history,
  expectedRefsDigest): zatwierdza tylko zgodne podpisane skany i dokładny
  przeglądnięty digest w bieżącym frozen witness. W razie niejednoznacznej
  odpowiedzi odczytaj status, sprawdź generację, previousDigest i refsDigest.
  Nie wysyłaj nowego challenge w celu ślepego powtórzenia tej samej generacji.

Stan nadal frozen; nie ma zezwolenia na start ani usunięcie źródła.
Lokalna ścieżka replikacji nie zastępuje niezależnego physical binding
obu providerów; zdalna orkiestracja i próba produkcyjna są otwarte.

## 11. Gdzie szukać w kodzie

| Obszar | Plik |
| --- | --- |
| Skan i kopiowanie Git | server/integrity/git_integrity.py |
| Wspólna kontrola mountów | server/integrity/startup_mounts.py |
| Bieżący witness, age, lokalny CAS metadanych | server/integrity/anchored_git.py |
| Techniczna konfiguracja | server/integrity/tenant_config.py |
| Natywny checkpoint | server/integrity/sync_checkpoint.py |
| Walidacja odtworzonego checkpointu przed startem | server/integrity/sync_checkpoint_state.py |
| Odtwarzanie izolowanego stanu z checkpointu | server/integrity/sync_state.py |
| Odtwarzanie Gitea | server/integrity/history_metadata_rebuild.py |
| Końcowe zatwierdzenie już zreplikowanego stanu | server/integrity/frozen_anchor.py |
| Stan implementacji/testów | docs/mvp-acceptance.md |

Błąd `age_decrypt_exit_1`: sprawdź niezależny klucz, odbiorcę, rozmiar i
integralność kopii; nie zapisuj odszyfrowanego dokumentu do logów.
`git_update_ref_exit_128`: sprawdź, czy refs lub blokady uległy zmianie;
nie resetuj kandydata. `git_*_timeout`: sprawdź stan dysku i powtórz
odczyt po izolacji, nie zwiększaj timeout bez końca.
Log Gitea w izolowanym stage jest prywatny; sprawdź konkretny etap
(migrate, start, repo, permissions, read, denied write, SQLite).

### SMTP: rozbieżność ref lub pełna kolejka (development)

W środowisku testowym po bezpiecznym zatrzymaniu writerów sprawdź `git --git-dir "$SYNC_REPO" rev-parse --verify refs/heads/gtm-mail` oraz odpowiednik dla `$HISTORY_REPO`. Brak ref po obu stronach oznacza pusty transport; brak ref tylko w A lub rozbieżność wymagają diagnozy, nie force push. Porównaj `git --git-dir "$SYNC_REPO" merge-base --is-ancestor "$B_HEAD" "$A_HEAD"` (kod 0 oznacza B przodkiem A, 1 rozbieżność, >1 błąd). Nie uruchamiaj samodzielnie naprawy. Writer potwierdza exact dual ref, a nie sam exit code push. HTTP 507: sprawdź limit liczby/rozmiaru kolejki oraz wolne miejsce Git; 429: limit dobowy; 503: niedostępność lub rozbieżność kopii. W CI `python3 tests/integration/git-mail-writer.py` używa tylko tymczasowych repo. Retry tego samego maila nie przyjmuje ponownie ciphertext. Nie czyść obiektów ręcznie; bezpieczny cleanup po dual import pozostaje obowiązkowy i nieukończony.

### Konfiguracja konta i częściowa replikacja (development)

`python3 tests/integration/tenant-config.py` odtwarza ścieżkę na dwóch
lokalnych bare Git, z dwoma kluczami age i syntetycznym witness. W razie
`config_candidate_review_changed`, `config_replica_diverged` lub
`config_replication_state_changed` nie resetuj ani nie wykonuj force push.
Porównaj aktualny witness i pełne refy (`git --git-dir=<repo> show-ref`),
sprawdź obie kopie przez `git --git-dir=<repo> fsck --full --strict`.
Po błędzie odbiorcy age ref docelowy pozostaje na poprzednim anchor;
po udanym CAS retry jest dopuszczalne tylko dla identycznego reviewed
kandydata i nadal aktualnego frozen witness. Nie drukuj odszyfrowanej
konfiguracji ani haseł. Wynik candidate_replicated nie jest ACK ani
pozwoleniem na uruchomienie. Zatwierdzenie wymaga dotychczasowego
frozen final anchor z niezależnymi scan proofs obu ról. Brak live ścieżki.

### Provisioning: status z zasobów zamiast SQLite (preview)

`kubectl -n gtm-system logs deploy/controlplane -c controlplane` oraz
`kubectl -n gtm-<uuid-bez-myślników> get statefulsets,pods,pvc` pozwalają
sprawdzić gotowość dwóch ról. API /api/tenant nie odczytuje tenants.sqlite;
Ready wymaga gotowych ról, odczytu main i natywnego Device ID oraz
odpowiedniego stanu pauzy. Pending/Provisioning oznacza brak gotowości
lub oczekiwanie na uzgodnienie pauzy; Failed z tenant_credentials_missing
lub tenant_observation_failed oznacza odmowę dostępu do urządzeń, sprawdź
istnienie Secret (nie jego wartości), usług i podów. Historia sprawdza
osobno rolę B. Nie resetuj podów ani nie usuwaj PVC w celu wymuszenia Ready.
Nadal jest accounts.sqlite, brak produkcyjnego failover i pełnego Git-only.

## 12. Granice obecnej implementacji

Diagnoza nie rozstrzyga konfliktów między dwiema nowszymi kopiami,
domyślnie nie sprawdza working tree; jawne zachowanie bajtów nie dowodzi ich poprawności ani zgodności natywnego indeksu. Nie wykonuje transferu bez jawnej opcji staging, nie
potwierdza pełnego stanu Syncthing i nie autoryzuje cutover. Nie zastępuje
niezależnego witness, fizycznego scrubu, stop proofs ani kontroli retencji.
Nie uruchamia się jako trzeci stały serwis. Produkcyjny runbook musi
zostać uzupełniony o realne mount binding, enrollment, routing, odtworzenie
konfiguracji i przetestowaną procedurę przerwanej operacji.


### Prywatna rezerwacja aliasu konta (etap 2, development)

W istniejącym witnessie, bez dodatkowego serwisu, stosuj wyłącznie etcd
z niezależnym watermarkiem oraz odrębny certyfikat `--alias-client-fingerprint`.
Na izolowanym środowisku testowym wyślij przez istniejący
`server/integrity/witness_client.py --endpoint "$WITNESS" --ca "$CA" --cert "$ALIAS_CERT" --key "$ALIAS_KEY" --request request.json`
żądanie `{"action":"alias-status","alias":"<54-character opaque DNS label>"}`.
Nie zapisuj jawnego e-maila ani hasła do request.json, logów lub ticketów.
`alias-reserve` wymaga dodatkowo `tenant` w postaci gtm- i 32 znaków hex;
na razie nie uruchamiaj go poza fixture. Status pending / expired_pending
oznacza zarezerwowany alias, a unreserved nie dowodzi braku tenanta w Git.
Po niepewnym CAS sprawdź status, nie generuj drugiego UUID ani nie usuwaj
watermarka. Identyczny retry nie wydłuża 15-minutowego terminu.
Po wygaśnięciu zatrzymaj bootstrap do uzgodnienia obu repozytoriów;
nie ma jeszcze procedury bezpiecznego release. Przy 403 sprawdź scope certyfikatu,
przy 409 sprawdź kategorie alias_requires_watermarked_quorum,
account_alias_reserved, account_alias_cas_conflict, watermark rollback
oraz quorum. Nie przywracaj wcześniejszego stanu. routingAllowed jest zawsze false.

Nowa rezerwacja zużywa slot przed alokacją w tym samym etcd/watermark.
account_registration_budget_exhausted: odczekaj, aż najstarszy zapis
przekroczy 24h; nie kasuj aliasów ani journalu. account_registration_admission_busy
lub account_registration_admission_uncertain: sprawdź alias-status i ponów
tylko zgodnie z tym samym UUID; brak rezerwacji nie gwarantuje zwrotu slotu.
account_registration_clock_rollback: sprawdź UTC/NTP i ostatni podpisany
znacznik, nie przestawiaj zegara do przodu w celu obejścia limitu.
Read-only diagnoza na uprawnionym hoście etcd (istniejące mTLS):
`ETCDCTL_API=3 etcdctl --endpoints "$ETCD_ENDPOINT" --cacert "$ETCD_CA" --cert "$ETCD_CERT" --key "$ETCD_KEY" get /gtmd/recovery/v1/registration-admission --print-value-only`.
Porównaj podpisane attemptsUnix z UTC i niezależnym journalem
registration-admission.json; nie wyświetlaj sekretów ani nie zapisuj
wartości ręcznie. Maks. 20 prób w 24h w development, nie limit komercyjny.
Test: bash tests/integration/witness-etcd.sh; rzeczywisty trzywęzłowy etcd,
konkurencja o ostatni slot, rollback i retry. Nie uznawaj tego za pełną
ochronę przed abuse ani za zgodę na produkcję.
Reprodukcja: `python3 tests/integration/witness-api.py` i istniejący
`bash tests/integration/witness-etcd.sh` (disposable lokalny etcd, nie produkcja).

### Zatwierdzenie podpisanej konfiguracji konta (zatrzymane repliki)

Po istniejącym dual candidate CAS uzyskaj świeży frozen-anchor-challenge. Na każdej niezależnej, zatrzymanej replice wykonaj istniejący `replica_evidence.py attest` z dotychczasowymi argumentami oraz `--config-public "$CONFIG_PUBLIC" --age-key "$LOCAL_AGE_KEY"`. Klucze są lokalne i odrębne; nie przekazuj klucza age do witnessa. Wyślij oba dowody w istniejącym frozen-anchor-commit wraz z reviewed expectedRefsDigest. Zatwierdzenie zapisuje anchor i podpisany accountWatermark w tym samym watermarked CAS. Odczyt statusu i konfiguracji ma pokazać tę samą wersję i skrót. Przy `account_config_attestations_disagree`, `config_account_watermark_mismatch` lub `account_config_watermark_conflict` zatrzymaj operację i porównaj oba aktualne refy, podpisy, wersję i skrót; nigdy nie resetuj ani nie potwierdzaj wcześniejszego rekordu. Bez watermarka nie potwierdzaj konta. Nie jest to aktywacja ani publiczny bootstrap/API; zwykły anchor nie może zmienić gtm-tenant po zatwierdzeniu accountWatermark. Test: `python3 tests/integration/tenant-config.py` (w środowisku z git, age i openssl).

### Bootstrap konta w dwóch istniejących Git (development, bez writerów)

Po rezerwacji aliasu i zaufanym enrollment **trust** (nie writerów) oraz inicjalizacji witness dla UUID użyj dotychczasowego challenge (kind anchor, targetRole i targetPvcUid null) z polem alias. `tenant_config.bootstrap_candidate` jest wyłącznie lokalnym fixture dwóch prealokowanych bare repo. W docelowej ścieżce `bootstrap_source` wykonuje stage i podpisuje istniejący replica_scan wyłącznie kluczami roli sync; `recovery_source.verify_bootstrap_source` sprawdza proof, dokładne refs i RO mount przed użyciem istniejącego upload-pack. `bootstrap_target` pobiera exact commit z HTTPS URL enrollmentu z uwierzytelnionego statusu witnessa, samodzielnie odszyfrowuje i podpisuje scan roli history; nie dostaje klucza źródła. Nie uruchamiaj produkcyjnie wrappera z oboma kluczami. Przy bootstrap_role_key_mismatch, bootstrap_enrollment_mismatch lub bootstrap_source_account_proof_invalid porównaj publiczne fingerprinty/URL i challenge; zatrzymaj zapis, nie resetuj. Test `python3 tests/integration/tenant-config.py` obejmuje native Git/age i mTLS na loopback; bootstrap PASS w CI 47661943740; izolacja procesów i mountów nie jest jeszcze wdrożona. Ten sam wpis inicjalny powstaje w obu Git; retry zachowuje ciphertext i refy, odmawia zmienionego snapshotu lub rozbieżności. Uruchom oba niezależne `replica_evidence.py attest --config-public ... --age-key ...`, następnie istniejące anchor. Alias status bound jest pochodną zatwierdzonego watermarka, nie routowalnym DNS. Po zatwierdzeniu na roli sync wykonaj stage, potem verify_update_source na izolowanym RO mount z reviewed refs digest. Rola history wykonuje account_update_target z review i expected refs digest, używając tylko swojego age key i enrolled URL. Następnie uzyskaj challenge z aliasem, dwa niezależne scan proofs i anchor. Przy config_candidate_review_changed, config_replica_record_mismatch, config_replica_diverged lub config_replication_state_changed zatrzymaj transakcję; porównaj exact refs, podpisany watermark i digest bez ujawniania dokumentu. Nie resetuj i nie ACK. Lokalny replicate_candidate jest fixture, nie używaj obu kluczy produkcyjnie. `bootstrap_retry_conflict` / `bootstrap_replica_diverged` / `account_bootstrap_alias_mismatch`: zatrzymaj zapis, sprawdź status, oba pełne refy i dokładny snapshot bez ujawniania sekretów; nie resetuj i nie zwalniaj aliasu. Dynamiczny trust enrollment w witnessie jest dostępny (poniżej); faktyczna alokacja PVC, hostowe uruchomienie niezależnych ról, publiczne API i live routing jeszcze nie są podłączone. Test: `python3 tests/integration/tenant-config.py`.

### Dynamiczny trust enrollment konta (bez writerów)

W istniejącym witnessie skonfiguruj przypięte publiczne klucze niezależnych authority i szablony HTTPS zgodnie z WITNESS.md (`--account-enrollment-config`). Po prywatnej rezerwacji aliasu koordynator przekazuje `account-enroll` z tym samym tenant/alias i dwoma podpisanymi dowodami `allocations`. Dowody musi wytworzyć zaufana infrastruktura po sprawdzeniu rzeczywistej alokacji, nie klient ani operator ręcznie deklarujący stan. Nie uruchamiaj produkcji na podstawie fixture. Oczekuj `account_trust_enrolled` i `activationAllowed: false`. Przy `account_enrollment_conflict`, `account_enrollment_cas_conflict` lub `account_enrollment_outcome_uncertain` odczytaj status aliasu i tenanta, porównaj dokładny zestaw podpisanych dowodów, trustDigest i generację; tylko identyczny retry jest dozwolony. Nie resetuj witnessa ani PVC, nie zwalniaj aliasu po upływie deadline. `account_enrollment_reservation_expired_or_stale` wymaga uzgodnienia, nie przedłużenia. `account_writer_enrollment_requires_verified_admission` oznacza niezaimplementowaną bramkę, nie obchodź jej. Test odtworzenia: `python3 tests/integration/tenant-config.py` (git, age, openssl), `bash tests/integration/witness-etcd.sh` (kontenery testowego quorum, zgodnie z CI). Testy nie potwierdzają fizycznej niezależności dostawców ani rzeczywistego alokatora.

### Finalne PVC konta (bez writerów, development)

W istniejącym klastrze testowym użyj opcjonalnego `accountAllocator.enabled=true` i jawnego `accountAllocator.storageClass` (static Immediate, no-provisioner, osobna pula PV z `gtmd.io/account-pool=true` i Retain). Zaufane inventory przypina węzły, cloud i dyski; raport zdrowia musi być świeży. Najpierw potwierdź działanie admission, nie włączaj produkcji ani nie zdejmuj blokady. Konto musi mieć prywatną rezerwację aliasu w witnessie. Uruchom z repozytorium (krótkotrwałe uprawnienia gtm-account-allocator i osobny mTLS alias scope, wartości pojemności z zaufanej deklaracji planu, nie od klienta):

```sh
PYTHONPATH=server/integrity:server/storage-controller python3 server/storage-controller/account_allocator.py \\
  --inventory inventory.json --storage-class "$CLASS" --tenant "$TENANT" --alias "$ALIAS" \\
  --sync-cloud "$CLOUD_A" --history-cloud "$CLOUD_B" \\
  --sync-data "$GIT_A_SIZE" --history-data "$GIT_B_SIZE" --sync-live "$LIVE_SIZE" \\
  --kube-endpoint "$KUBE" --kube-ca "$KUBE_CA" --kube-token "$KUBE_TOKEN" \\
  --witness-endpoint "$WITNESS" --witness-ca "$WITNESS_CA" --witness-cert "$ALIAS_CERT" --witness-key "$ALIAS_KEY"
```
Domyślnie odczyt/plan. Wyłącznie w izolowanym dev dopisz `--apply-development-allocation`. Nie uruchamiaj płatnych zasobów. `waiting_for_capacity`: sprawdź pool, klasę, dostępne pojemności, cloud/node, zdrowie i brak aliasów ścieżek. `waiting_for_binding`: ponów odczyt tego samego UUID; `kubectl -n "$TENANT" get pvc`, `kubectl get pv`, `kubectl get ns "$TENANT" -o yaml` (prywatnie). `allocated`: obie role i ewentualny sync-live mają exact native binding; nadal physicalMountVerified=false i activationAllowed=false. `account_claim_conflict` / `account_namespace_binding_mismatch` / `account_volume_changed` / `account_allocation_reservation_not_pending`: zatrzymaj, porównaj UID i rezerwację; nie kasuj, nie retargetuj, nie zdejmuj markerów, nie zwalniaj aliasu. Brak jeszcze hostowego podpisu, inicjalizacji bare Git i handoffu. Test odtworzenia: `python3 tests/integration/account-allocator-kind.py` wyłącznie w jednorazowym kind zgodnym z CI. Test nie montuje fizycznych dysków.


### Finalne repozytorium i podpis zaufanego hosta (development)

W trybie jawnie ręcznego development fixture po `account_allocator.py` i rzeczywistym bindzie finalnych PVC użyj `server/integrity/account_host.py` osobno na każdym hoście, z `PYTHONPATH=server/integrity:server/storage-controller`, opcją `--apply-development-enrollment` i plikami `--inventory`, `--host-inventory`, `--authority-key`, `--replica-public`, `--age-recipient` (publiczny odbiorca fixture), `--cri-socket`, `--kube-endpoint`, `--kube-ca`, `--kube-token`, `--witness-endpoint`, `--witness-ca`, `--witness-cert`, `--witness-key`. Wyłącznie zaufany root na hoście; credentials odczytu K8s `gtm-account-host-reader` (nie allocator), witness mTLS alias scope. Pliki zaufania pod root-owned bezpieczną ścieżką, poza tenant PVC; private mode 0600. Klucz authority tylko dla jednej roli, publiczny klucz repliki przypięty przez infrastrukturę, prywatny klucz repliki nie jest potrzebny signerowi. Nie przyjmować tych plików lub ścieżek od klienta.

Host inventory: `tenant, alias, role, storageClass, clouds, requests, volumes, sourceUrl`. Clouds i requests identyczne jak przy alokacji (bytes); volumes mapuje tylko claims tej roli (sync-data i ewentualnie sync-live albo history-data) na obiekt `tenant, role, machineId, nodeName, pvName, pvUid, pvcUid, mount, vgName, vgUuid, lvUuid`. Wymagany rzeczywisty przygotowany i oznaczony LV, cały ext4/xfs, dokładny local PV mount i niezmienny marker namespace. sourceUrl musi odpowiadać przypiętemu szablonowi witnessa. Operator ma obowiązek utrzymywać admission włączone i izolację hosta, bez niezaufanych lokalnych writerów lub alternatywnych mount namespace. Narzędzie nie tworzy ani nie montuje LV i nie dowodzi niezależności dostawców.

Signer czyta aktualny pending alias, ponownie sprawdza binding, zdrowie, role i brak workloadów, lokalny CRI i mount FD; blokuje role-volume flock. Tworzy tylko pusty native bare Git w finalnym `git` lub `git/repositories/archive/history.git`, UID/GID 1000, sprawdza dokładny HEAD, refy, obiekty (także unreachable), konfigurację i brak dodatkowej treści, fsync. Nie nadpisuje niepustej ścieżki; nie resetuje Git ani aliasu. Zwraca istniejący format podpisanego `account_repo_allocation`, nigdy writer permit. Po obu dowodach koordynator używa istniejącego `account-enroll`; po niepewnym ACK odczytuje istniejący enrollment i porównuje binding — nie tworzy nowej alokacji. Powtórne podpisanie ma nowy czas i nie zastąpi już zaakceptowanego dowodu. `account_host_binding_mismatch`, `account_runtime_writer_present`, `account_volume_not_empty`, `account_host_mount_alias`: zatrzymaj i sprawdź PVC/PV/LV UID, CRI, mountinfo i Git. Nie usuwaj treści ani markerów.

Test `tests/integration/local-lvm-fence-real.py`: disposable loop-backed LV, native Git i Ed25519, odrzucenie dirty repo/CRI/binding; K8s i CRI fixture. Osobny real kind test finalnych claims/admission i read-only actor. CI dokładnego head do sprawdzenia. Brak podłączenia produkcyjnego wykonania hostowego, bootstrap/update Git/age na mountach, API, routingu, live writer admission i AppDb removal. Bez nowych stałych usług, kopii, magazynów i bez zmiany cen.


### Development: przygotowanie finalnego LV i wywołanie dwóch hostów

Opcja `--prepare-development-volumes` w account_host wymaga istniejącego,
niezmiennego native bind i zaufanego hostowego inventory. Dla każdej nowej
pozycji w volumes podaj `lvUuid: null`, dokładne pvName/pvUid/pvcUid/nodeName,
machineId, mount oraz vgName/vgUuid; mountpoint i rodzice muszą być
root-owned, bez symlinków i group/world write; pusty mountpoint musi już
istnieć. VG musi mieć dokładnie jeden PV. Nie wskazuj VG z cudzymi danymi
ani nie zamawiaj zasobów. Po natywnym lvcreate w tej samej operacji mkfs
ustawia UUID ext4 równy PVC UID; istniejący LV NIGDY nie jest formatowany.
Podaj null ponownie po przerwaniu: exact tagged LV, UUID filesystemu,
pojemność i pojedynczy mount są weryfikowane, a poprawny mount odtwarzany.
Niekompletny LV bez filesystemu blokuje się; brak automatycznego reclaim.

Na każdym niezależnym hoście skonfiguruj istniejący OpenSSH z oddzielnym
kluczem transportowym i przypiętym host key. W authorized_keys klucz ma
`restrict,command="... account_host.py ... --pool-inventory /etc/gtmd/account-host/pool.json --replica-key-root /etc/gtmd/account-host/keys --apply-development-enrollment --prepare-development-volumes"`.
Wstaw pełną stałą komendę z powyższymi obowiązkowymi ścieżkami i parametrami
Kube/witness/CRI, środowiskiem PYTHONPATH oraz zaufaną ścieżką do Pythona;
nie interpoluj SSH_ORIGINAL_COMMAND. Wyłącznie zaufany root, nie ogólny
shell ani dostęp root dla publicznego API. Stały pool.json jest root-owned
i przypina sloty PV UID do dokładnego pvName, mount, vgName/vgUuid; nie ma
już pliku inventory per tenant. Przykład (wartości przykładowe, uzupełnij
rzeczywiste UUID i wszystkie sloty TEGO hosta):

```json
{"role":"sync","machineId":"0123456789abcdef0123456789abcdef","nodeName":"storage-node-a","storageClass":"gtmd-local-hdd","clouds":{"sync":"a","history":"b"},"requests":{"sync-data":10737418240,"history-data":10737418240,"sync-live":10737418240},"slots":{"PV_UID_A":{"pvName":"pv-a","mount":"/srv/gtmd/disks/a/pv-a","vgName":"gtmd-disk-a","vgUuid":"000000-0000-0000-0000-0000-0000-000000"}},"sourceUrlTemplate":"https://sync.internal/{tenant}/repo.git"}
```

Host odczytuje native binder tym samym read-only aktorem, dopasowuje
PV UID/node/role/claim i wyprowadza lokalne volume configuration. Brak
przypiętego slotu lub zmieniona ścieżka blokuje operację. Key root istnieje
wcześniej, root-owned mode 0700, poza wolumenami. Lokalny host generuje
jednorazowy Ed25519 `<tenant>.pem` mode 0600, atomowo publikuje bez
nadpisania; retry odczytuje dokładnie ten sam klucz. Do funkcji podpisującej
trafia tylko public DER, nie prywatny klucz. Klucze authority i prywatne
klucze replik nie są przekazywane koordynatorowi. SSH stdin zawiera tylko
tenant/alias. W razie `insecure_account_replica_key` sprawdź owner, mode,
liczbę linków oraz bezpieczną ścieżkę; nie generuj drugiego klucza na miejsce
istniejącego ani nie ujawniaj jego treści. Brak jeszcze automatycznego
backup/rotation. Ten sam mechanizm generuje osobną native X25519 age identity `<tenant>.age` mode 0600; wyłącznie publiczny ageRecipient trafia do podpisu alokacji. Weryfikuj `stat -c '%a %U %h' "$KEY_ROOT/$TENANT.age"` (0600, root, jeden link) i `age-keygen -y "$KEY_ROOT/$TENANT.age"` (tylko publiczny recipient) względem podpisanego enrollmentu tej roli. Nie wyświetlaj pliku prywatnego. Brak klucza po enrollment lub niezgodność recipient oznacza stop, nie reset i nie regenerację. Bootstrap wymaga dokładnej pary publicznych recipientów i lokalnego klucza właściwej roli; brak zgodności blokuje publikację refów.

Koordynator korzysta z istniejącego RBAC account-allocator oraz osobnych
mTLS scopes alias i coordinator. Przykład zamkniętego coordinator inventory
(wartości przykładowe, requests w bajtach):

```json
{"storageClass":"gtmd-local-hdd","clouds":{"sync":"a","history":"b"},"requests":{"sync-data":10737418240,"history-data":10737418240,"sync-live":10737418240},"hosts":{"NODE_UID_A":{"destination":"root@sync.internal","identityFile":"/etc/gtmd/ssh/a","knownHostsFile":"/etc/gtmd/ssh/a.known"},"NODE_UID_B":{"destination":"root@history.internal","identityFile":"/etc/gtmd/ssh/b","knownHostsFile":"/etc/gtmd/ssh/b.known"}}}
```

```sh
PYTHONPATH=server/integrity:server/storage-controller python3 server/integrity/account_coordinator.py \\
  --inventory /etc/gtmd/storage.json --coordinator-inventory /etc/gtmd/account-coordinator.json \\
  --tenant "$TENANT" --alias "$ALIAS" --kube-endpoint "$KUBE" \\
  --kube-ca /etc/gtmd/kube-ca --kube-token /etc/gtmd/kube-token \\
  --witness-endpoint "$WITNESS" --witness-ca /etc/gtmd/witness-ca \\
  --alias-cert /etc/gtmd/alias.crt --alias-key /etc/gtmd/alias.key \\
  --coordinator-cert /etc/gtmd/coordinator.crt --coordinator-key /etc/gtmd/coordinator.key \\
  --apply-development-enrollment
```

Oczekuj waiting_for_capacity/waiting_for_binding albo account_trust_enrolled;
nie oznacza to ACK publicznej rejestracji, routingAllowed ani writer permit.
Po niepewnym wyniku ponów tę samą parę tenant/alias; tylko uwierzytelniony
witness_state_missing uprawnia do pierwszej alokacji, inny konflikt blokuje.
Po istniejącym enrollment koordynator porównuje przypięte bindingi i nie
wywołuje ponownie signerów. `host_<kod>`: prywatny coordinator rozpoznał
zamkniętą odpowiedź odmowy hosta z listy stałych kodów. `host_account_host_native_cri_failed`
i `host_account_host_native_lvm_failed` rozróżniają błąd natywnego programu,
Jeśli pojawi się `host_account_lv_device_path_missing`, sprawdź bez zapisu
`lvs -o vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_kernel_major,lv_kernel_minor`,
`ls -l /dev/<VG>/<LV>` oraz `/sys/block/dm-*/dm/uuid`. Sam brak linku nie jest
utratą LV. Kod używa natywnego `vgmknodes <VG>/<LV>` tylko dla już zweryfikowanego
aktywnego LV pod guardem, po czym ponownie sprawdza jego tożsamość. Nie wybieraj
ręcznie `/dev/dm-N`, nie formatuj istniejącego LV i nie uruchamiaj `vgmknodes`
dla całej puli. Jeśli nazwa nadal nie istnieje, zatrzymaj procedurę.
nie są zgodą na ponowienie zapisu. Sprawdź rzeczywisty CRI socket, UID PV/PVC,
VG/LV, mount i bieżący witness wyłącznie odczytem; nie loguj stdout poprawnego
odczytu konta ani argumentów natywnych poleceń. Nieznana odpowiedź, błąd
transportu lub niewłaściwy klucz pozostają `account_host_command_failed`
(lub `account_source_command_failed` dla źródła). W CI odtwórz
`bash tests/integration/witness-etcd.sh --account-http-e2e` tylko na
jednorazowym runnerze z kind i zależnościami z ci.yml. HTTP 503 przed
dwiema próbami DATA to awaria bootstrapu, nie zaliczenie utraty ACK.
`account_host_command_failed`: sprawdź na
zaufanym hoście konfigurację forced command, known_hosts, scope i lokalny
kod odmowy (stderr nie jest przekazywany publicznie). `account_pool_vg_mismatch`,
`account_lv_filesystem_mismatch`, `account_mountpoint_or_lv_busy`: stop,
read-only `lvs --segments -o vg_name,vg_uuid,lv_name,lv_uuid,lv_tags,lv_size,segtype,seg_count`,
`vgs -o vg_name,vg_uuid,pv_count`, `lsblk -o NAME,MAJ:MIN,FSTYPE,UUID,MOUNTPOINTS`,
`findmnt --mountpoint "$MOUNT"`, dokładny `kubectl get pvc -n "$TENANT" -o json`
i PV UID; porównaj z trusted inventory. Nie wykonuj ręcznego mkfs, lvremove,
force/lazy umount, reset Git lub usuwania markerów w razie niezgodności.
Reprodukcja: storage-lvm CI uruchamia local-lvm-fence-real.py na jednorazowym
loop, storage-controller-kind uruchamia account-allocator-kind.py z real
binder i fixture hostów/witnessa; safety witness-api.py sprawdza real mTLS.
Nie udowodniono rzeczywistego SSH między hostami, niezależnych secret stores,
role-local age/Git wykonania, trwałej konfiguracji mount po restarcie ani
publicznego API. Development 2026-12-07: head 4aab72bedd0cb840c4352ad26309cb11ec237d4a, CI 47791124969: 9/10 PASS przy kontroli; images w toku. Poprzedni head f3754f35706f6e17b00b92b2f6bd91281f127ea8, CI 47687099895 10/10 PASS. Host-local enrollment tworzy niezależne native X25519 age identity obok Ed25519, w istniejącym root-owned katalogu 0700 poza PVC; atomowy create bez nadpisania, prywatny plik 0600. Podpis alokacji i istniejący watermarked accountEnrollment wiążą publiczny ageRecipient; witness wymaga dwóch różnych odbiorców. Role-local bootstrap sprawdza własny klucz age i dokładną parę z enrollmentu przed zapisem, odbiorca sprawdza podpisany rekord przed publikacją refów; pre-writer target sprawdza lokalny age key. Testy real age/LVM, Git/age/mTLS i etcd PASS. Brak nowego magazynu, serwisu, stałych kopii, zmiany ceny lub kluczy E2EE użytkownika. Dawny development enrollment bez ageRecipient nie spełnia nowego kontraktu; nie resetuj rzeczywistych enrollmentów. Nadal brak pełnego hostowego wykonania Git/age na finalnych mountach, trwałego mountu, rzeczywistej instalacji SSH, niezależnego backup/rotation oraz publicznego API/routingu i AppDb removal. Żadna bramka etapu 2 nie jest zamknięta.


**Development 2026-12-07 — zintegrowany pre-writer bootstrap na finalnych mountach:** poprzedni exact head bdefe2a3a393b5eeb3a76b99ac8f8fd40aba894a [CI 47792586297](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47792586297) 10/10 PASS; 4aab72be CI 47791124969 9 PASS, images cancelled. Host-local Ed25519 i niezależne age X25519 w root-owned key root poza PVC, przypięte publiczne recipienty w podpisanym accountEnrollment. Nowy kod łączy istniejący allocator/enrollment, role-local bootstrap_source/target, wspólny locked_role (native binding, CRI, host lock i FD/flock), istniejący recovery_source HTTPS/mTLS i witness anchor/accountWatermark. Po enrollment brak LV blokuje zamiast tworzyć nowy; istniejący LV może zostać ponownie zamontowany bez formatowania. Sync używa tylko własnego klucza, utrzymuje blokadę podczas krótkotrwałego eksportu upload-pack; History pobiera dokładny commit i odszyfrowuje swoim kluczem. Eksport bootstrapu z RW mount jest chroniony guardem i brakiem writerów, nie jest fizycznym RO fencingiem recovery. Koordynator zamyka sesję źródła, przekazuje dwa podpisane dowody do istniejącego anchor i sprawdza aktualny podpisany watermark i bound alias; activationAllowed=false, routingAllowed=false. Retry po już zatwierdzonym anchor blokuje do czasu read-and-compare zamiast fałszywego ACK. Certyfikat hosta ma osobny scope tylko status/alias-status. Dodano regresje real loop-LVM Git/age source, real restricted OpenSSH (fixture forced command), real Git/age/mTLS z koordynatorem (fixture SSH), scope mTLS. Wyniki nowego exact-head CI nieznane przy commicie; sprawdź je. To jeszcze nie pełne E2E dwóch niezależnych hostów, produkcyjna instalacja SSH, trwały mount po restarcie, niezależne backup/rotation sekretów, hostowy pre-writer update/read, publiczne register/verify/resend/login, routing, live account operations ani usunięcie AppDb/accounts.sqlite. Żadna bramka etapu 2 nie jest zamknięta. Bez nowej stałej usługi, magazynu, kopii, płatnych zasobów ani zmiany cen.

### Diagnostyka hostowego bootstrapu konta (development)

W istniejącym prywatnym poleceniu account_host dodaj --bootstrap-inventory z root-owned JSON: role mają witnessPublic, configPublic, tlsCert, tlsKey, tlsCa; Sync dodatkowo configSigning, routingKey, bind oraz targetFingerprint (SHA-256 DER certyfikatu History). Ścieżki bez symlinków, root-owned katalogi bez zapisu group/other; prywatne pliki 0600, key root 0700 poza PVC. Przypnij niezależne certyfikaty hostów w witness przez --account-host-fingerprint. Nie używaj certyfikatu coordinator na hoście. Oddzielny klucz SSH każdej roli, pin known_hosts, authorized_keys z restrict,command="/usr/local/sbin/gtmd-account-host"; wrapper root-owned wywołuje wyłącznie account_host z ustalonymi ścieżkami/inventory, bez przekazywania argumentów klienta. Zweryfikuj sshd -t i brak interaktywnej powłoki, forwarding i alternatywnej komendy; nie osłabiaj innych zasad SSH. Wciąż trzeba wdrożyć i zweryfikować konfigurację na obu hostach.

Koordynator: dotychczasowe argumenty --apply-development-enrollment plus --bootstrap-request-stdin --witness-public /etc/gtmd/witness.pub; stdin to zamknięty JSON technical/account z zaufanego producenta, tylko dane syntetyczne. Nie przekazuj sekretów w argv, logach lub zmiennych środowiskowych. Sync przekazuje proof i czeka na EOF; History odbiera wyłącznie proof, używa własnego age/Ed25519 i mTLS, koordynator zatwierdza anchor po zamknięciu źródła. Nie uruchamiaj writerów. account_enrolled_lv_missing / account_enrolled_binding_mismatch: porównaj podpisane accountEnrollment z native PV/PVC, VG/LV UUID i mountinfo; nie twórz zastępczego LV. account_source_command_failed: sprawdź przypięty host key, restricted command, certyfikaty, mount/CRI i timeout, nie omijaj guardów. account_already_anchored_read_required / account_bootstrap_outcome_uncertain: read-only witness status, porównaj anchor i watermark oraz oba refy; nie resetuj, nie zwalniaj aliasu. Brak gotowej obsługi ACK po już zatwierdzonej operacji. Nie myl ponownego mount na żądanie z trwałą konfiguracją po restarcie.


**Błąd IO hosta:** `host_account_host_io_failed_<moduł>_l<linia>_<kategoria>`
w logu prywatnego koordynatora oznacza nieudane wywołanie IO. Numer linii
dotyczy dokładnego commitu używanego przez host; sprawdź wskazany plik w
`server/integrity` albo `server/storage-controller` na tym commicie.
Kategoria `enoent` wskazuje brak pliku/urządzenia, `eacces`/`eperm`
odmowę uprawnień, `timeout`/`etimedout` przekroczony czas, `tls`
problem TLS; nie traktuj ich jako dowodu, że wolumen jest pusty albo
adres wolny. `unknown` wymaga kontroli wskazanego wywołania. Kod nie
zawiera ścieżek, sekretów, treści wyjątku ani rekordu konta. Dla błędu
w klientach Kube/witness sprawdź niezależnie dostępność, zaufany CA,
scope i odczyt tylko z bieżącego endpointu; dla LVM/mount porównaj
pinned PV/PVC/VG/LV oraz mountinfo zgodnie z powyższymi krokami.
Nie naprawiaj przez zmianę zaufania, reset, formatowanie czy zwolnienie
aliasu. CI 48253146779 nadal FAIL przed SMTP mimo targeted vgmknodes,
więc brak linku nie jest potwierdzoną przyczyną.

### Committed pre-writer account read / uncertain bootstrap ACK

The existing pinned private host SSH command accepts `{"tenant":"<UUID>","alias":"<opaque alias>","action":"read"}` via the coordinator. Do not run interactively or log stdout: it contains the decrypted account and technical snapshot (not replica private keys). The coordinator compares both records and the signed watermark before returning success. `account_bound_claims_missing`, `account_read_state_changed`, `config_account_watermark_mismatch` or `account_bootstrap_retry_conflict` mean stop and inspect status, exact Git refs, native PVC/LV identity and enrolled public recipients; never recreate a missing volume, reset keys, or release an alias to retry. Reproduce in CI using `tests/integration/tenant-config.py`, `tests/integration/local-lvm-fence-real.py` and `tests/integration/account-allocator-kind.py`.


### Private pre-writer account update

The existing coordinator accepts `--update-request-stdin` with closed JSON `expectedVersion`, `previousDigest`, `technical`, `account` from the trusted process only. Do not pass snapshot data in shell arguments, write it to logs or create a third copy. A matching signed challenge permits only the same next candidate; a different request returns `config_update_retry_conflict`/`config_version_conflict`. Retry the identical request after an uncertain ACK. Inspect the signed witness status, exact refs and enrolled public recipients; stop on mismatch, do not reset Git or release the alias. This is not live writer admission or routing. Reproduce in `tests/integration/tenant-config.py`.


### Instalacja restricted SSH na każdym hoście roli (development)

Użyj istniejącego OpenSSH, nie kolejnego demona. Z zaufanego wydania
zainstaluj katalogi `server/integrity` i `server/storage-controller` pod
root-owned `/opt/gtmd` (bez zapisu group/other, bez symlinków). Na każdym
hoście osobno przygotuj `/etc/gtmd/account-host` i `keys` (root:root 0700).
Umieść tam storage.json, pool.json, bootstrap.json, authority.pem,
kube.ca, kube.token, witness.ca, witness.crt, witness.key; prywatne
pliki 0600. Nie kopiuj kluczy repliki drugiej roli. Bootstrap JSON
pozostaje zgodny z poprzednią sekcją. Wygeneruj **odrębny** klucz
transportowy coordinator dla każdego hosta i przekaż wyłącznie publiczny
klucz, np. coordinator.pub. W zaufanej sesji root:

```sh
python3 /opt/gtmd/server/integrity/account_ssh_install.py \
  --config-root /etc/gtmd/account-host --code-root /opt/gtmd \
  --coordinator-public-key /etc/gtmd/account-host/coordinator.pub \
  --kube-endpoint "$KUBE_ENDPOINT" --witness-endpoint "$WITNESS_ENDPOINT" \
  --cri-socket /run/containerd/containerd.sock
```

Instalator zapisuje atomowo wyłącznie gtmd-account-host (0700) i
authorized_keys (0600) w katalogu config-root. Nie edytuje sshd_config,
nie tworzy kluczy i nie restartuje sshd. Na dedykowanym hoście, zachowując
osobny dostęp operatora przez konto non-root + sudo, skonfiguruj istniejący
sshd (przykład dla Match User root, sprawdź kolejność Match/Include):

```text
Match User root
    AuthorizedKeysFile /etc/gtmd/account-host/authorized_keys
    AuthorizedKeysCommand none
    PermitRootLogin forced-commands-only
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication yes
    PermitTTY no
    DisableForwarding yes
    PermitUserEnvironment no
    PermitUserRC no
```

Nie akceptuj dowolnych zmiennych środowiska przez AcceptEnv (tylko
niezbędne locale). Nie umieszczaj tego samego transportowego klucza
w innych authorized_keys, CA lub kontach. Przed przeładowaniem zachowaj
niezależną sesję operatora i sprawdź `sshd -t` oraz
`sshd -T -C user=root,host=COORDINATOR,addr=COORDINATOR_IP` dla każdej
dozwolonej lokalizacji coordinator. Sprawdź dokładny AuthorizedKeysFile,
brak alternatywnego AuthorizedKeysCommand, root forced-commands-only,
brak forwarding/PTY i haseł. Dopiero wtedy przeładuj istniejący sshd
zgodnie z dystrybucją. Przypnij rzeczywisty host key niezależnym kanałem
w known_hosts coordinator. Testuj brak zdalnej komendy (np. echo),
forwardingu i logowania obcym kluczem, potem normalną prywatną operację
przez account_coordinator. Nie loguj snapshotu ze stdout.

Rotacja **wyłącznie klucza transportowego SSH**: przygotuj nowy klucz
coordinator i publiczny plik na właściwym hoście. Wstrzymaj operacje
na tej roli, uruchom identyczne polecenie instalatora z nowym
--coordinator-public-key i --previous-public-key wskazującym stary
publiczny klucz. Zmiana jest atomowa, retry identycznej rotacji bezpieczny.
Zmień przypiętą tożsamość coordinator dla tej jednej roli, sprawdź
odmowę starego i poprawność nowego klucza. Nie zmieniaj jednocześnie obu
ról. Istniejące sesje SSH nie są zamykane przez rotację pliku; przed
wznowieniem sprawdź zakończenie sesji i rozstrzygnij niepewne ACK przez
dotychczasowy witness/Git read-and-compare. W razie konfliktu nie
nadpisuj wrappera ani klucza w ciemno: porównaj bezpieczne publiczne
fingerprinty i ustal faktyczny stan. Zmiana transportu nie jest rotacją
age, Ed25519 replica, mTLS ani globalnych sekretów; te nadal wymagają
niezależnej ścieżki odzyskania i zweryfikowanej zmiany trust.

Test: `sudo --preserve-env=GITHUB_ACTIONS python3 tests/integration/account-ssh.py`
wyłącznie na disposable runnerze CI. Używa realnego sshd i instalatora,
ale fixture account_host zamiast rzeczywistych dwóch niezależnych hostów.


### Niezależna kopia i odzyskiwanie lokalnych tożsamości repliki (development)

Tylko zaufany root na **tym samym** enrolled hoście, bez writerów, z
zatwierdzonym snapshotem i dokładnym PVC/node/LV. Nie jest to procedura
replacement ani zmiany trust. Wygeneruj dwa niezależne publiczne
odbiorniki age dla kopii **tej roli**, nie używaj recipientów żadnej
repliki. Prywatne recovery identities pozostają niezależnie dostępne
po utracie hosta, nie przechowuj ich na PVC ani w coordinator. Nie
łącz kluczy obu ról w jednym produkcyjnym procesie lub pakiecie.
Przygotuj root-owned katalog kopii 0700 poza wolumenem i key root.

W osobnej lokalnej sesji root użyj **tych samych stałych argumentów**
account_host.py co w zainstalowanym wrapperze (inventory, pool,
bootstrap-inventory, role-local key root, witness/kube/CRI,
--apply-development-enrollment --prepare-development-volumes).
Dodatkowe flagi lokalnego eksportu:
```text
--backup-role-identities /root/role-backup/tenant-identities.age
--backup-recipient AGE_RECIPIENT_A --backup-recipient AGE_RECIPIENT_B
```
Na stdin podaj dokładnie `{"tenant":"gtm-<UUID>","alias":"e-<HMAC>"}`
z prywatnego źródła operatora, bez action. Wrapper SSH nie przyjmuje
dodatkowych argumentów. Nie wypisuj snapshotu ani kluczy. Eksport wymaga
aktualnego podpisanego anchor/watermark, prawidłowych lokalnych kluczy,
odczytu Git i braku writerów; zapisuje ciphertext bez nadpisywania.
Przenieś wyłącznie ciphertext do dwóch niezależnych, odpowiednio
chronionych lokalizacji. Zweryfikuj odczyt niezależnie z obu odbiorców
w kontrolowanym środowisku testowym, bez drukowania plaintext.

Odzyskiwanie brakującego klucza na tym samym enrolled hoście:
```text
--restore-role-identities /root/role-backup/tenant-identities.age
--recovery-identity /root/offline-restore/role-recovery.age
```
Te same stałe argumenty i stdin. Recovery identity root-owned 0600,
poza tenant PVC; udostępnij wyłącznie na czas odzyskiwania. Odtwórz
tylko na dotychczasowym, zweryfikowanym węźle i wolumenie, nie uruchamiaj
drugiego hosta z tym samym kluczem. Restore sprawdza binding pakietu,
oba publiczne fingerprinty/recipienty, brak writerów, exact Git i
signed accountWatermark; istniejących kluczy nigdy nie nadpisuje.
Jeśli po awarii opublikowano tylko jeden klucz, retry dopisze wyłącznie
brakujący po pełnej weryfikacji. Jeśli istnieje link/pozostałość
staging lub klucz nie pasuje, zatrzymaj i diagnozuj w trybie read-only;
nie usuwaj istniejących kluczy w ciemno. Po sukcesie wykonaj zwykły
prywatny dual read-and-compare przez coordinator. Nie używaj procedury
do aktywacji writerów, zmiany role identity lub przy utracie PVC/node.
Nie zapewnia jeszcze backupu authority, mTLS, routing/signing/globalnych
sekretów ani kryptograficznej rotacji kluczy; te pozostają obowiązkowe.

Test: real native LVM/Git/age w `tests/integration/local-lvm-fence-real.py`
na disposable runnerze, syntetyczny witness/druga rola. Próby obcego
role/key, duplikacji pliku, aktywnego CRI i brakującego klucza oraz
odzyskanie przez oba recovery recipients; nie jest to dowód niezależności
rzeczywistych magazynów sekretów.


### Mount po restarcie hosta — committed pre-writer (development)

Nie używaj automatycznego RW fstab/automount dla tenant LV: mount
bez bieżącego witness i natywnego bindingu mógłby ominąć fencing.
Trwałe root-owned pool.json (slot PV UID → mount/VG UID) i istniejące
native PV/PVC/LV tags oraz ext4 UUID są wystarczającym źródłem ścieżki.
Opcjonalny jednorazowy boot pass `--restore-committed-mounts` w tym
samym account_host.py, bez danych na stdin, odczytuje pinned native PV,
pomija niescalone rezerwacje, aktywnych writerów, challenge, repair i
handoff. Używa dokładnie tego samego read_role, guard i existing-only
prepare_volume; nie formatuje ani nie tworzy brakującego LV. Odtwarza
mount oraz weryfikuje signed Git/age/watermark, wypisuje tylko liczniki
verified/skipped i activationAllowed=false. Operacja jest wyłącznie
lokalna, niedostępna przez zainstalowany forced SSH command.

Na zaufanym hoście z działającą konfiguracją poprzednich sekcji,
przygotuj root-owned `/etc/gtmd/account-host/boot.env` (0600):
```text
GTM_KUBE_ENDPOINT=https://kube.example
GTM_WITNESS_ENDPOINT=https://witness.example
GTM_CRI_SOCKET=/run/containerd/containerd.sock
```
Zainstaluj **opcjonalnie**, tylko w izolowanym dev, dostarczoną jednostkę
`infrastructure/storage-health/gtmd-account-mounts.service`:
```sh
install -m 0644 /opt/gtmd/infrastructure/storage-health/gtmd-account-mounts.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/gtmd-account-mounts.service
systemctl daemon-reload
systemctl start gtmd-account-mounts.service
systemctl status gtmd-account-mounts.service
journalctl -u gtmd-account-mounts.service --no-pager
# Dopiero po sprawdzeniu konfiguracji i testów izolowanego hosta:
systemctl enable gtmd-account-mounts.service
```
Zakłada istniejący gtmd-disk-report.service, świeży health report,
działające Kube/CRI/witness i prawdziwą przestrzeń mountów hosta.
Nie włączaj PrivateTmp, ProtectSystem ani innej izolacji tworzącej
oddzielny mount namespace. To oneshot, nie resident service; nie
ponawia operacji w pętli. Błąd blokuje kolejne operacje w tym przebiegu;
po diagnozie uruchom ponownie. Zweryfikowany count nie jest writer
permit. Przy braku LV, błędzie bindingu, stale health albo kluczach
nie twórz wolumenu od nowa i nie zdejmuj fencing. Sprawdź PV/PVC/LV,
`findmnt`, `lvs`, signed status, native CRI, klucze i read-and-compare
w obu rolach. Zwykła późniejsza operacja SSH nadal korzysta z tej samej
lazy remount ścieżki. Automatyczna live-writer admission po restarcie,
rzeczywisty reboot i niezależne hosty wymagają dalszych testów.

### Public auth API — Git pre-writer only (development)

Do not enable on production ingress or with real customer data. Use the same
two installed host roles, fixed static pool and private mTLS witness as
above; no SQLite, autoscaling, paid provisioning or writer activation.
The existing ControlPlane image includes root-owned Python coordinator tools
in /opt/gtmd-account, OpenSSH and OpenSSL. Run the existing image on an
isolated test network with ASPNETCORE_ENVIRONMENT=Development and
GTM_GIT_ACCOUNT_CONFIG pointing to a trusted regular file, separate test JWT
secret, and isolated verification SMTP/HTTPS URL (see EmailVerificationService).
Do not reuse the preview or production JWT secret. Do not log request URLs,
bodies, coordinator stdout or verification links, including at the ingress.

Example configuration shape, with placeholders (not real credentials):
```json
{
  "inventory": "/etc/gtmd/account-api/storage.json",
  "coordinatorInventory": "/etc/gtmd/account-api/hosts.json",
  "kubeEndpoint": "https://kube.example.test",
  "kubeCa": "/etc/gtmd/account-api/kube-ca.pem",
  "kubeToken": "/etc/gtmd/account-api/kube-token",
  "witnessEndpoint": "https://witness.example.test",
  "witnessCa": "/etc/gtmd/account-api/witness-ca.pem",
  "aliasCert": "/etc/gtmd/account-api/alias.crt",
  "aliasKey": "/etc/gtmd/account-api/alias.key",
  "coordinatorCert": "/etc/gtmd/account-api/coordinator.crt",
  "coordinatorKey": "/etc/gtmd/account-api/coordinator.key",
  "witnessPublic": "/etc/gtmd/account-api/witness.pub",
  "routingKey": "/etc/gtmd/account-api/routing.key",
  "registrationEmails": ["fixture@example.test"]
}
```
Use the existing storage and coordinator inventory schemas. The routing key
must be the same raw HMAC key pinned on the Sync host, not a hex encoding
unless both were explicitly configured with those bytes. Separate alias
and coordinator scope keys, Kubernetes allocator token, pinned witness
public key and independent SSH identities; do not mount either replica
private age or Ed25519 key in ControlPlane. Files must be regular,
non-symlink absolute paths, owned by root or the process UID, no group/other
write permission in ancestors; private files (including config) mode 0600,
readable by the process UID. A default projected Kubernetes Secret symlink
does not satisfy this contract. Arrange verified regular read-only mounts
in the isolated test setup. Do not broaden file modes or bypass trust_file.
Use the exact existing least-privilege allocator RBAC and static admission
policies. Allowlist max 20 synthetic addresses, ideally one for a test.
It is a temporary fixture cost control, not a product registration rule.

Expose only through isolated direct test access: /healthz returns alive;
 /readyz intentionally 503 (pre_writer_only), so do not mark it ready in a
live Service or bypass readiness. Use existing register, verify-email,
resend-verification, login and /api/account endpoints with the test
mailbox, not the private Python CLI. After a successful registration verify
both final refs and the signed bound alias/accountWatermark version 1;
resend or verify increments version only after two scan proofs. The
verification email is sent after the committed snapshot, never before.
A verified account still returns CanWrite=false and pre_writer; /api/tenant,
billing, SMTP and admin endpoints are not mapped. No tenant activation.
A pending allocation, version conflict, lost SSH/anchor ACK or unavailable
witness returns HTTP 503; absence never follows from transport failure.
Check the stable coordinator reason in ControlPlane logs (no decrypted
snapshot); compare alias status, tenant UUID, exact current anchor and
accountWatermark, PV/PVC/LV and both role host guards using prior sections.
Never log the private stdin/stdout payload. Do not reset keys or refs, release
expired alias, delete volumes or re-run registration under a new UUID on
ambiguity. After committed registration but failed SMTP, use resend after
the existing ten-minute cooldown. For a pending alias with enrolled trust
and a signed bootstrap candidate, retry login or resend in the isolated
test API; a repeated registration can finish the original signed candidate
but returns conflict, never a new token. For a bound account with an
interrupted update, retry lookup/login/account; the coordinator requests
only the existing signed candidate from Sync, sends its proof to History
and commits the same two-proof anchor before dual read. A new request's
credentials are never used to recreate the lost candidate. A bound
challenge may be renewed; an expired unbound alias remains blocked.
For a bound account with no published candidate, lookup may read the OLD
committed snapshot only after both hosts independently verify the exact
anchored refs and watermark under the signed account challenge (renewed if
expired). This does not acknowledge the interrupted mutation; a subsequent
auth update can proceed using that challenge. A divergent host still blocks.
If logs report account_resume_candidate_missing or account_api_pending_reconciliation,
inspect existing witness challenge/enrollment and exact refs on both hosts.
Do not reset, create an alternate UUID, extend/release the alias or manually
publish a candidate. Missing, dirty or partially initialized bootstrap
candidates still need a separately verified recovery procedure. No
automatic SMTP delivery of a lost plaintext token; resend after cooldown.
This is development-only; repeated recovery has a cost and distributed
abuse/cost admission and real two-host HTTP/SMTP tests remain required.

Reproduce contract and native bridge tests:
```sh
dotnet test tests/ControlPlane.Tests/ControlPlane.Tests.csproj
python3 tests/integration/tenant-config.py
```
The second requires Git, age, OpenSSL and the existing integration fixture.
The HTTP test uses a coordinator contract fixture, the Git/age test uses
real Git/age/mTLS with fixture SSH/allocation, not a complete two-host HTTP
and SMTP test. Production registration abuse/anti-enumeration, durable
interrupted-operation reconciliation, routing, live writer admission, full
business operations and removal of preview AppDb are still required.

### Verification SMTP ACK (Development Git auth)

Po zatwierdzonym register/resend wysyłka STARTTLS ponawia maksymalnie raz
na nowym połączeniu ten sam link przy niepewnym ACK, błędzie 4xx lub
12-sekundowym deadline próby. Nie ponawia trwałego odrzucenia ani anulowanego
żądania. Dwie wiadomości mogą mieć identyczny token; nie jest to exactly-once.
HTTP 503 po dwóch błędach nie oznacza, że SMTP nie przyjęło wiadomości.
Sprawdź skrzynkę; link zachowuje ważność, a resend po 10 min tworzy nowy.
Nie resetuj konta, aliasu, refów, hash tokena ani czasu weryfikacji. Nie loguj
linku/tokena lub SMTP credentials. Git mode: po utracie procesu użyj resend po 10 min. Nowe tokeny są
odtwarzalne z osobnego sekretu i zatwierdzonego snapshotu, bez przedłużenia
ważności. Stare losowe tokeny lub tokeny po zmianie klucza są zastępowane.
Test: `dotnet test tests/ControlPlane.Tests/ControlPlane.Tests.csproj --filter "FullyQualifiedName~GitAccountAuthModeTests|FullyQualifiedName~EmailVerificationTests"`.
Test ma również wariant z rzeczywistym TCP/STARTTLS, AUTH LOGIN i MIME DATA
na loopback: serwer zamyka połączenie po przyjęciu DATA bez finalnego 250.
Warianty obejmują utratę jednego i obu ACK; normalny SmtpClient, konto fixture.
Certyfikat jednorazowy przypięty wyłącznie w teście, kontrola hosta pozostaje.
Przy błędzie sprawdź etap EHLO/STARTTLS/AUTH/DATA i kod HTTP, bez wypisywania
MIME, tokena, hasła lub klucza. CI nowego head oczekuje. Poprzedni 6d4db59
CI 48049490700 10/10 PASS. Pełne E2E HTTP → dwa niezależne hosty Git/age → STARTTLS pozostaje otwarte.


### Klucz odzyskiwania wysyłki weryfikacyjnej (Git Development)

W każdej instancji ControlPlane w trybie `GTM_GIT_ACCOUNT_CONFIG` ustaw
`GTM_VERIFICATION_TOKEN_KEY` na ten sam niezależny sekret 32 bajtów w base64.
Wygeneruj raz przez `openssl rand -base64 32` bez zapisywania wyniku do logów,
repozytorium lub IaC state; przenieś przez zatwierdzone niezależne secret stores.
Nie używaj sekretu JWT, routing ani klucza użytkownika. Przy braku/błędnej
wartości API odmawia startu. Po utracie procesu nie resetuj konta ani refów:
po cooldown ponów resend, zweryfikuj wynik HTTP i wersję/watermark obu Git.
Przy zmianie sekretu stary hash nadal umożliwia użycie już dostarczonego linku;
ponowienie po cooldown zastępuje nieodtwarzalny token. Incydent kompromitacji
wymaga odrębnej procedury unieważnienia aktywnych tokenów i rotacji; nie uznawaj
samej zmiany klucza za unieważnienie. Nie wypisuj sekretu, tokena, hasha ani
odszyfrowanego konta. Reproduce: `dotnet test tests/ControlPlane.Tests/ControlPlane.Tests.csproj --filter "FullyQualifiedName~GitAccountAuthModeTests|FullyQualifiedName~AccountGitSnapshotTests"` i `python3 tests/integration/tenant-config.py`.


### Distributed auth admission (Git Development)

Before create or lookup-email the coordinator calls auth-admit through the existing alias mTLS scope. HTTP 429 means rolling budget exhausted; 503 means unavailable or uncertain, not an absent account. Inspect the signed auth-admission record with the existing read-only witness diagnostics. Limits are development ceilings, not production sizing. The direct peer may be a proxy. Reproduce with tests/integration/witness-etcd.sh, witness-api.py, tenant-config.py and GitAccountAuthModeTests. Exact-head CI pending.

Development integration fix: Git upload-pack rejects a UID-1000 bare repository when the restricted root host starts it (reproduced with real local Git; explicit --git-dir rev-parse succeeded, unscoped upload-pack failed). The existing guarded source now supplies command-scoped safe.directory for only the canonical path already validated by its guard; no wildcard or global setting. ControlPlane image also guarantees a passwd/group entry for UID/GID 1000, required by native OpenSSH, without switching to root. Full integration CI remains required.


### Development HTTP E2E: strict TLS (2026-12-09)

Exact-head [CI 48349633347](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/48349633347) (`5fc1c0cb0759c4379b113f04fdc7c91d82b18e3c`): 7/10 PASS, 1 FAIL, 2 running at inspection; native LVM/restricted SSH and safety passed. Integrated HTTP fails before SMTP with `host_account_host_io_failed_witness_client_l35_tls` (zero DATA), pinpointing witness HTTPS, not LVM. Reproduced the exact fixture certificate generation with local Python 3.13/OpenSSL 3.5: strict mTLS rejects the disposable CA with X.509 verification error 92 (missing CA keyUsage); adding critical keyCertSign/cRLSign makes the actual TLS 1.3 handshake succeed. The CI fixture now explicitly generates CA constraints/keyUsage/SKI and leaf constraints/usage/SKI/AKI, and preflights every leaf with OpenSSL strict purpose and server IP checks. No change to real trust, hostname verification, TLS minimum or HTTP/SMTP assertions; this is a reproduced fixture defect, exact CI confirmation still required. No pricing, product requirements, resources or gate closure.

For this fixture, `openssl verify -x509_strict -purpose sslserver -verify_ip 127.0.0.1 -CAfile ca.crt witness.crt` and the corresponding `-purpose sslclient` check diagnose missing CA/leaf extensions before starting the HTTP flow. Inspect only disposable certificates; never disable verification or log private keys.

Exact-head [CI 48351017698](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/48351017698) (`e8ea5b2757899db065550e44beff6d48b8c1337a`) completed **10/10 PASS**. The storage-controller-kind job explicitly passed `account-http-e2e.py`: two real API processes, restricted SSH, separate native LVM/mount namespaces, dual Git/age, witness mTLS/quorum, actual STARTTLS with both DATA ACKs lost, real cooldown and API restart, same-link recovery, verification/login and existing-only remount following History outage. No SQLite or writers. One disposable runner/kernel, not independent cloud providers or live failover.

Development pre-writer account operation (commit `e6496f78083e2018cd016a95c05ad8addf31ac8f`): authenticated `GET /api/tenant` returns Pending with no device or route, after verified dual account read. `POST /api/account/password` requires verified email, current password, bounded new password (12–1024 characters), existing distributed per-source/per-alias admission and exact dual Git version/digest CAS. The private coordinator permits only passwordHash in this operation; verification updates still cannot change it. JWTs carry a domain-separated HMAC credential stamp (no password/hash disclosure), validated against the current committed snapshot for every Git-mode authenticated route, including the password operation. Old sessions, including legacy tokens without the stamp, require login; preview mode does not enforce the stamp. No claim of cancelling requests already in flight; no user E2EE keys changed. The new session is returned only after dual ACK. Same candidate retry and recovery use the existing path. Added HTTP and native Git regression cases, including lost target ACK, unrelated-field rejection, cross-API stale JWT denial and old/new password login. New exact-head CI required. This is not live writer admission, routing publication or full account migration. No new service, permanent replica, database, paid resource, price or trust boundary; per-request authenticated dual read is retained and password change adds the existing quorum admission and dual update.

Reproduction: `dotnet test tests/ControlPlane.Tests/ControlPlane.Tests.csproj --filter FullyQualifiedName~GitAccountAuthModeTests`, `python3 tests/integration/tenant-config.py`, and existing storage-controller-kind CI account-http-e2e.py. On 401 use current credentials to log in; on 429 respect auth admission; on 503 do not treat password change as confirmed or reset refs. Inspect safe coordinator rejection reason and signed witness version/digest and both refs using the existing read-only procedures. If an ACK was lost after commit, new credentials may work; old sessions must not authorize. Never log passwords, hashes, JWTs or decrypted snapshots.

### Pre-writer account: local native History preparation (development)

Development-only native History preparation: an explicit local root-only account_host --prepare-history-image sha256:<local image ID> reuses the enrolled final LVM mount and committed pre-writer account guard, requires verified email and empty main, bounds the bootstrap repository to 4 MiB and requires 32 MiB free, then runs the existing native Gitea metadata rebuild in a one-shot network-none Podman container with read-only source and dedicated temporary staging on the same History PVC. It verifies exact refs, Gitea permissions including denied reader push, clean SQLite technical metadata, original mount identities and unchanged committed account. The authoritative bare repository is untouched. No new permanent service, data replica or price change. A repeated/partial stage blocks rather than overwriting. No promotion, startup path migration, Sync checkpoint, writer admission, routing or activation is authorized. Exact-head CI 48414731061 (25db1dbacb00e48ae0c0dfb37ec80423736ca44b) completed 9/10 PASS; storage-controller-kind failed during native Gitea preparation after successful earlier HTTP phases. The original generic error did not establish the cause. The same one-shot invocation now uses explicit writable temporary HOME on its otherwise read-only container filesystem; Podman exit 125/126/127 and bounded native source-line/category diagnostics distinguish runtime and preparation failures without printing credentials or raw output. A fast real Podman empty-main regression runs before the long integrated HTTP test, using the same invocation; the original E2E assertions remain unchanged. Exact-head CI 48483761571 (ab42a7b438c9a989fdd3ed13e18b1c6813cc4458) completed 8/10 PASS: storage-controller-kind failed in the fast native History preflight at history_metadata_rebuild.py line 156 (child.send_signal(SIGTERM)); cleanup could have masked an earlier failure. The HOME change alone did not resolve it. The images job independently failed on a real HTTP pairing request with RegexMatchTimeoutException in SyncthingTenantApi.ValidId. The existing Gitea rebuild now requests native authenticated manager shutdown using its explicit isolated loopback URL and requires the actual child to exit successfully before offline Git/SQLite verification; failed-stage process cleanup cannot replace the original exception, and a bounded allowlist of errno names distinguishes native IO failures. No new privileges or network access. The existing pairing validator now checks the exact 63-character ASCII format in fixed work without regex or timeout; new unit regression covers malformed groups, separators, Unicode and trailing newline. Exact-head CI 48502940567 (071f8fca4035d5d156c32d764d8f1fb70178340b) completed 9/10 PASS: images (including pairing), .NET and the fast native Gitea preflight passed. The integrated HTTP test reached native History preparation but failed with account_history_image_or_role_invalid: the fixture reused the image variable for a loopback disk Path and passed that path instead of the pinned Podman image ID. The fixture now uses distinct history_image_id and disk_image names and validates the image ID before preflight. Existing native production validation and E2E assertions are unchanged. The original earlier Gitea failure was not conclusively diagnosed; final-volume preparation was subsequently verified by exact-head CI 48531886380. No change to product requirements or cost. No gate closed, no admission or routing change, no extra service, data copy or price change. Development paired pre-writer allocation: the existing Sync host authority now signs schema 2 with livePvcUid when sync-live is allocated. The witness rejects a missing, invalid or colliding second UID in schema 2, the coordinator compares it with the native binder and the guarded host checks it again on subsequent operations. Schema 1 remains pre-writer-only for single-volume development fixtures; it cannot establish a strict Sync handoff. The actual account HTTP E2E now allocates three final PVCs and native LVs (two on the Sync host, one History), verifies signed UIDs and distinct Sync devices, and preserves every earlier assertion. Kind fixture rejects substituted live PVC; real etcd regression rejects collisions with either primary. No workload, new service, permanent replica, price or admission change. Exact-head CI 48531886380 (5a2efb0d9d5593adc22cead5e86f201f78d91c71) finished 10/10 PASS, including real final-volume History preparation in the public account HTTP E2E on three native LVs. The original earlier Gitea failure remains not conclusively diagnosed. Development native Sync preparation now uses the same local-only account_host committed pre-writer guard, requires verified email, both enrolled Sync PVCs and empty anchored main, starts native Syncthing 2.1.7 in a bounded network-none Podman container on the final home/live mounts, waits for an empty receiveencrypted notes index, requests authenticated native shutdown and verifies identity, marker and checkpoint digests against the stopped state and unchanged signed account snapshot and refs. Only the exact enrolled live filesystem may have UID/GID 1000 after its native mount identity is checked; the unmounted path and parents must remain root-owned. No unexpected live data or identity regeneration is accepted; partial preparation blocks. The actual HTTP E2E now tests both preparations, rejection of duplicate/unknown live state, guarded remount and continued account read; a fast preflight runs the same native command. New tests pending exact-head CI. This does not yet seal the checkpoint in either Git, independently verify/decrypt it on History, promote Gitea, authorize a writer or publish routing. No additional permanent service, storage copy, database, product requirement or price change.

Use the existing installed role-local account_host invocation with its trusted inventory, certificates, key root and CRI endpoint, adding `--prepare-history-image sha256:<local image ID>` to the command **locally as root**, not to the restricted SSH wrapper. Pass the same JSON `{"tenant":"gtm-…","alias":"…"}` on stdin. Build the existing `server/history/Dockerfile` locally and inspect the immutable image ID with `sudo podman image inspect --format '{{.Id}}' <local-tag>`; no pull during preparation. `account_history_stage_exists` means preserve and inspect the existing `.gtmd-history-bootstrap` directory on the pinned History mount, never remove it automatically. `account_history_native_preparation_failed` means inspect local Podman availability, pinned image, filesystem capacity and native Gitea diagnostics in the protected staging directory; never copy logs or credentials to public output. Confirm the original refs and current witness still agree before any subsequent operation. Candidate paths inside Gitea configuration/hooks are staging-only and must not be used as live startup state.

For `account_history_podman_exit_125`, `_126` or `_127`, inspect the local installed image/runtime and entrypoint without logging arguments or credentials. For `account_history_native_l<N>_<category>`, locate line N in the exact checked-out history_metadata_rebuild.py; inspect only protected local diagnostics. The generic failure still blocks. Run the existing storage-controller-kind job / account-http-e2e.py in disposable CI; its fast preflight runs the identical Podman command on a synthetic empty Git before the HTTP scenario. Never retry by deleting a real stage or changing the witness.

For `account_history_native_l<N>_io_<errno>`, inspect the exact source line and the fixed errno name; do not infer missing privileges from the old generic `_io`. Preparation uses native `gitea manager shutdown` against the isolated loopback server and requires clean process exit; failed cleanup is not successful preparation. Never relax Podman capabilities, seccomp, network isolation or mount modes to work around this error. For desktop pairing HTTP 500 in the old regex validator, reproduce `dotnet test tests/ControlPlane.Tests/ControlPlane.Tests.csproj --filter FullyQualifiedName~SyncthingTenantApiTests` and the existing images desktop E2E; malformed IDs are rejected before Syncthing access. The accepted format remains eight groups of seven ASCII base32 characters.

### Pre-writer account: local native Sync preparation (development)

On the trusted Sync host, use the same fixed root-only account_host.py invocation and pinned pool/bootstrap/authority/witness/CRI arguments documented above, replacing `--prepare-history-image` with `--prepare-sync-image sha256:<local Sync image ID>`. Supply only the existing tenant and bound alias via stdin. The operation must have both signed Sync PVC UIDs, current committed verified-email account, empty main, no namespace workloads and two exact distinct mounted LVs. It initializes `syncthing` on sync-data and the native marker/index for the `notes` receiveencrypted folder on sync-live, without Git repository or peer access inside the one-shot container. It stops via the authenticated local REST shutdown, verifies the stopped state and fsyncs both filesystems. It returns device ID and compact checkpoint digests, not private keys or the archive.

Read-only diagnosis: compare the witness accountEnrollment allocations and accountWatermark with Kubernetes PVC/PV/node UIDs and `findmnt --mountpoint <pinned-path> -o TARGET,MAJ:MIN,FSTYPE,OPTIONS` on both mounts. The unmounted path and parents must remain root-owned; the verified mounted sync-live filesystem root becomes UID:GID 1000:1000, mode 0700, with only .stfolder. Check ownership with `stat -c '%u:%g %a' <pinned-path>`. Never chown an unmounted path, substitute a PV, reset a native identity or remove unexpected files to bypass the guard. For `account_sync_stage_exists`, preserve the native state; do not generate again. `account_sync_native_generate/config/scan/shutdown/checkpoint` names the failed phase; Podman exit 125/126/127 concerns local runtime/exec. Inspect protected local state without displaying keys or XML. A partial failure requires explicit reconciliation, not automatic deletion. Reproduce in the existing disposable storage-controller-kind / account-http-e2e.py, which now also exercises remount and unexpected-file rejection. Do not interpret these digests or successful account reads as a committed checkpoint or permission to enroll, route or start a writer.


### Initial pre-writer Sync checkpoint sealing (development)

After native Sync preparation, the root-owned Sync bootstrap transport inventory must pin the locally installed immutable image ID in the optional syncImage field; it is not chosen by the SSH caller. Use the existing private coordinator CLI and its pinned inventory, kube, witness, alias and coordinator credentials, replacing the operation flag with --seal-sync-checkpoint. Supply only JSON {"expectedGeneration":4,"engineVersion":"v2.1.7"} on stdin (4 is the disposable fixture's current anchor generation; use the verified current generation for a new operation). The native read-only check and archive capture occur on the final paired volumes. The History host decrypts with its own local age identity before updating refs. Only matching independent signed proofs advance the witness. No account password/version change, no writer permit or routing.

For an uncertain response, use the same expectedGeneration and engineVersion. With the candidate still pending, the exact checkpoint payload and unchanged signed account are required. If the witness already committed that next generation, both roles independently read and verify the exact current anchored archive and Sync checks its stopped local state again; the same result is returned without a new generation. A different generation or incompatible archive blocks. An ordinary account challenge cannot replace an active checkpoint challenge. Do not reset refs or generate another identity. Diagnose checkpoint_candidate_refs_invalid/commit_invalid, checkpoint_binding_mismatch, checkpoint_native_identity_changed, checkpoint_attestations_disagree, checkpoint_target_diverged and checkpoint_anchor_outcome_uncertain using current signed witness status, exact ref OIDs, pinned mounts and private role-local checks; never display archive bytes or keys. No production recovery/admission release. Extended account-http-e2e.py is the disposable reproduction; verify exact-head CI before relying on it.

### Checkpoint-bound History promotion (development, no writer admission)

Exact-head 4d2fbdc42411bb5877c8fe66da081a8c5a0a5684 [CI 49127931246](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/49127931246) completed 10/10 PASS including the actual integrated HTTP/account checkpoint sealing and dual readback step. CI 49127634715 for 2866a9e was 7 PASS, 3 cancelled by newer push.

After the coordinator confirms exact dual checkpoint readback, invoke the existing local root-only account_host on History with the same pinned pool/bootstrap/authority/Kubernetes/witness arguments as --prepare-history-image, replacing that flag with --promote-history-image sha256:<locally installed History image ID>. Send JSON {"tenant":"gtm-<UUID without hyphens>","alias":"<bound alias>","action":"checkpoint-read","generation":5,"engineVersion":"v2.1.7"} on stdin; 5 is only the disposable fixture's sealed generation. Use the actual signed generation. No SSH caller can choose this local-only flag. The final History Git directory remains authoritative. Before promotion the staged ref may lag only by a fast-forward gtm-tenant; divergent or unexpected refs block. Native Gitea runs in isolation with fresh temporary config at /etc/gitea/app.ini, checks credentials and denied reader push, and regenerates hooks for the runtime layout. Only data/gitea.db and the verified native hooks are moved, not app.ini, temporary secrets, Git config or object store. The verified temporary stage is removed after checking the final refs and metadata. The History filesystem root becomes UID/GID 1000 only on the enrolled mounted filesystem; the underlying mountpoint remains root-owned.

Read-only diagnosis: compare the witness generation and signed refs with git --git-dir <History mount>/git/repositories/archive/history.git for-each-ref; verify the original repository inode, clean data/gitea.db, native hooks/pre-receive.d/gitea referencing /etc/gitea/app.ini, and absence of .gtmd-history-bootstrap and app.ini after completion. Check findmnt MAJ:MIN and stat UID/GID on the exact mount. For history_runtime_stage_diverged/history_runtime_* or any interrupted promotion, stop; preserve original Git and any remaining stage, do not reset refs, remove unknown files, regenerate identities, or grant admission. A completed invocation can be repeated to read back the final layout/SQLite/refs against the same checkpoint; it does not rerun HTTP permission probes, advance witness or authorize routing. Reproduce in tests/integration/account-http-e2e.py under disposable kind/LVM/Podman. Exact head 5ec55f7b423a14a9c9a242f7c249d9ec9b9a0c48, CI 49140771568: 9/10 PASS; storage-controller-kind reached checkpoint-bound History promotion and failed with account_history_podman_exit_125. Runner Podman 5.7.0 rejects uid/gid tmpfs options in pkg/util/mount_opts.go (upstream PR podman-container-tools/podman#29987); the suppressed stderr prevents attributing the exact runtime error with absolute certainty. Use a private, empty, bounded sticky tmpfs at /etc/gitea (mode 1777, nosuid,nodev,noexec,notmpcopyup), with the existing exclusive mode-0600 app.ini and the same unprivileged UID, network-none and read-only source. Extend the existing fast native preflight to refresh a stale tenant ref and verify runtime hooks, database, unchanged source and exact refs. Full native promotion still requires exact-head CI. No requirements, trust, price, admission or permanent storage change. Read-only diagnosis: `podman --version` and upstream version's mount option parser; never print arbitrary container stderr or configuration secrets. No claim of production readiness.

### Initial account startup identity (development, not writer admission)

Development — startup identity publication uses the existing sync_startup_record.py path and strict startup schema: explicit --initial-account-checkpoint is limited to authenticated dynamic account enrollment, exact original schema-2 Sync PVC/node binding, first open epoch, no outstanding challenge or issued permit and a valid signed accountWatermark. The host decrypts the exact current anchored empty checkpoint, derives device/folder/identity hashes, verifies the stopped state and compares actual identity bytes before publishing, then rechecks mounts and witness. Existing --expected-identity remains mandatory for recovery and now also checks its actual bytes and config against that checkpoint before publication. Added startup-record regressions with actual Git and signed anchor, simulated witness/physical binding/checkpoint read; not native dynamic writer admission evidence. No admission change, new store or pricing change. Full exact-head CI and actual bootstrap-to-writer handoff are still required. Exact-head CI 49270221136 (994b685514b7628edf60f0cc99da4b99312c3546) finished 8/10 PASS. Real account HTTP E2E reached History promotion and the promoted state/generation/refs checks passed; the next assertion raised KeyError for result["recordDigest"] because the seal coordinator returns only tenant, state, generation, checkpoint and activationAllowed. The test now compares the promoted digest with the already verified unchanged signed accountWatermark and still compares the complete checkpoint; original Git/inode, hooks, retry and remount assertions remain and must run on the next exact head. Rootless preview separately failed before tests on unrelated Microsoft APT HTTP 403; the fixture now uses only the signed Ubuntu sources for its Ubuntu packages (setup-dotnet already succeeded). Startup publisher additionally requires explicit initial mode (JSON null is not an opt-in), checks named data/live UID mapping against the signed allocation rather than only the set, bounds the empty-main read and adds negative regressions. No weaker checks, admission release, new service, permanent replica, requirements or price change. New tests and full promotion E2E remain unverified. For initial mode use the same trusted host arguments as the recovery startup record, replace `--expected-identity` with `--initial-account-checkpoint`, retain `--checkpoint-age-key` and `--checkpoint-engine-version`. It is deliberately rejected until verified writer enrollment exists; publish before permits, never substitute this for recovery. On `startup_initial_account_enrollment_mismatch`, `startup_initial_account_claim_mapping_mismatch` or `startup_initial_account_watermark_missing`, inspect authenticated witness status, exact original PVC/node UIDs, epoch and permit state; stop rather than resetting enrollment or keys. On `startup_checkpoint_identity_mismatch` compare only the independently recorded and actual identity digests, never print private keys. Reproduce in `python3 tests/integration/sync-startup-record.py`; real final-volume handoff test remains open.

### Initial account handoff readiness (development only)

Exact-head CI 49274356047 (`92d6c1c97d53ef4be55b2b2cf34df5a5a7f0e2a7`) completed 10/10 PASS, including the corrected actual HTTP/final-volume History promotion E2E, rootless-preview and safety. This supersedes the earlier unfinished result; one runner/kernel, not independent providers.

Development — signed pre-writer handoff readiness: the existing checkpoint anchor CAS now commits signed accountCheckpoint with the common independently attested summary digest, current generation/anchor, refs, accountWatermark, trust and complete dynamic allocation. The private coordinator obtains two original replica-key proofs via restricted SSH after guarded final-volume native checks (Sync stopped state on both volumes; promoted History layout, clean SQLite, hooks, exact Git and independent checkpoint/account decrypt). The same watermarked witness CAS commits accountHandoff, blocks ordinary challenges, and returns activationAllowed=false. Exact retries retain a fresh receipt; once either original proof expires after 600 seconds, both current signed proofs must pass freshness and binding checks, and neither observation nor witness time may regress beyond clock skew. Refresh uses the same CAS without modifying the anchor or watermark. A receipt is never admission or permit authority. No workload, writer enrollment, routing, new service/store, permanent replica, requirements or price change. New native HTTP and synthetic-time real quorum tests require exact-head CI. The handoff must still be consumed/closed safely in the verified workload admission transition; do not activate or merge this partial implementation.

Read-only diagnosis: compare the witness status signed accountCheckpoint and accountHandoff binding to the current anchor, enrollment and accountWatermark. The existing private account_coordinator.py --prepare-writer-handoff uses the same config, credentials, tenant and alias flags as --seal-sync-checkpoint, with JSON stdin {"expectedGeneration":5,"engineVersion":"v2.1.7"} adjusted to the actual anchored generation and installed version. Run only on a disposable development deployment. Reproduce in tests/integration/account-http-e2e.py and tests/integration/witness-etcd.sh. For account_handoff_role_proof_mismatch_or_stale, recheck native stopped state and synchronized clocks on both original hosts; retry the same operation. For account_handoff_clock_rollback or account_handoff_observation_rollback, stop and investigate clocks and signed observations, never reset witness or replace keys. No permit, DNS, policy unlock, or manual receipt deletion; a separate verified admission transition must consume/close the receipt.

Development 2026-12-15 — pre-admission handoff cancellation: private --close-writer-handoff uses the existing restricted SSH and coordinator mTLS path, requires the exact receipt digest and fresh independent native stopped-role proofs with a distinct signed purpose. The same watermarked CAS closes only the active receipt, preserves the anchor/checkpoint/watermark/allocation, records one signed closure bound to the anchor, and rejects old proof replay including clock skew. Exact lost-ACK retry returns the closure; a subsequent ordinary anchor removes the obsolete checkpoint and closure. No writer enrollment, admission release, permit, routing, new service/store, permanent replica or price change. Native HTTP E2E now exercises closure, wrong digest, retry, stale readiness replay and a real password change afterwards; real quorum test covers expiry, swapped proofs, reopening and old cancellation. New tests are unverified until exact-head CI. This is cancellation before admission, not successful admission consumption; the future reservation/consumption CAS must exclude cancellation once workload admission begins.

For an unadmitted receipt only, use the same private coordinator flags as --prepare-writer-handoff, replacing the operation with --close-writer-handoff; JSON stdin adds receiptDigest (canonical recovery_crypto.digest of the complete signed accountHandoff envelope), with the actual expectedGeneration and engineVersion. Re-read status, verify the signed accountHandoffClosed receipt, unchanged anchor and absent writerFence; retry the identical request if ACK is lost. For account_handoff_close_conflict, inspect the current signed receipt; do not cancel another generation or manually delete state. For account_handoff_proof_before_close, obtain newly observed proofs strictly after closure plus clock skew. Do not remove admission safeguards. No actual admission cancellation after reservation is implemented.

### 2026-12-15 — account writer mount binding

Exact-head CI [49515462136](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/49515462136) at ba3932192ee0399f92fb5c12cac014e9c0c8e7b8 passed all 10 jobs, including native HTTP pre-admission cancellation and quorum. No admission or live writer activation yet. The next implementation increment accepts independently pinned PV UID and canonical slot path in the existing LVM inventory and mount binding, requires them for account namespaces, checks immutable PVC allocation annotations, and preserves the original PVC-UID path for legacy recovery. No unpinned account fallback. Tests cover substitution and symlinks. The existing HTTP E2E now uses role-specific shared data-pool mount roots in a disposable kind configuration and compares exact device, filesystem and inode on the assigned node, with separate Sync data/live devices and no peer-node mount. This is node visibility, not yet a pod-mount or activation proof. New checks await CI. No requirements, pricing, storage-copy count or admission policy change.
For pinned inventory, compare the independently trusted PV UID and slot path with the actual bound PV and claim annotations; do not repair a mismatch by trusting mutable API paths. A missing, symlinked, overlapping or substituted mount is a stop condition. Do not remove admission restrictions to diagnose it.

### 2026-12-18 — paired initial startup and permit publication

After the existing `--reserve-writer-admission` and immutable approver/creator
operations, keep both Pods scheduling-gated. Verify their exact reserved
PodSpecs and UIDs; the host checks the original three bound devices, role
keys, namespace, and stopped native checkpoint with empty CRI. Use the same
trusted coordinator CLI arguments as `--reserve-writer-admission`, replacing
the operation with `--consume-writer-admission`, and pass JSON on stdin:
`{"expectedGeneration":N,"engineVersion":"v2.1.7","reservationDigest":"<canonical SHA-256 of signed reservation>"}`.
The host writes only `startup.json` and `witness.pub` below the fixed
root-owned `/var/lib/gtmd/writer-trust/<tenant>/<role>`. No private key may
be placed there. Read back `accountAdmissionConsumed` and epoch 1: the
receipt's startup digests/identities must match the published records and
actual gated Pod UIDs. Retry the same request if the final ACK is lost;
never overwrite an existing conflicting startup file or reconstruct missing
evidence from mutable API information.

With both records published and the signed consumption verified, invoke
`--publish-writer-permits` with the same trusted coordinator flags and JSON
`{"consumptionDigest":"<canonical SHA-256 of signed consumption>"}`.
The receipt retains the exact non-secret plan; no separate plan file is
needed to resume publication after the consumed reservation is removed.
Each original role signs its own initial permit request and publishes the
witness-signed response as `permit.json`. Read-only diagnosis: compare
the role/epoch/UID and expiry with the current witness lease, verify the
signature and startup digest, and check Pod scheduling gate, node selector
and original PVC/PV/LV identities. Stable reasons:
`account_gated_workload_mismatch`, `account_startup_mount_changed`,
`account_startup_proof_mismatch_or_stale`, `account_initial_permit_not_current`,
`account_initial_permit_publication_uncertain`. A partial or expired pair
does not authorize release. Exact fresh retries reuse committed leases;
expired leases require a new signed request. Up to two bounded refresh
rounds ask only a stale role for a real new guarded lease if the second host
was slow; if both leases still do not overlap safely, stop and diagnose the
host latency/witness connection, never extend the expiry locally. Never remove scheduling gates
manually, weaken the native admission policy, change identities or delete
claims. The following development procedure implements a restricted gate release
and role-local renewal, subject to exact-head native verification. Do not
activate public routing. Prepare verified runtime configuration as described below,
before making the reservation. Reproduce in
`python3 tests/integration/account-admission.py` (fixture CAS) and the existing
`storage-controller-kind` Actions job (native HTTP/LVM/SSH/Kubernetes).

### 2026-12-18 — prepare immutable verified runtime configuration

After obtaining current signed handoff readiness but **before** reserving
admission, use the same private coordinator flags as for
`--prepare-writer-handoff`, replacing the operation with
`--prepare-writer-runtime-config`. Use a separate trusted one-shot operator
(not the public HTTP API process) with `--approver-token <protected token>`,
`--runtime-history-seeds <protected JSON>`, `--runtime-history-ca <CA PEM>`,
`--runtime-history-cert <leaf PEM>`, and `--runtime-history-key <private PEM>`.
The private JSON contains only the native Gitea auxiliary installer values
(secret-key, internal-token and oauth-jwt); generate a fresh random secret-key
and use the installed pinned Gitea binary's `gitea generate secret INTERNAL_TOKEN`
and `gitea generate secret JWT_SECRET` for the other two. Do not copy values
into commands, logs or chat. Protect all seed/key/token files with mode 0600
and trusted non-writable parent directories; preserve the exact inputs for
a retry. The signed history service certificate must have the exact DNS SAN
history.<tenant>.svc.cluster.local and verify against the supplied CA.
The approver copies the CA (not the leaf) to both roles; the account History
startup probe uses the CA at /tls/ca.crt, while its TLS private key stays in
the History Secret only. Legacy self-signed preview continues using its
existing certificate trust path.

Pass JSON stdin `{"expectedGeneration":N,"engineVersion":"v2.1.7"}` adjusted
to the actual anchor and installed version. Both private role responses must
match the committed account and checkpoint; the CLI outputs only the
runtimeCredentialsDigest, Secret UIDs and safe status, never credential
bytes. Verify that candidate() derives the identical digest and four UIDs.
The native host checks the same digest again when signing the admission and
startup proofs. On mismatch, inspect the signed anchor/watermark, native
checkpoint, Secret UIDs and trust inputs; do not print decrypted values or
repair by weakening the digest or TLS checks. On an existing conflicting
immutable Secret, stop and investigate; no automatic deletion/overwrite.
Reproduce with `python3 tests/integration/account-admission.py` and the
native HTTP account test, which generates real runtime material in disposable
CI. This operation does not authorize scheduling or routing.

### 2026-12-19 — restricted initial gate release and independent renewal

Development only, synthetic accounts, exact immutable admission plan. Use
the operator credentials and arguments for `--publish-writer-permits`;
the new `--release-writer-gates --releaser-token <protected token>`
must run **outside** the public API process. The distinct token is for
the native Kubernetes service account gtm-account-admission-releaser.
Pass the same JSON stdin with consumptionDigest. This operation creates the
closed initial isolation policy and private History Service, then releases
the two original scheduling gates only after the current signed pair and
leases agree. An uncertain or partial response must be retried using the
identical digest, never replacement Pods or a manual patch. Observe
`kubectl -n "$TENANT" get pods -o wide` and the role-local signed proof;
readiness alone is insufficient. Verify exact UID, configured original Node
UID, expected PVCs, strict startup logs, History HTTPS and scoped permit
sequence. Public account routing stays disabled.

Before release, arrange continuous independent renewal on each original host.
Install the optional gtmd-account-permit@.service and .timer units from
infrastructure/storage-health after the existing root-owned account host
wrapper has been installed. Create directory
`/etc/gtmd/account-host/renew` with root:root 0700 and file
`/etc/gtmd/account-host/renew/$TENANT.json` with root:root 0600:
`{"tenant":"<gtm tenant>","alias":"<original opaque alias>","action":"handoff-renew","consumptionDigest":"<canonical SHA-256 of signed consumption>"}`.
Use the same file on each host, not the other host's keys or token. Run
`systemctl daemon-reload`, then
`systemctl enable --now "gtmd-account-permit@$TENANT.timer"` independently
on both hosts. Check `systemctl status "gtmd-account-permit@$TENANT.service"`
and compare the witness sequence and permit.json expiry. For one-shot
diagnosis as root, run
`/etc/gtmd/account-host/gtmd-account-host < /etc/gtmd/account-host/renew/$TENANT.json`
without logging response bytes; inspect only state/reason and signed
proof. The coordinator's private `--renew-writer-permits` operation also
reviews both hosts, without gate or route changes. A missed renewal is
fail-closed at the existing PID1 guard deadline. Never extend expiry
locally, re-enroll, reset refs or temporarily disable the guard.

Stop on `account_live_runtime_identity_mismatch`,
`account_live_runtime_mount_mismatch`, `account_live_runtime_trust_mismatch`,
`account_scheduled_node_mismatch` or `account_gate_release_state_changed`.
Inspect the actual role CRI inventory and task mountinfo, exact native LV
UUID, PVC/PV binding, and the public trust directory (not private keys).
For `account_gate_release_lease_expiring` verify role renewal timing and
quorum connection; retry the identical release. Expired leases do not
authorize a new anchor or changed role. The initial epoch is not a general
restart after data/config changes; normal re-anchoring/checkpoint/restart,
production network policy enforcement, timer scaling and failover remain
open. Native tests exercise the wrapper and running tasks, not installed
systemd timers; no permanent client or third data copy.

**Development 2026-12-19 — closed first-epoch live account read and native image import:** CI 50486743460 at 9e41cbe7e182ddb76858baeea30292e63568874c failed native storage-controller-kind on the direct OCI import before scheduled runtime assertions. The fixture now uses native kind image-archive loading for the exact target nodes and validates prepared image config ID, imported manifest digest/config and CRI digest alias; no mutable tag admission. The unchanged account may be read from both original running replicas via the private host command read-live (exact signed consumption digest, original anchor/watermark, current permit, native task/mount proof). Git reads the fixed gtm-tenant ref as UID/GID 1000 with no groups/capabilities, pinned no-symlink/no-cross-mount repository components, bounded output and timeout; host verifies the record and coordinator compares both independently decrypted records against the signed watermark. Only lease revision churn is tolerated. The native fixture also checks existing authenticated account and login after encrypted main moves. New exact-head native CI is mandatory. This does not authorize public routing, live account mutation, restart from a changed live anchor, new service, permanent replica or production cutover.

For `account_live_repository_path_mismatch`, `account_live_config_ref_changed`,
`account_live_permit_changed` or `account_live_snapshot_changed`, check the
original role Pod UID, local LV mount, signed anchor/watermark, and exact
permit sequence. Do not follow symlinks or run root Git on a released
role. Retry a read only once both roles and their current leases agree;
do not change refs, force a new anchor, extend expiry or use pre-writer
repair as a live bypass. The command accepts only the existing private
host inventory and signed consumption, not arbitrary paths.

### 2026-12-19 — resumable initial writer operator command (development)

The existing private account_coordinator.py now combines the first
checkpoint, native handoff, independently decrypted immutable runtime
configuration, signed reservation, gated pair creation, strict startup
records, atomic consumption and first permits via `--start-initial-writers`.
Use the same explicit private inventory and witness mTLS inputs as the
existing operations, plus the distinct `--approver-token`,
`--creator-token`, `--releaser-token`, runtime History seeds, CA/cert/key
files. The four Kubernetes credentials must be distinct; none of these
operator credentials belongs in the public API. The command accepts JSON
stdin only:
```json
{"expectedGeneration":6,"engineVersion":"v2.1.7","settings":{"images":{"sync":"registry.example.invalid/sync@sha256:<exact digest>","history":"registry.example.invalid/history@sha256:<exact digest>"},"quotaBytes":10737418240}}
```
Before calling, perform the existing independent root-only native
preparation on both enrolled hosts (the --prepare-history-image and
--prepare-sync-image steps above). If the command returns
account_initial_history_promotion_required, the checkpoint is committed
but the History host is not yet locally promoted. Perform the existing
local --promote-history-image operation for the returned checkpoint
generation, then repeat the exact original input. Never expose the
root-only promotion through the forced SSH command.

Replace the illustrative generation, version, image digests and quota
with the reviewed actual initial values. expectedGeneration is the
signed account generation **before** the initial checkpoint, not the
checkpoint generation. Re-run the exact input after a failed/lost ACK;
the command reuses already committed checkpoint/reservation/consumption,
checks the same immutable Secret materials and workload digest, never
creates a replacement pair. Success `account_initial_writers_prepared`
returns only the exact consumption digest and leaves both gates closed.

Install/enable the independent role-local renewal timers as described
above with that digest. Only once both original host renewal paths are
arranged, repeat the same JSON with `"confirmConsumptionDigest":"<returned digest>"`.
The command rechecks the signed consumption, pair, immutable runtime
materials and overlapping leases, releases the gates with the distinct
native releaser, and waits with a four-minute review deadline (individual bounded host calls may finish later) for both signed runtime
mount observations. `account_initial_writer_mounts_verified` proves
only the exact native tasks/mounts, not app readiness, public routing or
general live restart. If a valid role is still not running, inspect
the Pod phase, strict startup logs and time from the signed lease; a
wrong mount, identity or stale generation fails immediately. After
uncertain release, retry the same confirmation, never change digest,
manually patch gates or bypass the signed permit. The initial command
does not install the optional systemd units remotely, nor substitute a
local coordinator for independent host renewal.

The fast fixture exercises the complete stage ordering using actual
signed witness records, exact reserved/consumed retries, wrong digest,
changed runtime material and wrong generation. Native account E2E
exercises the same command from a consumed pair, then actual signed
mount observations and the private synthetic E2EE test. Neither is
a production two-provider test.

For `account_writer_requires_initial_permit` or `account_host_scope_required`, do not switch to a general coordinator token or the generic permit route. Check the original role-local mTLS fingerprint and exact consumed receipt; obtain only a new signed account-startup-permit.

Exact head 58432d3386921f58452b5c348569a94a323acb91, [CI 50488166426](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50488166426), final 9/10 PASS. Native image import, HTTP/SMTP recovery, native preparation/checkpoint, gated UID binding, CAS and permit assertions succeeded; gate release returned success but first subsequent live renewal failed with live_renewal_host_account_live_git_read_failed. Local Git reproduces failure (exit 128) with a container-only core.worktree path and missing intermediate host directory. The pinned read-only Git invocation now sets explicit --work-tree=. while retaining the role UID/GID, cleared capabilities/groups, no network protocol and closed commands. Added real native privilege-drop preflight, local regression, synthetic note UID ownership and bounded startup diagnostics; full native running mount proof/E2EE transfer/live account read must still pass on the new exact head. No routing activation or stage-2 gate accepted.

### Fresh native initial Sync runtime and closed Git reads (2026-12-19)

Exact previous head b424ab8bcef38cc1fab139ca4d17bfee7158dd44, [CI 50504680005](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50504680005): final 8/10 PASS including images, rootless-preview and all other jobs, safety job 155835473897 and native storage-controller-kind job 155835473909 failed the new closed Git-read regression/preflight, before native allocation. Git 2.56.1 canonicalizes inaccessible host ancestors for `--work-tree=.`; Git 2.47.3 instead requires explicit common-dir override in bare mode when core.worktree points at the absent container mount. The bounded read-only role process now uses `GIT_COMMON_DIR=.` and `--git-dir=. --bare` on the same pinned repository FD, with unchanged role UID/GID, capability/group drop, no network and closed command list. Real Git regression passed both versions for all allowed operations and bounds; actual native root-to-UID1000 test remains required.

Fresh native Sync preparation now creates the worker-owned mode 0700 `.gtmd-runtime` sibling on the existing data LV, not a new disk or replica. The protected root stays root-owned; the exact startup PodSpec binds the path, the host and strict in-Pod preflight check ownership/mount, and the existing status/metrics, temporary alternate index and local mail-cache writes use only that directory. Native enrollment precreates gtm-vault at the original empty dual main; the private worker now accepts only that exact genesis or existing legacy absent branch for initial encrypted vault creation, with a pinned parent CAS and non-force dual Git acknowledgment. A first partial ACK is retryable only for the exact valid ciphertext on the original dual genesis. The expanded native fixture checks real private scanners, actual private vault 404/create/exact retry/conflict/dual content, ciphertext-mail dual ACK and quota observation before true receiveencrypted sync. The synthetic vault envelope tests transport/replication, not actual client cryptography or public /api/vault. Larger disposable test sync LV preserves the existing 64 MiB free reserve; no product quota/cost change. Local: account-admission 14/14, writer-fencing 10/10, witness-api 9/9, git-mail-writer 3/3, sync-startup-record 9 PASS/1 skipped, compileall and shell syntax PASS. Native CI and public routing, live signed mutations, SMTP import cleanup and all release gates remain unverified/open. No new service, permanent replica or authorization widening.

For read-only diagnosis, run `stat` and `findmnt` in the exact role host mount namespace against the originally bound data LV and `.gtmd-runtime`; compare root ownership/mode, runtime UID:GID 1000:1000 and 0700, mount identity and the immutable Pod template. Use the existing role-local closed diagnostic/error codes, verify both native scanner observations and both signed runtime proofs independently. Do not chmod/chown the whole protected data root, disclose protected host ancestors, use root Git on writer-controlled content, create another data copy or edit an existing signed workload/reservation. A pre-existing incomplete development preparation without the new runtime directory is not automatically upgraded or regenerated; stop and protect that state for explicit authorized recovery. Never manually release a gate, change a consumed reservation or bypass the original role signatures; the test's native mounts and synthetic Git writes are disposable fixtures only. No ordinary live restart or replacement path is implied.

Exact prior HEAD 104f898f0ac0004c77a8b2fa1ddcf7f91730ecca [CI 50506222985](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50506222985) completed 9/10 PASS; safety now passed the previously failing Git 2.56/common-dir regression. Native storage-controller-kind job 155840277068 confirmed real UID/GID 1000 preflight, actual native PVs, HTTP/SMTP recovery, password change, both native preparations/checkpoint, exact admission reservation/Pod UIDs, three mounted devices, strict startup publication, consumption CAS and scoped host permits. After gate-release path, the Sync container terminated Error and History was Running; start command ultimately returned account_initial_start_runtime_timeout. Native runtime pair, public vault and real E2EE sync not confirmed. Closed previous diagnostics did not identify exact child failure. Reproduced a concrete startup bug: git init --bare --template= (the actual enrolled repository initializer) does not create top-level info/, yet the Sync entrypoint unconditionally wrote info/exclude. New native helper initializes only this local metadata after strict preflight, atomically replaces the exclude file without following a symlink, and leaves original refs/user files untouched. Local real Git regression verifies template-free directory, retry and refusal of symlink. Required Syncthing runs with the same no-restart/no-upgrade/no-port-probing options as native preparation; legacy start semantics preserved. Signed first-epoch restartPolicy Never now rejects the terminated original CRI task immediately, rather than renewing it or waiting for the runtime timeout. Closed phase-only startup/child-exit diagnostics and container exit code make remaining failures diagnosable without exposing secrets. Actual native exact-head CI still required.

Development 2026-12-19 — first running-pair append-only anchoring and authenticated ciphertext vault (exact-head native CI required). The existing coordinator mTLS anchor challenge now has the explicit account_live_append purpose, limited to the original consumed OPEN epoch 1, same signed account watermark/enrollment, plan, writer identities and physical running tasks. Both original hosts verify the current native mounts, startup record, permit and independently decrypted unchanged account, then run the existing full fsck/verify-pack/stable-ref scan as UID/GID 1000 in a private non-propagating read-only bind of the pinned repository FD; no writable root Git, group/capability exception, resident service or data copy. The temporary directory is removed with rmdir only, never recursive cleanup. Scans overlap the same short lease window. Signed proofs carry the exact consumption/startup digests, CRI runtime IDs and permits. Existing witness CAS verifies both signatures, full identical refs, protected config and all non-mutable refs unchanged, actual append-only evidence, and fresh current leases. It atomically binds accountLiveAnchor to the new signed generation; no-op clears only the exact challenge, retries cannot create another generation. Only main, gtm-mail and exactly the first vault creation may advance; new refs are restricted to exact existing signed retention reservations (see current development below), and no refs may be deleted. Later vault changes, generic anchor/permit bypass, replacement runtime, freeze, repair or provider handoff remain blocked; the original strict Pods use restartPolicy Never and fail closed. The bound same runtime may renew/read the original account after this signed advance. Ordinary reconfiguration or safe replacement/restart is not implemented. This short scan (at most 25 seconds each, 384 MiB per process) is a bounded initial-development path, not evidence that production-sized repositories meet the same SLA.

Git account mode now maps authenticated /api/vault GET and POST without SQLite. The user token, exact signed immutable account version/digest, verified email and active entitlement for creation are checked; the host obtains only the native Sync API key from the original independently decrypted, signed checkpoint and verifies the immutable credentials digest. A narrowly closed root-host action pins the exact running Sync task network namespace, checks the current permit and drops to UID/GID 1000 before the fixed private loopback vault HTTP POST; no external worker endpoint, generic proxy or user encryption key. The worker must replicate exact ciphertext; the coordinator then commits the existing full dual witness anchor and independently reads both exact anchored vault refs/contents before answering replicated=true. Identical retries return the same ciphertext; different ciphertext conflicts; stale, unanchored/divergent, unavailable or substituted state fails closed. The signed vault flag is immutable for this epoch. GET on the verified pre-writer account is 409 until running, 404 only on the exact anchored empty vault; no general tenant readiness, pairing, public sync routing or live account mutation conveyed. Native fixture includes real root-to-role private-read mount preflight, exact public vault retry/conflict/authorization and signed full anchor after genuine encrypted main/mail replication, same CRI IDs and permits; the envelope remains synthetic, not a client-key ceremony. Local fast account-admission 16/16, git-integrity 14/14, writer-fence 10/10, witness-api 9/9, recovery-witness 21/21, git-mail-writer 4/4, sync-startup-record 9 PASS/1 skipped, compileall and shell syntax verified. .NET compilation and native runs require exact-head CI. No permanent third copy, other service, paid resource, price or product requirement change. No acceptance gate claimed. All five remain open (50/50/50/25/25, 40%).

Exact prior head 21b0a71391c66b13a813205f96190aca3d3e7872 [CI 50510237703](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50510237703) completed **9/10 PASS**: all jobs except storage-controller-kind. Native job 155852699084 passed earlier native Kubernetes binding/admission fixtures, but the new early root-to-role private scan failed account_live_append_scan_failed, before account HTTP/native writer startup. This run did NOT confirm the prior strict Sync startup fix, actual running pair, public vault or E2EE sync. Local reproduction isolated the Linux namespace failure: after unshare, the inherited repository FD belongs to the parent mount namespace and bind from it is rejected with EINVAL. Opening the exact kernel-reported path component-by-component with O_NOFOLLOW inside the private clone and comparing device, inode, ownership and mode to the still-held original FD fixes the reproduced failure. Only the newly pinned directory FD is the kernel bind source; verify mount identity and nosuid,nodev,noexec/read-only flags, close both FDs, then run the existing scanner as UID/GID 1000 with groups/capabilities dropped. No traversal grant, root Git, recursive cleanup or data copy. Closed diagnostics distinguish native bind/remount/identity/IO and finite Git rejection codes, not raw stdout/stderr. Native CI must confirm this exact fix. Local nested user/mount namespace regression passed actual packed Git scan, exact retention create and repeat, and read-only re-scan with no leaked mount; only the one mapped UID was available locally, so actual root-to-1000 drop remains the native CI fixture's responsibility.

Development 2026-12-21 — first live pair logical retention: the trusted private coordinator now supports --confirm-live-retention, tied to the exact original consumed OPEN epoch, current generation/anchor, alias and hold ID. Reuses the existing witness reserve-retention signed ticket; only its exact reserved refs/gtmd/protected/retention-<holdId> at the existing signed main commit may be installed by both original root host actions after validating independently decrypted unchanged account, current permit, real CRI runtime and original mounts. Run only the closed create-only Git CAS as existing UID/GID 1000, on a private non-propagating writable bind of the pinned same repo, rejecting unsafe paths, symlinks, different/non-ancestor OID and symbolic ref. A repeat with identical root is idempotent; no overwrite, arbitrary Git ref creation or deletion. Original hosts sign installation receipts; a partial host ACK can resume the same retained ticket. A concurrent live review may refresh only the already reserved exact pending root ticket, never reserve another hold under its challenge. The subsequent ordinary live append challenge carries the bounded set of exact pending reserved ref/OIDs; full read-only dual scans and existing anchor CAS allow only these new refs and never removal or modification of protected refs. The same witness transaction invokes its existing record_anchor, starting the seven-day logical retention only after identical full signed manifests confirm the new root; lost ACK returns exact verified existing anchor and hold, canceled intention does not release a root; incident extension cannot shorten the hold. No public deletion/routing, purge authorization, independent physical retention, WORM claim, full selective quota enforcement or production readiness. No new service, permanent replica, paid resource or price change. Local: account-admission 18/18 (real signatures and watermarked CAS with partial install and lost-ACK fixture), git-integrity 15/15 (real packed Git and exact create/ref/symlink refusal), retention-protection 8/8, writer-fence 10/10, recovery-witness 21/21, witness-api 9/9, compileall PASS. Native early mount regression and full actual post-sync dual retention test are included but must pass exact-head CI. All five stage-2 gates remain open (50/50/50/25/25, 40%).

Exact head 853591a96f96ffe1b631e44b31ca9fc6081f9186 [CI 50898972393](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50898972393) completed **9/10 PASS**; native job 157114221394 failed at `native integrity scanner has no successful scan`. Actual UID/GID 1000 private RO full fsck + exact writable retention root CAS preflight, real HTTP/SMTP recovery and password rotation, native preparations/checkpoint, exact gated Pod UIDs, startup publication, atomic consumption and scoped permits, actual scheduler release, original running CRI task data/trust mount proof, strict startup and History HTTPS initialization all passed. Both Pods Running. Not yet reached: successful periodic scanner observation, actual native public vault, private real receiveencrypted sync, live append CAS and paired native hold. The next integrated batch probes each role's metrics from its own exact kind node network namespace, checks positive success timestamp AND info health, preserves isolation and emits closed per-role metrics/scan diagnostics. The earlier metrics timeout's precise cause is not yet proven; no disabled scanner, shortened assertion or opened metrics port. Exact-head new native CI required.

### Diagnostic procedure — current original running pair only

Use the trusted private account coordinator's existing fixed inventory/mTLS
arguments and `--anchor-live-append` with stdin JSON containing exactly
`consumptionDigest`, `expectedGeneration`, `expectedAnchorDigest`
obtained from independently verified current witness status. Keep both
original, separately renewed permits and never manually release a gate,
alter a Pod or change a ref. Both physical role scans must sign the same
full manifest. A response `account_live_anchor_verified` is read back
from witness; `account_live_anchor_already_advanced` is only an exact
one-generation retry with the previous anchor digest, not a permission to
activate routing. Examine the actual signed anchor/ref map before proceeding.
No-op challenge review must not create generations.

For `account_live_append_scan_timeout`, check original role lease lifetime,
Git object/pack counts and independent scan durations. Never extend leases
locally, disable fsck, delete objects or grant root Git access to get green.
For `account_live_append_scan_mount_leaked` inspect the role-local mount
namespace, device and mount ID; do not recursively delete any such path.
For `account_vault_ref_changed`, `account_vault_replicas_disagree` or
`account_vault_ack_uncertain`, keep routing blocked, compare the signed
anchor and both exact native refs, then retry only the same opaque
ciphertext through the authenticated API. A partial Git write is not a
successful public vault response. If the task/permit/anchor no longer
matches, stop and use the separately authorized frozen recovery procedure;
do not replace one of the initial Pods or change the signed plan.

For the exact original running pair, use the same fixed coordinator arguments
and `--confirm-live-retention`, stdin only: `consumptionDigest`,
`expectedGeneration`, `expectedAnchorDigest`, `holdId` (32 lower-case hex).
Use the same hold ID and expected anchor on lost ACK. A response
`account_retention_dual_anchored` confirms only the logical seven-day root
from the signed dual anchor; `purgeAllowed=false` remains mandatory.
Check both exact Git refs against the signed anchor; do not make manual
refs, remove holds, run root Git or approve purge. On closed
`account_live_append_scan_failed_live_bind_*` diagnostics, compare the
root-pinned role repository and exact cloned namespace inode/device; the
foreign FD itself cannot serve as bind source after unshare. The code
rejects changed paths rather than following a replacement or loosening mount
permissions. On partial dual root installation retry the same signed hold;
never delete either root to regain health. No live cutover implied.


### Signed-generation logical history accounting (Development only)

Install the root-owned, non-writable `server/sync/logical_history.py` next to the existing host code tree (sibling `sync/` of `integrity/`) on each original role host. The private host action loads that trusted source, not a tenant copy. No new daemon or disk. Use a verified authenticated account and GET `/api/storage/logical-history`. Compare generation and asOfUnix to the signed current anchor; the reported bytes cover the exact signed main/protected roots, excluding mail, vault and config. Do not equate this snapshot with unanchored writes. `admissionEnforced=false` is intentional.

409 means pre-writer/not ready; 503 includes failed identity, permit, changed anchor, divergent roots, expired scan or mismatching independent result. For `account_history_accounting_not_current`, `account_history_accounting_invalid_measurement`, `account_history_accounting_replicas_disagree` or `account_live_append_scan_failed_logical_history_measure_failed`, inspect both original host runtime/lease proofs, current anchor generation and root map; inspect closed Git or host mount diagnostics using existing runbook. Do not force a ref, run root Git on tenant data, remove a hold, relax timeout/resource constraints blindly or report zero/current usage when a scan fails. Local endpoint rate is 3/min per direct peer per API process; this is Development only, not a distributed production abuse limit. No quota admission or purge is granted by a successful read.
