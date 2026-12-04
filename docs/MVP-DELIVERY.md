# Trzy etapy ukończenia GTMD

Decyzja właściciela 2026-12-04. Autorytatywne wymagania: [MVP-SPECIFICATION.md](MVP-SPECIFICATION.md).
Nie zmieniamy wymagań, bezpieczeństwa, cen, provider-agnostic ani kryteriów
samodzielnej obsługi. Celem jest jeden duży PR na etap; kontynuacja sesji
nie oznacza nowego PR. Testy i dokumentacja są częścią każdego etapu.
Nie oznaczaj checkboxa jako ukończony bez konkretnego dowodu.

## Etap 1 — produkt do testów właściciela (aktywny)

Lokalne środowisko rootless Podman/kind i desktop, dane testowe. Żadnych
płatnych zasobów ani prawdziwych danych. To nadal engineering preview.

- [ ] Jedno udokumentowane uruchomienie lokalnego backendu i klienta, z
  diagnostyką i bez zmian w innych klastrach; przetestować Linux x64/ARM64
  tam, gdzie sprzęt jest dostępny.
- [ ] Rejestracja i logowanie w UI, provisioning, status, parowanie i
  synchronizacja E2EE; rzeczywisty test od utworzenia pliku do obu Git.
- [ ] Przeglądanie/edycja Markdown, podstawowe automatyzacje, historia i
  lokalne odtworzenie wersji bez nadpisywania źródeł.
- [ ] Sejf i niezależny klucz recovery: eksport, weryfikacja i odzyskanie
  w czystym profilu. Brak kluczy użytkownika na backendzie.
- [ ] Konto i podstawowy przepływ subskrypcji testowej; brak live charges.
- [ ] Powtarzalny end-to-end smoke plus instrukcja dla właściciela,
  lista ograniczeń, wyniki CI i samodzielna diagnoza.

Pierwszy commit (98c6654f), CI 47345469770 7/7: launcher, pin kontekstu i test.
Kolejny commit: osobny profil native/klucze dla UUID konta, jawne generowanie,
eksport i ponowne wprowadzenie/import klucza przed pairing, bez nadpisania.
Test czystego profilu i odmowy zastąpienia klucza oczekuje CI. Kolejny commit
dodaje rzeczywisty OwnerPreviewSmoke na disposable kind z kodem AccountApi,
LocalSyncthingEngine i MarkdownWorkspace, dwiema wersjami w obu Git,
odczytem history API, importem klucza do czystego profilu i dokładnym
odzyskaniem obu wersji. CI oczekuje; nie jest to test interfejsu Avalonia
ani pełnego sejfu/PDF. Kolejny commit: osobne zakładki Konto/Sync/Notatki/
Historia/Poczta, automatyczne otwarcie notatek po pairing, jawne tworzenie
pliku i odmowa nadpisania pliku zmienionego od otwarcia, bez rekurencji
przez symlinki, zamykanie natywnego procesu przy zamknięciu okna.
Tryb dev.sh preview sam uruchamia i zatrzymuje lokalny port-forward per
konto w kind-gtm, bez ręcznego expose-sync; OwnerPreviewSmoke używa tej samej
ścieżki. W następnym commicie istniejący prywatny writer Git obsługuje create-once
gtm-vault/vault.enc (tylko Development, oba Git, retry identycznych bajtów,
blokada legacy historii i konfliktu). Kryptografia klienta i onboarding: niezależny kod, HKDF/AES-GCM, potwierdzenie
przez rzeczywisty unwrap i dual Git. Kompilacja .NET i testy na head 4ce3c0f1
(run 47363544391) PASS; images/E2E w toku podczas odczytu. Kolejny commit
zamyka ścieżkę UI preview: gotowy tenant i sejf, jeden folder, ponowne
parowanie zachowuje konfigurację, lokalne płatności wyłączone, test triala
i automatycznej archiwizacji, instrukcja [OWNER-PREVIEW.md](OWNER-PREVIEW.md).
Najnowsze CI i ręczny odbiór nadal wymagane. Nie zamykać etapu.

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
