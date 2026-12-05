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
- [x] Sejf i niezależny klucz recovery: eksport, weryfikacja i odzyskanie
  w czystym profilu. Brak kluczy użytkownika na backendzie.
- [x] Konto i podstawowy przepływ subskrypcji testowej; brak live charges
  (prawdziwy API, syntetyczny transport Stripe, CI 47500189876 .NET PASS).
- [x] Powtarzalny end-to-end smoke plus instrukcja dla właściciela,
  lista ograniczeń, wyniki CI i samodzielna diagnoza (instrukcja, nie dowód
  samodzielnego odbioru przez właściciela).

Dowód: head 0e517f5cea46644e965712c8afa55fa55496fc4f,
[CI 47364263756](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47364263756)
7/7 PASS, w tym rzeczywisty OwnerPreviewSmoke na kind: trial bez płatności,
rejestracja/login/provisioning, niezależny kod/sejf w obu Git, dwie wersje
Markdown w obu Git, archiwizacja zadania, native decrypt w czystym profilu,
dokładne wersje i nienaruszone źródło. SMTP STARTTLS dual Git PASS.
Nie jest to test GUI ani niezależnych chmur. Następny commit dodaje realny
X11/Avalonia smoke z rzeczywistym API i natywnym sync (routed Click, normalne
pola ścieżek zamiast testu systemowego dialogu), osobne uruchomienia Linux
x64/ARM64 i test weryfikacji bundlera. CI 47499296413: błąd kompilacji
GetTextAsync w GUI smoke (Avalonia 12); poprawiono na TryGetTextAsync.
CI 47499438842 (15c0a50e): .NET, oba bundle + okno x64/ARM64 i pozostałe
zadania poza images PASS; pełny GUI test jeszcze w toku przy ostatnim
odczycie. Następny commit dodaje osobne real rootless-preview CI:
`./dev.sh preview` + prawdziwe okno + rzeczywisty scenariusz GUI na tym
samym backendzie. Ujednolicono tagi obrazów i import archiwum Podman,
zabezpieczono PID port-forward. CI 47499960855 rootless wykrył błąd
HostInfo.CgroupVersion w Podman 4.9; poprawiono odczyt JSON. Dodano
test checkout/portal/signed webhook/cancel przez prawdziwy API i sztuczny
transport Stripe (bez sieci), blokadę płatności także w API preview.
CI 47500189876: 91/91 .NET PASS z testem billing; rootless przeszedł
preflight i utworzył klaster, ale Podman build pełnego obrazu z wasm-tools
przekroczył nofile. Preview używa teraz target api-runtime bez browser build;
pełny obraz nadal dostępny. Nowe CI oczekuje. Odbiór na sprzęcie właściciela nadal
wymaga jego środowiska.
Pełny Stripe sandbox, PDF/keystore, mail keys, rotacja, rollback i produkcyjne
gwarancje pozostają w zakresie etapów 2/3, nie są ukończone.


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
