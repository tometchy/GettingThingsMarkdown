# GTMD — instrukcja testów właściciela (etap 1)

**Engineering preview, wyłącznie dane syntetyczne.** Testuje lokalny produkt,
nie produkcję ani niezależność dwóch chmur. Nie używaj prawdziwych dokumentów
i nie przekazuj nikomu kodu odzyskiwania. Automatyczne kryteria etapu 1 przeszły na [CI 47500509636](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47500509636) (10/10, .NET 91/91). Odbiór na Twoim sprzęcie nadal wymaga wykonania poniższego scenariusza.

## Uruchomienie

Na Linuksie potrzebne: .NET 10 SDK, Podman rootless z cgroups v2, kind,
kubectl, curl, jq, openssl, tar, sha256sum, biblioteki Avalonia. Git i dostęp
do GitHub do pobrania kodu/zweryfikowanego silnika. Na ARM64 dostępność
obrazów i działanie GUI wymagają osobnego sprawdzenia. Żadnych płatnych
zasobów. Po scaleniu PR #63 sklonuj main do nowego katalogu (przed scaleniem użyj `--branch mvp/stage-1-owner-preview`):

```bash
git clone https://github.com/tometchy/GettingThingsMarkdown.git GTMD-preview
cd GTMD-preview
./dev.sh setup
./dev.sh preview
```

Skrypt używa wyłącznie kontekstu kind-gtm, buduje trzy obrazy, ładuje
je do kind przez standardowe archiwa Podmana i uruchamia klienta z
wbudowanym Syncthing. Preview buduje lekki target api-runtime bez
niepotrzebnego WebAssembly; `./dev.sh up` bez opcji nadal buduje pełny
obraz z aplikacją WWW (wymaga wyższego limitu nofile i więcej zasobów). Jeżeli kind zgłasza brak delegacji cgroup w sesji
systemd, uruchom z terminala użytkownika (bez sudo):

```bash
systemd-run --scope --user -p Delegate=yes ./dev.sh preview
```

Zobacz [wymagania rootless kind](https://kind.sigs.k8s.io/docs/user/rootless/).
Test CI rootless-preview uruchamia ten sam launcher i scenariusz GUI na
ephemeral runnerze Ubuntu x64; CI 47500509636 PASS. Nie podłączaj istniejących folderów ani
istniejącego klastra kind-gtm z danymi, których nie możesz stracić.
Jeśli masz stary lokalny tenant bez sejfu, użyj nowego konta i folderu.

## Scenariusz odbioru

1. Konto: rejestracja nowego konta testowego, np. z domeną example.invalid,
   hasło min. 12 znaków. Odśwież stan; w Development trial 100 lat,
   brak opłat. Wylogowanie poprzez zamknięcie i ponowne uruchomienie.
2. Synchronizacja: odśwież stan serwera do Ready. Utwórz i wybierz nowy
   pusty katalog poza repozytorium i profilem aplikacji.
3. Sejf: zaznacz świadome utworzenie nowych danych. Wygeneruj kod.
   Skopiuj go do niezależnego menedżera haseł lub przepisz na papier;
   nie zapisuj go w synchronizowanym folderze. Wklej z kopii i potwierdź.
   Zapis obu Git musi być potwierdzony. Kod jest niezależny od hasła logowania.
   Po potwierdzeniu nie można ponownie wyświetlić kodu. Utrata kodu i wszystkich
   urządzeń może oznaczać utratę danych. Kod z ciphertextem pozwala je odszyfrować;
   sam kod nie umożliwia logowania. Nie używaj schowka na współdzielonym urządzeniu.
4. Połącz folder. W Notatkach wybierz Nowa notatka, wpisz ToDo/test.md,
   treść Markdown, Zapisz. Podgląd, otwarcie i ponowna edycja mają działać.
   W Historii odśwież wersje po synchronizacji i automatycznym commicie Git;
   następnie zmień treść i odczekaj na drugi commit. Lokalny idle nie jest
   dowodem zapisu w obu Git.
5. Historia: wybierz starszy commit i odzyskaj do oddzielnego katalogu,
   poza folderem synchronizowanym. Porównaj treść, oryginał niezmieniony.
6. Automatyzacja: w ToDo/finished.md zapisz frontmatter
   `---`, `status: done`, `---` (każde w osobnym wierszu) i treść.
   Plik powinien znaleźć się w Archive/finished.md. Odśwież listę.
7. Zamknij aplikację. W nowym uruchomieniu zaloguj się tym samym kontem,
   odblokuj sejf z niezależnej kopii i wybierz ten sam folder. Nie generuj
   nowego kodu. Ręczny test czystego urządzenia wykonaj w oddzielnym
   użytkowniku systemu lub VM bez kopiowania starego profilu; ten sam
   testowy backend musi być dostępny z jawnie skonfigurowanej sieci.
   Nie kasuj oryginalnego profilu, aby symulować utratę.
   Automatyczny OwnerPreviewSmoke sprawdza odzyskiwanie w osobnym profilu
   na tej samej maszynie z rzeczywistym API i Syncthing. CI 47364263756
   (head 0e517f5c) 7/7, w tym ten scenariusz PASS. Nowy test GUI używa
   rzeczywistych kontrolek i X11/Xvfb, bez automatyzacji dialogu systemowego;
   CI 47500509636 potwierdził ten test GUI również na rzeczywistym rootless
   Podman/kind oraz bundle/window startup na Linux x64/ARM64.
8. Konto: sprawdź plan i trial, brak płatności. Stripe sandbox i pełna
   obsługa płatności pozostają częścią kolejnego etapu. Lokalny API
   blokuje checkout/portal niezależnie od konfiguracji Stripe. Test .NET
   BillingFlowTests sprawdza checkout, podpisany webhook, portal i
   anulowanie z syntetycznym transportem Stripe bez połączeń sieciowych.

## Diagnoza bez AI

```bash
./dev.sh status
./dev.sh logs
curl -fsS http://127.0.0.1:5080/readyz
./dev.sh test
```

- API niegotowe: .gtm/port-forward.log, stan poda controlplane i PVC.
- Tenant nie Ready: status i logi controlplane; nie twórz ponownie konta
  bez sprawdzenia, czy pierwsza rejestracja się udała.
- Sejf 409: istniejący sejf lub historia; nie zastępuj klucza, użyj
  dotychczasowego kodu. 503: brak potwierdzenia kopii Git; nie paruj,
  sprawdź stan obu podów. Jeżeli kopia była zapisana częściowo, ponów
  z tym samym kodem, nie generuj nowego.
- Brak synchronizacji: sprawdź status, ponów pairing na tej samej
  ścieżce. Nie zmieniaj ścieżki istniejącego folderu. Lokalny port-forward
  jest tworzony automatycznie.
- Zapis notatki odrzucony: treść zmieniła się od otwarcia. Otwórz ponownie
  lub zapisz własną wersję pod nową nazwą.
- Nie udostępniaj logów z sekretami, kodem, JWT lub prywatnymi ścieżkami.
  `./dev.sh down` wyłącza port-forward API, nie kasuje danych.
  Nie używaj destroy do normalnego zakończenia testów.

## Czego ten preview nie gwarantuje

Brak ręcznego odbioru na sprzęcie właściciela, pełnego E2E ARM64 i innych platform,
produkcyjnego failover i fencing, twardych quota, fizycznego purge, pełnego
sejfu mail/generacje/rotacja/anti-rollback, PDF i keystore systemowych,
kompletnego UI i gotowości do płatności. Dane testowe w dwóch podach kind
nie są dwiema niezależnymi chmurami. History restore ma ograniczenia
liczby obiektów i rozmiaru. Nie usuwaj istniejących danych, aby testować recovery.
