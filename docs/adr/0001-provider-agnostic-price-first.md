# ADR-0001 — Provider-agnostic i price-first

**Status:** zaakceptowana przez właściciela projektu  
**Decyzja:** 2026-11-29; utrwalenie w ADR: 2026-11-30  
**Zakres:** architektura GettingThingsMarkdown, infrastruktura MVP i dalszy rozwój.

> Nie budujemy produktu wokół konkretnego dostawcy. To dostawcy mają konkurować o nas ceną.

## Kontekst i decyzja

GTMD ma pozostać niezależny od dostawców infrastruktury. Wybieramy dwóch faktycznie niezależnych dostawców spełniających obowiązkowe kryteria produktu według najniższego całkowitego kosztu. Możliwość przeprowadzki do tańszej chmury jest wymaganiem architektonicznym, nie jednorazową optymalizacją.

- Jeśli dostawca oferuje lepszą ochronę przy takim samym lub niższym całkowitym koszcie, preferujemy go.
- Jeśli dostawca ma te same ograniczenia bezpieczeństwa, lecz jest tańszy i spełnia wymagania obowiązkowe, wybieramy tańszego.
- RAID, dodatkowe backupy, snapshoty, fizyczny WORM odporny na pełnego administratora infrastruktury oraz techniczne uniemożliwienie dostępu takiego administratora do ciphertextu są opcjonalne na MVP. Korzystamy z nich, jeśli nie zwiększają efektywnego kosztu. RAID w cenie serwera nie oznacza bezpłatnej utraty użytecznej pojemności.
- Nie ma z góry wybranej pary dostawców. Oferty w [modelu kosztowym](../pricing.md) są kandydatami, nie decyzją zakupową. Porównujemy koszt użytecznej pojemności, CPU/RAM, transfer, opłaty instalacyjne, rezerwę, odtworzenie, koszty migracji, dostępność sprzętu i zmierzoną wydajność. Nie kupujemy zasobów bez osobnej zgody.
- Domyślnym wariantem do porównań są niezależne pule per dysk, nie RAID0 obejmujący cały serwer.

## Niezmienniki obowiązkowe

- Dwie pełne kopie Git w dwóch niezależnych domenach dostawców, dokładnie dwa stałe kontenery danych per tenant; Git jako źródło prawdy.
- E2EE: brak dostępu administratora aplikacji lub dostawcy do jawnej treści i prywatnych kluczy użytkownika. Opcjonalność ochrony przed pełnym root/provider dotyczy ciphertextu i infrastruktury, nie rezygnacji z E2EE.
- Siedmiodniowa logiczna retencja, ochrona przed ransomware, reautoryzacja, anulowanie i możliwość wydłużenia hold, integralność danych oraz bezpieczny purge w obu replikach. Nie obiecujemy fizycznej nieusuwalności przy przejęciu obu domen.
- Współdzielony witness przechowuje tylko metadane koordynacji, nie trzecią kopię danych użytkownika. Żadnych obowiązkowych S3/LFS, dodatkowych baz lub stale działających usług bez rzeczywistej konieczności i uzasadnienia.
- Automatyczna samonaprawa i failover pozostają wymaganiami. Tańszy dostawca nie może uzasadniać osłabienia tych niezmienników.

## Konsekwencje implementacyjne

Używamy standardowych mechanizmów Linux, Kubernetes, Terraform/OpenTofu, Git, Syncthing i HTTPS/mTLS oraz przenośnej szyfrowanej konfiguracji. Kod zależny od vendora ograniczamy do provisioningu, sieci, fizycznego storage, fencing i obsługi sprzętu. Nie uzależniamy danych ani tożsamości klienta od własnościowych formatów i usług. Sekrety infrastrukturalne muszą mieć niezależną, sprawdzoną ścieżkę odtworzenia; nie udostępnia ona kluczy użytkowników. Nie tworzymy niepotrzebnego frameworka abstrakcji.

Zmiana dostawcy jest docelowo zwykłą operacją eksploatacyjną, bez zmian w kodzie produktu lub konfiguracji użytkownika. Przenosimy jedną rolę naraz, zachowując tenant UUID, publiczne endpointy, tożsamość Syncthing, wszystkie refy, historię, retencję, konfigurację i billing. Wspólny protokół naprawy, staging, witness i fencing obsługuje awarię dysku, utratę chmury i planową wymianę dostawcy. Dopuszczalny jest tymczasowy izolowany staging, nie trzecia stała aktywna kopia.

Przed przełączeniem uzgadniamy ostatnie zapisy, weryfikujemy pełny stan ról, tożsamość wolumenów, podpisany anchor, retencję, odcięcie starych writerów i poprawność routingu. Stary dostawca nie jest zwalniany wyłącznie na podstawie udanej kopii. Produkcyjna gotowość wymaga testów, nie samego zapisu ADR ani zielonego CI.

## Trwałość decyzji

To obowiązująca decyzja właściciela, niezależna od sesji czatu. Szczegóły techniczne i aktualny stan implementacji znajdują się w [MVP-SPECIFICATION.md](../MVP-SPECIFICATION.md) (§3, §15–18), [mvp-acceptance.md](../mvp-acceptance.md) oraz [pricing.md](../pricing.md).

Każda przyszła istotna decyzja architektoniczna właściciela musi zostać zapisana w repozytorium wraz z uzasadnieniem i konsekwencjami, najpóźniej w tym samym PR. Aktualizuj specyfikację i powiązane dokumenty; zmiana niniejszej decyzji wymaga wyraźnej zgody właściciela oraz nowego lub aktualizowanego ADR z oznaczeniem zastępowanej decyzji. Nie traktuj pamięci czatu jako źródła prawdy.
