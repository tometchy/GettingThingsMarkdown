# Roboczy cennik i ekonomia pełnego Git — 2026-11-26

Obowiązujące wymagania: [MVP-SPECIFICATION.md](MVP-SPECIFICATION.md). Branding oddzielnie: [plan-branding.md](plan-branding.md). Starsze analizy LFS/S3 i rezerwacji 5× nie są obowiązującą architekturą; ich modele należy zastąpić lub zaktualizować.

| ID | Logiczny limit historii | USD/mies. (roboczo) | USD/rok (roboczo) | Maks. dane A+B (przed narzutem) |
|---|---:|---:|---:|---:|
| basic | 10 GiB | 1.99 | 17.88 | 30 GiB |
| plus | 75 GiB | 5.99 | 59.88 | 225 GiB |
| pro | 500 GiB | 24.99 | 239.88 | 1500 GiB |
| max | 2048 GiB | ~99 (99 / 99.99) | TBD | 6144 GiB |

Miesięczny trial po weryfikacji e-maila, przedłużanie admina, developer-only 100 lat. Stripe i zgodne z politykami platform mobilne zakupy/zarządzanie z każdej aplikacji. Techniczne ID stabilne, katalog 4 planów i 8 okresów/cen docelowo; brak istniejących użytkowników, nie potrzebujemy migracji. Cena max niezatwierdzona; roczny rabat nie może niszczyć marży. Nie twórz płatnych Price IDs przed decyzją. Ceny podstawowe także nie są dowodem rentowności.

## Model kosztów i kryterium maksymalnego wykorzystania

Q to logiczna ilość danych historii (unikalne wersje użytkownika), W to rozmiar working tree, zwykle <= Q z zastrzeżeniem formatu i deduplikacji. Do szacowania konserwatywnie przyjmij W=Q, oba Git=Q, bez korzyści kompresji. Koszt A=(Q+W)*cA/uA, koszt B=Q*cB/uB, gdzie c to koszt jednostki użytecznej pojemności po RAID, u to bezpieczne wykorzystanie puli. Do tego osobno infrastruktura poza storage, transfer i replikacja, retencja/snapshoty, operacje tymczasowe, standby/rebuild, monitoring, podatek/VAT (odróżnij przychód netto), opłaty procesora lub sklepu, support. Nie licz dwukrotnie CPU/RAM jeśli zawarte w cenie storage node. Weryfikuj narzuty Git i ciphertext, maile, vault oraz konfigurację, które nie są rozliczane użytkownikowi. Oblicz scenariusze różnych poziomów zapełnienia planu i puli, ale obowiązkowo 100% max i pełne wykorzystanie pozostałych planów. Nie zakładaj oszczędności z nieużywania produktu przez max.

Przykład 2 TiB: A=4 TiB, B=2 TiB, razem 6 TiB. Przy 75% wykorzystaniu puli potrzeba 8 TiB kupionej użytecznej pojemności (5.33 A + 2.67 B), przed dodatkowym narzutem, retencją i zapasem odbudowy. Współdzielone dyski są skalowane w górę i w dół; brak per-tenant pełnej rezerwacji. Jeśli używamy RAID mirroring, koszt pojemności użytecznej może być ok. 2× wyższy od raw.

Przykładowe publiczne ceny (26 XI 2026, do potwierdzenia u dostawcy przed zakupem):
- Hetzner SX65-3 4×22 TB HDD, ~292.30 EUR/mies. bez IPv4, wg cennika aktualizacji z czerwca 2026: https://docs.hetzner.com/general/infrastructure-and-availability/price-adjustment/ ; parametry https://docs.hetzner.com/robot/dedicated-server/server-lines/sx-server/ .
- OVH ADVANCE-STOR 2×24 TB SAS, 384.99 EUR/mies., publiczna aktualizacja sierpień 2026: https://blog.ovhcloud.com/en/posts/dedicated-servers-pricing-update-h2-2026/ .
- To odpowiednio ~80.0 TiB i ~43.7 TiB surowej pojemności. Ilustracyjnie A na Hetzner i B na OVH, przy 75% wykorzystaniu i bez lokalnego RAID, sam proporcjonalny koszt obu node'ów dla pełnego max wynosi około 43 EUR/mies. Przy mirroringu obu lokalnych pul ok. 86 EUR/mies., przed kosztami dodatkowymi. Nie jest to zalecenie wyłączenia RAID ani finalny model: koszt zależy od konfiguracji, dostępności, retencji, obciążenia i wielkości floty, nie wolno utożsamiać raw z usable. Nie mieszaj EUR z USD bez aktualnego kursu. Dodatkowe wymagania niezależnej retencji i failover mogą istotnie zwiększyć koszt. Zarządzane SSD block storage w przeliczeniu na TB jest zwykle znacznie droższe i nie należy zakładać, że pozwoli uzyskać cenę ~99 USD.

Marża kontrybucyjna = (przychód netto po VAT - wszystkie koszty zmienne i przypisany koszt infrastruktury)/przychód netto. Przykład wyłącznie scenariuszowy USD: dla 99 USD przychodu netto przed kosztami, przy pełnym miesięcznym koszcie 50/70/90 USD marża odpowiednio ~49.5%/29.3%/9.1%. Cena przy wymaganej marży m = pełny koszt/(1-m). Przy 40% marży i 99 USD netto wszystkie koszty muszą się zmieścić w 59.40 USD; 40% to ilustracyjny próg, nie zatwierdzona marża. Weryfikuj roczne rabaty, billing przez store i podatek. Wymóg: max dodatni przy 100% wykorzystaniu i wyraźnie wyższa marża procentowa niż basic i plus przy porównywalnych założeniach, bez subsydiowania. Jeżeli nie da się tego spełnić za ~99 USD, przedstaw alternatywę do decyzji: wyższa cena, mniejszy limit albo inna bezpieczna infrastruktura, bez osłabiania gwarancji.

## Warunki uruchomienia komercyjnego
Zaktualizuj i zweryfikuj model kosztów w skryptach, realne cenniki obu dostawców, wydajność storage i procesów przy dużej liczbie klientów, retencję, replikację, failover, opłaty, podatki, cenę roczną i rentowność wszystkich planów. Ustal dopuszczalne limity zasobów/transferu w sposób jawny, nie obiecuj nierealnych parametrów. Stripe test mode; nie publikuj stawek ani nie uruchamiaj płatnych zasobów bez zgody. Zachowaj wszystkie kryteria bezpieczeństwa i akceptacji MVP z głównej specyfikacji.

## Obliczenia wykonywalne
`python3 scripts/full_git_cost_model.py` modeluje cztery plany, 25/50/75/100% wykorzystania, miesięczne i roczne rozliczenie, jawne narzuty na retencję i odbudowę, VAT, płatności, support, transfer/compute i wspólne usługi. `--payment-fraction 0.30` pozwala zbadać scenariusz sklepu, `--max-year-usd` podać hipotetyczną roczną cenę. Bez tej ceny roczny gate zwraca false. Parametry są scenariuszowe, nie stanowią oferty ani zweryfikowanego kosztu; wymagany margines przewagi max domyślnie 5 pp jest ilustracyjny. Model proporcjonalny nie uwzględnia zaokrąglenia liczby węzłów, minimalnej floty, realnego rozkładu klientów, całkowitej odbudowy w ocalałej chmurze ani pomiarów IOPS. Nie jest dowodem rentowności. Następnie należy uzupełnić model floty oraz zweryfikować koszty retencji i failover.


## Historyczny wariant RAID6 — scenariusz porównawczy (2026-11-26; nie bazowy MVP)

Nie zmienia zatwierdzonych wymagań, planów ani cen. Zachowujemy dwa pełne Git, working tree A, limit historyczny, E2EE, dwie niezależne chmury, dwa kontenery danych na tenant, obowiązkową retencję logiczną MVP (§15), quorum i automatyczny failover. W historycznym scenariuszu zamiast kosztownego lokalnego mirroringu rozważaliśmy wielodyskowe RAID6 z osobnym systemowym SSD, monitoringiem SMART, scrub, testami awarii i odbudowy. RAID6 nie jest ochroną przed administratorem.

Oferty publiczne, nie zamówienia:
- A Worldstream Dell T640: 18×12 TB HDD, 2×960 GB NVMe, 128 GB RAM, 499 EUR/mies. od, 1 Gb/s i 100 TB transferu. https://www.worldstream.com/en/dedicated-servers/storage . RAID6: 192 TB dziesiętne = 174.62 TiB teoretycznie użyteczne, 2.86 EUR/TiB/mies.
- B Scaleway Store-2-L-144TB: 12×12 TB HDD, 64 GB RAM, 299.99 EUR/mies. netto, opłata instalacyjna równoważna jednemu miesiącowi. https://www.scaleway.com/en/dedibox/store/ . RAID6: 120 TB dziesiętne = 109.14 TiB, 2.75 EUR/TiB/mies.
- Należy zweryfikować niezależność fizyczną, RAID/CPU/RAM/IOPS, OS storage, dostępność SKU, transfer, publiczne IP, wymianę dysków, koszt instalacji, warunki dostawy i faktyczną pojemność po formatowaniu. Nie zakładamy kompresji ciphertextu.

Scenariusz obliczeniowy: cA=499/(192*10^12/2^40), cB=299.99/(120*10^12/2^40), Q w TiB. Koszt storage = (2*cA+cB)*Q*1.15*1.25/0.75. Narzut techniczny 15%, bufor odbudowy 25% — hipotezy, nie wyniki pomiarów. Pozostałe koszty per tenant (w tym 0.25 EUR opłaty stałej Stripe, alokacja wspólnych usług, wsparcie, transfer/compute) odpowiednio 0.80/1.40/2.50/4.00 EUR; to cele kosztowe, nie zweryfikowane wydatki. Opłata zmienna 2.5% kwoty brutto jako ilustracja processing + billing; VAT 23%, kurs scenariuszowy 0.91 EUR/USD. Rocznie opłata stała rozłożona na 12 miesięcy. Nie stosować tych wartości jako gotowych warunków komercyjnych.

| Plan | USD/mies. | USD/rok (hipoteza) | Miesięczny koszt storage przy 100% | Łączny koszt/mies. (przed niezależną retencją) | Marża miesięczna | Marża roczna |
|---|---:|---:|---:|---:|---:|---:|
| basic | 1.99 | 17.88 | 0.16 EUR | 1.00 EUR | 31.8% | 30.8% |
| plus | 5.99 | 59.88 | 1.19 EUR | 2.72 EUR | 38.5% | 33.0% |
| pro | 24.99 | 239.88 | 7.92 EUR | 10.99 EUR | 40.6% | 28.0% |
| max | 99 | 1099 | 32.44 EUR | 38.70 EUR | 47.2% | 43.5% |

Przy 99 USD max i 40% marży pozostaje ok. 5.25 EUR/mies. na dodatkowy koszt retencji i pozostałe nieujęte wydatki; przy rocznej cenie 1099 USD ok. 2.35 EUR/mies. Warunek wyższej marży max o 5 pp od basic/plus dodatkowo ogranicza budżet. To nie jest dowód rentowności, zwłaszcza przy małej liczbie klientów, opłatach store, kosztach zakupu klientów i pracy właściciela. Flota startowa dwóch wskazanych maszyn to min. 798.99 EUR/mies. przed dodatkami oraz opłatą instalacyjną. Model proporcjonalny wymaga dalszego modelu integer fleet i realnego load testu (dwa pody per tenant, pamięć, I/O).

Awaria całej chmury: wariant 25% rezerwy nie gwarantuje pełnej odbudowy natychmiast. Wymaga gwarantowanej umową dostępności dodatkowych serwerów w ocalałym providerze, automatycznego provisioningu, testów RTO/RPO, kosztu i warunków awarii. Do odzyskania bezpiecznej redundancji wstrzymaj operacje wymagające dwóch niezależnych kopii. Jeżeli konieczna jest całkowicie opłacona rezerwa w obu chmurach, storage = 3*Q*(cA+cB)*1.15/0.75: dla max ok. 51.58 EUR/mies., marża 21.0% przy 99 USD przed niezależną retencją, pro roczny ujemny. Alternatywna hipoteza pro 29.99 USD/mies. / 299.88 USD/rok, max 129 USD/mies. / 1399 USD/rok daje marżę max odpowiednio 38.7% / 32.8% przed niezależną retencją; basic i plus bez zmian. Nie zatwierdzono żadnej zmiany cen.

Sklepy: scenariusz 15% od kwoty netto zamiast Stripe (bez opłaty stałej) daje max 35.6% przy 99 USD miesięcznie, mniej niż basic 36.9%; nie spełnia kryterium przewagi max. Należy wycenić osobno każdy kanał zgodnie z regulaminem, przetestować 15% i 30%, rzeczywisty Stripe Billing, podatki, chargebacks i FX. Źródła: https://stripe.com/en-pl/pricing oraz https://stripe.com/en-pl/billing/pricing . Nie tworzyć live Price IDs.

Retencja MVP (decyzja właściciela 2026-11-29, specyfikacja §15): obowiązkowa logiczna ochrona w dwóch istniejących Git, brak standing access do destrukcji dla zwykłego admina aplikacji, niezależne domeny uprawnień i kontrolowany break-glass. Fizyczny WORM wobec pełnego root/provider nie jest wymagany na MVP. Nie zakładaj dodatkowej stałej kopii ani opłat WORM w scenariuszu bazowym; licz koszt metadanych, rezerwacji, pełnych skanów, dłuższego przechowania blobów i tymczasowego rewrite/staging, a także narzuty dostępu i audytu. Chronione refy same nie duplikują blobów. OVH Backup Agent: 14 dni immutable backup, orientacyjnie 0.0081 USD/GB/mies. (https://www.ovhcloud.com/en/storage-solutions/backup-agent/) = ok. 8.10 USD/TB/mies. przed dodatkowymi danymi/zmianami; dodatkowa kopia Object Storage nie spełnia aktualnego ograniczenia dwóch pełnych kopii. Hetzner Storage Box ma kasowalne snapshoty (https://docs.hetzner.com/storage/storage-box/snapshots/). FSx ONTAP SnapLock Compliance pozostaje potencjalnym późniejszym wariantem, niezatwierdzonym cenowo. Dostawcy nie są ustaleni na stałe; wybór według polityki kosztowej poniżej. Nie zmieniamy cen planów, nie kupujemy zasobów. W poprzednich scenariuszach „przed niezależną retencją” oznacza przed dodatkowymi kosztami ochrony/retencji i awarii; nie jest dowodem pełnej rentowności. Live purge nadal wyłączony.

## Continuous integrity and failed-disk recovery cost gate
See MVP-SPECIFICATION.md §17.1–17.2. Price models must include continuous full-disk/Git scrubs (target 24h, critical 48h), CPU/RAM/IOPS, incremental and full-rebuild bandwidth, a healthy capacity reserve for at least the largest single disk failure per cloud, and measured degraded operation. Example 9 TB of occupied disk needs ~104 MB/s of sustained reads per 24h pass before extra Git/FS passes; a 9 TB cross-cloud rebuild at 1 Gbit/s takes at least 20h in theory. Model local separate HDD without RAID vs RAID6/mirror with actual throughput, fault rates, supplier replacement costs and recovery reserve, mandatory logical retention and 100% tenant usage. Provider hardware intervention is distinct from application RTO. No price or architecture approval implied.


## Aktualna polityka price-first (decyzja właściciela 2026-11-29)

Porównujemy rzeczywistą cenę za użyteczny TiB po uwzględnieniu systemu,
formatowania, ewentualnego RAID, kosztu rezerwy i odtworzenia, opłat
instalacyjnych, publicznych IP, transferu, CPU/RAM i minimalnej floty.
Nie zakładamy obowiązkowego RAID, dodatkowego backupu, snapshotów ani WORM.
Dwie niezależne pełne kopie Git i E2EE są nadal obowiązkowe. Dodatkowe
zabezpieczenia (również root-resistant WORM) preferujemy przy równym lub
niższym koszcie całkowitym. Brak WORM nie eliminuje tańszego dostawcy.
Cena publiczna nie gwarantuje stock, dostępności API, warunków umowy ani
spełnienia testów wydajności i odzyskiwania.

Publiczne oferty odczytane 29.11.2026 (EUR netto; tylko HDD, TB dziesiętne;
systemowe SSD nie są liczone jako pojemność danych). Ceny są snapshotem
porównawczym, nie zamówieniem. IPv4 i inne dodatki osobno.

| Dostawca / model | HDD TB | RAM GB | EUR/mies. | Setup EUR | EUR/TB raw/mies. |
|---|---:|---:|---:|---:|---:|
| Hetzner SX65-2 | 64 (4×16) | 64 | 82.30 bez IPv4 | 39 | 1.286 |
| Scaleway Store-2-L-144TB | 144 (12×12) | 64 | 299.99 | 299.99 | 2.083 |
| Worldstream Dell T640 | 216 (18×12) | 128 | 499 | 0 | 2.310 |
| Worldstream RX1330 M3 | 40 (4×10) | 32 | 115 | 0 | 2.875 |
| Entronyx VAULT-176 | 176 (8×22) | 128 | 449 | 449 | 2.551 |

Źródła: Hetzner cennik 15.06.2026 (aktualizacja 08.07):
https://docs.hetzner.com/general/infrastructure-and-availability/price-adjustment/
oraz konfiguracja https://docs.hetzner.com/robot/dedicated-server/server-lines/sx-server/ .
Scaleway aktualna oferta: https://www.scaleway.com/en/dedibox/store/ .
Worldstream aktualna oferta (100 TB transferu/mies. dla obu wskazanych
konfiguracji): https://www.worldstream.com/en/dedicated-servers/storage/ .
Entronyx: https://entronyx.cloud/en/bare-metal . Opis WORM jako use case
nie dowodzi nieodwoływalnej retencji dla lokalnych dysków; osobna opcja
backup ma własny koszt. Brak zweryfikowanej bezpośredniej tańszej
WORM-alternatywy w tym porównaniu.

Shortlist startowy: Hetzner A (64 TB) + Worldstream B (40 TB) =
197.30 EUR/mies. przed IP/innymi usługami i 39 EUR jednorazowego setup.
Przy 75% wykorzystaniu i W=Q, bez RAID, teoretyczna wspólna pojemność
logiczna min(64*0.75/2,40*0.75)=24 TB (21.83 TiB), przed formatowaniem,
dodatkowym zapasem odbudowy, narzutami i limitami CPU/RAM/IOPS. To tylko
próg zakupu dwóch storage node, nie kompletna działająca flota. Nie
obiecuj pełnej pojemności ani HA na dwóch pojedynczych węzłach bez
zweryfikowanego modelu rezerwy i przywrócenia. Przy większej flocie
porównaj Hetzner A + Scaleway B (niższy koszt B/TB w tej tabeli),
Worldstream i rzeczywiste oferty auction/limited. Wybieraj według
całkowitego kosztu dla konkretnego popytu, a nie samej ceny jednostkowej.
Wariant historyczny 798.99 EUR/mies. nie jest domyślną flotą startową.

Porównaj przed zakupem rzeczywistą dostępność SKU, niezależność
właścicieli/operatorów i centrów danych, hardware replacement,
automatyzację provisioningu i fencing, wydajność oraz liczbę węzłów
potrzebną przy pełnym obciążeniu. Nie zmieniono cen planów ani nie
uruchomiono płatnych zasobów.

### Przenośność dostawców
Obowiązuje zaakceptowana [ADR-0001](adr/0001-provider-agnostic-price-first.md).
Cena infrastruktury pozostaje podstawą wyboru, a nie przywiązanie do aktualnego vendora. Dla zmiany dostawcy licz jednorazowo setup, transfer/egress obu stron, tymczasowy overlap/staging, pracę operacyjną, czas ograniczonej usługi, zapas odbudowy i wycofanie starej repliki. Porównuj oszczędności w realistycznym okresie użycia; nie uznawaj za oszczędność niższej stawki za TB, jeśli koszt migracji lub ograniczenia API, transferu, sprzętu i niezależności ją pochłoną. Planowa migracja reużywa protokół recovery/fencing i standardowy Git, bez obowiązkowej stałej trzeciej kopii. Patrz specyfikacja §17.0; automatyczna migracja i pomiary pozostają niegotowe. Nie zamawiaj zasobów bez zgody.

### Native index checkpoint cost gate
The experimental age blob is limited to 32 MiB in memory, not a plan quota or production sizing recommendation. Measure native DB, technical metadata, encrypted Git history growth (randomized age ciphertext does not deduplicate identical payloads), replication bandwidth, capture downtime, temporary space and protected retention across both existing Git replicas at full plan utilization. No new permanent store, price change or paid deployment. Production needs bounded streaming/chunking and safe pruning consistent with logical retention.

### Reviewed candidate staging cost

The optional development recovery step reuses native Git rebuild into a new
isolated temporary destination while preserving both existing replicas. No
third permanent copy/service; account for temporary usable space and transfer
in the existing repair/migration budget. Refuse staging without capacity and
mount verification in production; those admission gates remain unimplemented.

Preserving a stopped uncommitted Sync tree reuses that same temporary Git
staging allocation; budget new opaque blobs as well as existing history.
No additional permanent copy; native index checkpoint capacity and actual
mount/capacity admission remain separate release checks.

Shared mount validation and one-shot stopped SQLite integrity checks use the
existing host/pod/startup jobs, no resident workload, additional storage or
changed pricing. Account for scan duration in recovery RTO measurement.

Native checkpoint startup validation reuses existing host publisher and pod
preflight. No extra permanent storage or age key in tenant workload. The
current bounded development parser uses up to 128 MiB expanded archive
plus member buffers and performs an extra raw-byte traversal; measure peak
RAM, large index limits, metadata size and scan duration in recovery RTO
before production. No change to plan pricing.

Checkpoint restore uses the existing temporary repair allocation and native Git checkout; conservatively budgets expanded native archive plus working-tree bytes and entries. No extra permanent storage or changed prices. Peak RAM, temporary capacity and RTO still need production-size measurements.

Stopped native checkpoint capture uses the existing temporary candidate and in-memory bounded TAR/gzip, not an extra permanent store or second copy of user ciphertext. Count additional raw verification passes, bounded memory, age ciphertext growth, full plan utilization and downtime when measuring RTO. Existing 32 MiB/128 MiB/20k/4 MiB development limits remain; no plan price changes.

Reviewed checkpoint replication fetches only the new objects into the existing isolated candidate replica; no additional permanent copies or storage provider. Both copies are independently scanned before frozen anchor, so account for scan duration and age decryption in RTO. Full remote transfer and production capacity/limits remain unverified. No pricing changes.

Combined stopped capture reuses the same temporary Git staging and bounded archive, removes an intermediate full anchor/replication round, and may add new opaque blobs to main. Measure actual saved scans/transfer and added capture CPU, temporary space and retention; no pricing or permanent storage changes.

Crash regression uses existing bounded archive/temporary staging; preserve WAL/SHM/journal within existing limits. No extra permanent store, no plan change. Measure native recovery time and transient sidecar growth before production admission.

Split native restore reuses the same temporary staging and existing Git source; separate home/live filesystem capacity budgets include the existing conservative 16 MiB/5% reserve per target and entry overhead. No additional permanent copy or service, no plan change. Actual per-volume sizing, shared capacity, transient overlap and measured RTO remain required before production.

Paired repair allocation reserves only the existing required role volumes on one eligible replacement node. Partial reservations can temporarily consume capacity; account for this overlap and wait for sufficient paired capacity rather than deleting or retargeting. No new permanent replica/service or plan price change.

Paired physical staging reuses the already reserved volumes; no third copy, new service or price change. Keep the two mount FDs and locks only for the one-shot operation; measure full scan, transient capacity and restore duration before admission.

The integrated native paired-LVM test uses disposable CI loop volumes only, the pinned existing image and a short-lived source fixture. No permanent resources or customer price change; production sizing still requires measured full-scale recovery duration and capacity.

Explicit paired checkpoint re-verification reuses the already prepared volumes and existing scrub/checkpoint scan; count its duration in pre-cutover RTO. No permanent resources or plan-price change.

The three delivery milestones do not change plan prices or production cost assumptions. Stage 1 uses existing local development resources and synthetic data; no paid provisioning.


Bootstrap konta 2026-12-07 reużywa docelowe LV, Git, witness i krótkotrwałe mTLS upload-pack w sesji SSH. Nie dodaje stałego kontenera, magazynu, trzeciej kopii ani zmian cen. Zmierz wielokrotne guard API, Git scan/fsync, timeouty i koszt oczekujących alokacji przed rejestracją; gate abuse/reclaim nadal otwarty.

Development Git auth reuses the existing coordinator as one-shot child of ControlPlane, no resident process or extra account store. Python/OpenSSH/OpenSSL runtime packages, repeated exact dual reads, native scans and synchronous reservation latency add CPU/image/operation cost; measure before commercial release. Static preallocated test pools and a bounded synthetic email allowlist avoid new paid resources, but the global rolling admission ceiling now bounds new alias reservation attempts to 20 per 24 hours on the existing watermarked quorum. This development cap adds one small signed coordination record and CAS per new registration, not a commercial budget or a guarantee of lifetime storage/SMTP costs. Per-client abuse, reclaim, verified capacity and production admission remain open. No plan or price change.

Verification SMTP retry reuses the already committed token and native transport, at most two bounded attempts (12 seconds each). Budget up to two submissions per eligible request, including duplicate accepted delivery when ACK is uncertain. No queue, new permanent service/store or change to plan prices. Cross-process recovery, full SMTP abuse/cost admission and measured delivery remain open. Native loopback STARTTLS/AUTH/DATA fault test uses only ephemeral CI sockets and an ephemeral certificate; no new runtime service, transport dependency or price change.

Git-mode verification recovery reuses existing signed account fields, with a separate 32-byte shared infrastructure secret and no additional database, queue or service. Same valid link can be resent after cooldown without extending expiry; budget unchanged (at most two SMTP attempts per eligible request), independent key-store deployment, rotation and production abuse measurements remain open.

Distributed auth admission adds one bounded signed coordination record (up to 60 entries) and one quorum CAS before each eligible anonymous create/email lookup. Measure witness throughput and ingress fairness before commercial release. No permanent service, extra business store or price change.


Initial paired Sync checkpoint sealing reuses the enrolled final LVs and both existing Git replicas with a bounded in-memory encrypted native archive, short-lived native read-only check and existing SSH/mTLS transfer. Include duplicated encrypted checkpoint bytes, capture/readback CPU/RAM, Git history growth and retry time in measured cost and retention accounting before commercial admission. No new permanent service, third data copy, paid resource or plan-price change.

Pre-admission cancellation reuses existing hosts and the existing quorum CAS, with two bounded stopped-role verifications and one signed per-account closure record removed on the next anchor. No new resource or price change; measure actual verification latency as part of recovery testing.
