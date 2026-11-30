# ADR-0002 — Prostota i samodzielna obsługa bez AI

Status: zaakceptowana przez właściciela 2026-11-30.

## Kontekst

GTMD ma zachować E2EE, dwie niezależne kopie, retencję i bezpieczne
odzyskiwanie, ale nadmierna liczba własnych protokołów i rozproszonych
kontroli utrudnia utrzymanie i diagnozowanie przez właściciela.

## Decyzja

Preferować natywne mechanizmy Git, Syncthing, Gitea, Linux i Kubernetes;
jedną współdzieloną ścieżkę operacji, jawne stany, bezpieczne kody błędów,
małe funkcje i praktyczną instrukcję operatora. Dodanie nowego mechanizmu
wymaga konkretnego przypadku awarii, którego istniejące narzędzia nie
obsługują. Uproszczenie nie może osłabić przyjętych gwarancji.

**Prostota architektury, czytelność kodu i możliwość samodzielnego
 diagnozowania awarii to warunki odbioru MVP, nie zadania po MVP.**
Każdy istotny PR musi dostarczyć czytelną ścieżkę działania i diagnozy.
Przed odbiorem właściciel musi móc przeprowadzić krytyczne procedury
na podstawie repozytorium i narzędzi, bez pomocy AI. Kryteria i dowody
w [mvp-acceptance.md](../mvp-acceptance.md).

## Konsekwencje

Przy każdym większym PR przeglądać złożoność, usuwać duplikaty oraz
nieużywane ścieżki po testach regresji. Preferować narzędzia jednorazowe
i diagnostykę read-only zamiast dodatkowych usług i automatycznego
naprawiania nieznanych przypadków. Dokumentować procedury i przyczyny
blokad. ADR-0001 pozostaje w mocy.
