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

## Konsekwencje

Przy każdym większym PR przeglądać złożoność, usuwać duplikaty oraz
nieużywane ścieżki po testach regresji. Preferować narzędzia jednorazowe
i diagnostykę read-only zamiast dodatkowych usług i automatycznego
naprawiania nieznanych przypadków. Dokumentować procedury i przyczyny
blokad. ADR-0001 pozostaje w mocy.
