# Plan d'implémentation vMotion strat9-os

Statut : actif sur `feat/s9vm-vmotion`.
Références : relecture critique du commit 46b2d534, comparaison ESXi 9.1 (`reverse-esxi9`), QEMU VMState.

État d'avancement : M0 livré (`9329064c` + `97f6d637`), M1 livré (`17ba0f5c`, `267a3391`, `d0c48031`, `5c887db8`, `0d922e25`, `7b2c3296`, `f568c23a`). Tests hôte complets et `cargo check` kernel verts. M2–M5 non commencés.

## Contraintes

- Bare-metal `no_std`, pas de dépendance externe non auditée.
- Respect Bedrock : silos, strates, capabilities, quotas.
- Aucun post-copy en v1 ; aucun stockage partagé implicite ; aucun monde IOMMU/passthrough migré en v1.
- État CPU complet, virtio/PCI complet, IOMMU sérialisé sans HPA.
- Peu de commentaires dans le code ; tests de non-régression exhaustifs.
- Ne pas modifier l'ABI v7 : introduire `VMM_MIGRATION_VERSION` séparé.

## M0 — Réparer le socle

| PR | Contenu | Fichiers | Acceptation |
|---|---|---|---|
| 0.1 | `Paused`/`Busy` ne tuent plus les AP autonomes ; réveil au `resume` | `vm.rs`, `ap_sched.rs`, tests | cycles pause/reprise sans AP perdu |
| 0.2 | Époque EPT + `last_cpu` côté VMX (VPID) | `vcpu.rs`, `backend.rs`, `vm.rs` | scénario A→B→A |
| 0.3 | Validation stricte import PCI/MSI-X | `pci.rs`, tests | fuzzing/entrées forgées sans panique |
| 0.4 | Deadline APIC avec offset TSC | `vm.rs` | test offset ≠ 0 |
| 0.5 | Versions/limites/droits snapshot alignés | `abi/src/*`, `syscall/vmm.rs` | version et limite exactes |

## M1 — Migration à froid locale

- `state.rs` : `StateIo`, `Section`, en-têtes, DTO ; pur et testable hôte.
- `state_cpu.rs` : état CPU complet (segments/descripteurs, GDTR/IDTR/LDTR/TR, DR/CR2, MSR liste blanche, XSAVE, événements, LAPIC, TSC).
- `state_dev.rs` : virtio (status, features, QueueState/SplitQueue, last_avail/last_used), PCI, chipset, CPUID.
- `migrate.rs` : `MigrationPhase`, `freeze`/`ensure_mutable`, `memory_pins`, alias `(source_gpa, len)`.
- Disque : région du flux en v1.
- Capacité `VmmMigration` + appels `605..609` (`OPEN`, `CTL`, `READ`, `WRITE`, `STATUS`), `MIG_READ/WRITE` ≤ 1 Mio.
- `InDoubt` persistant côté source après COMMIT ; cible non exécutable avant COMMIT.
- IOMMU/passthrough refusés en v1.
- Acceptation : invité SMP avec disque et réseau repris dans un second monde, sommes de contrôle identiques.

## M2 — Deux hôtes, à froid

- Strate/contrôle userland, canal authentifié AEAD, quotas silo cible, rollback et pannes injectées.
- Acceptation : jamais deux mondes exécutables, y compris COMMIT perdu.

## M3 — Pré-copy

- Bitmap 4 Kio par région, clear + epoch EPT/invalidation, marquage des écritures hôte/DMA.
- Critères de switchover : bande passante, `t2d`, objectif/maximum switchover, absence de progrès.
- Checksums par page/chunk ; disque en région puis dirty blocs.
- Acceptation : migration à chaud sous écritures continues sans divergence.

## M4 — Optimisations mesurées

- Throttle vCPU, compression, AMD à chaud, PML, multiflux, pré-copy des états dispositifs avec barrières, IOMMU attr tracking façon ESX.
- Uniquement si les mesures le justifient.

## M5 — Recherche

- I/O asynchrone puis post-copy (inspiré M3U), CXL FM2, vGPU/RDMA. Hors engagement v1.

## Méthode

1. Un agent par lot de fichiers non recouvrants ; commits atomiques.
2. Revue de code après chaque lot, tests de non-régression à chaque PR.
3. `cargo test --manifest-path workspace/s9vm-tests/Cargo.toml` et `cargo check -p strat9-kernel --target x86_64-unknown-none`.
4. Commit et push sur `feat/s9vm-vmotion`.
