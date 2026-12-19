# Architecture de tests Strat9-OS

> Objectif : non-régression systématique pour chaque module du système — kernel,
> ABI, IPC, mémoire, VFS, drivers, composants userspace (Silos/Strates).

## 1. Les 5 couches de test (pyramide)

```
        ┌─────────────────────────────────────┐
   L4   │  Tests end-to-end QEMU (ISO UEFI)    │  lents, peu, forte valeur
        ├─────────────────────────────────────┤
   L3   │  Self-tests kernel in-QEMU           │  (feature `selftest`)
        ├─────────────────────────────────────┤
   L2   │  Unit tests no_std sur hôte           │  logique pure, modules réels
        ├─────────────────────────────────────┤
   L1   │  Unit tests hôte (std)               │  ABI, parseurs, codecs
        ├─────────────────────────────────────┤
   L0   │  Assertions de conformité ABI        │  compile-time
        └─────────────────────────────────────┘
```

### L0 — Conformance ABI statique (compile-time)

- `assert_eq_size!` / `assert_eq_align!` sur **toutes** les structures `#[repr(C)]`
  traversant la frontière kernel ↔ userspace.
- Golden values des numéros de syscall : tout changement est une rupture d'ABI
  et doit être un commit explicite + bump de `ABI_VERSION_MINOR`.
- Fichier : `workspace/abi/tests/abi_stability.rs`.

### L1 — Tests unitaires hôte (std)

Tout ce qui est logique pure sans dépendance matérielle :
- crate `strat9-abi` entière (errno, flags, parsing IP, codec IPC, payloads) ;
- math safe (`safe_math`), Unicode, parseurs TOML de boot ;
- conversions POSIX ↔ Strat9 (musl-compat, relibc shims).

Exécution : `cargo make test-host` (target `x86_64-unknown-linux-gnu`, options
`--all-targets --all-features`) et `cargo make test-host-alloc` (variantes
`alloc`). Les deux doivent rester **verts**. `test-host` couvre :

- `strat9-abi`, `strate-fs-abstraction`, `strat9-syscall`, `alloc-freelist` ;
- `nic-queues`, `net-core`, `driver-net-proto`, `intel-ethernet` ;
- `strat9-bus-drivers`, `strat9-elf-core`, `init-config`, `input-protocol` ;
- `strat9-keymap`, `terminal-core`, `vasistas-protocol`, `ansi-sgr`, `fbsurface` ;
- `strat9-ipc-core`, `input-client`, `iwlwifi-ax201`, `lucarne-theme` ;
- `strat9-slab-core`, `vasistas-backend`, `vasistas-core`.

Les binaires `no_std` qui définissent leur propre `panic` ou
`#[alloc_error_handler]` restent exclus : le harness de test `std` entre en
conflit avec ces lang items. Leurs modules purs doivent passer par une crate
ombre hôte dédiée.

### Mode maximal explicite

`cargo make test-max` compile plusieurs centaines de tests exhaustifs via
`ci-tests`, puis ajoute `kernel-test-max`, sans dupliquer les listes de tests.
Ces suites couvrent :

- SMP : `s9vm` et registre `percpu` réel ;
- bootloader : memory map, plan de boot, tables de pages, ELF, noms de modules,
  CPU, PAT et GOP ;
- allocateur buddy ;
- `init-config` ;
- framebuffer : `fbsurface` et primitives kernel scalaires/SSE2/GPU ;
- trace ring ;
- outillage flamegraph, avec fixtures synthétiques.

`kernel-test-max` compile `strat9-kernel` pour `${KERNEL_TARGET}` avec la
feature `max-tests` :

```text
selftest
iommu-activate
elf_loader_assert_remote_active
ifunc_resolver_vma_check
mmu_aspace_guard
heap-poison
```

Cette feature est opt-in : le build de production par défaut reste inchangé.
La commande directe suivante n'est pas une tâche CI :
`cargo check --target x86_64-unknown-none --tests --features max-tests`.
La cible `no_std` ne fournit pas le crate `test` requis par le harness standard
(`E0463: can't find crate for 'test'`).

### L2 — Tests unitaires `no_std` sur hôte

Pour la logique kernel testable sans matériel (allocateurs, anneaux IPC,
tables de capabilities, routage de schemes). Pattern retenu : la crate ombre
`workspace/kernel-l2-tests` compile les modules purs du kernel **verbatim**
(`#[path]`) dans une crate hôte qui fournit des fakes fonctionnels :
`sync/irq` (token factice), `arch/x86_64/percpu` (compteurs), `silo`,
translation HHDM (offset réel vers une arena hôte, donc l'allocateur buddy
travaille sur de la vraie mémoire). Les tests inline `#[cfg(test)]` du kernel
s'exécutent enfin. Cible : `cargo make test-kernel-l2`.

**Modules couverts** (state current) :

| Domaine | Modules |
|---------|---------|
| Mémoire | `memory/{boot_alloc, zone, frame, buddy}` — compilés verbatim |
| Sync | `sync/{fixed_queue, guardian, spinlock}` |
| IPC | `ipc/{message, lockfree_ring, mailbox}`, `ipc/channel` |
| VFS | routage de schemes (`kernel_vfs_scheme`, `kernel_vfs_fd`), pipes |
| Nommage | `namespace` |
| Boot | `boot/toml`, `boot/entry`, et les chemins `boot/{graphics, handoff, initfs, memory, transition}` |
| Syscall | mapping d'erreurs (`mirror/syscall.rs`) |
| Ordonnancement | `process/sched_classes/nice.rs` (nice → `sched_nice`) |

> Les « prochains candidats » `ipc/channel` et le routeur de schemes `vfs`
> mentionnés dans les versions précédentes de cette page sont **désormais couverts**.

### L3 — Self-tests kernel in-QEMU (feature `selftest`)

Le kernel dispose de `cargo make kernel-test` et de
`workspace/kernel/src/process/selftest.rs`. Convention :
- chaque sous-système déclare une fonction `<module>_selftest() -> Result` ;
- l'orchestrateur affiche `[selftest] PASS/FAIL <name>` sur le port série ;
- sortie vérifiable mécaniquement : `tools/scripts/selftest-log.py` reconnaît
  `[selftest] orchestrator start`, `[selftest] orchestrator done` et le marqueur
  de succès `[selftest][strate] PASS`.

### L4 — Tests d'intégration bout-en-bout QEMU

Silos utilisateurs dédiés (`test_mem`, `test_pid`, `test_exec`, …) lancés depuis
l'initfs ; le harnais QEMU vérifie la sortie série avec timeout.

Tâche cargo-make : **`cargo make qemu-tests`** (construit l'ISO UEFI de selftest
puis lance le harnais). Il n'existe pas de tâche `ci-qemu-tests`.

| Outil | Rôle |
|-------|------|
| `tools/scripts/qemu-selftest.sh` | Harnais QEMU : `--timeout`, `--smp`, `--mem`, `--log`, `--iso`, `--image`, `--firmware` |
| `tools/scripts/selftest-log.py` | Analyse du log série et verdict |
| `tools/scripts/create-uefi-image.sh` / `create-iso-uefi.sh` | Construction de l'image et de l'ISO |

### Profiling / flamegraph

Deux profils distincts coexistent :

- **Échantillonneur de piles (timer/frame-pointer)** : le timer interrupt
  échantillonne la pile dans un anneau par CPU. Les frame pointers sont déjà
  forcés pour la cible noyau (`workspace/kernel/.cargo/config.toml`) ; la tâche
  `kernel-profile` active seulement `profile-sampling`.
- **Flamegraph d'événements/traces** : agrège des échantillons `kind`/RIP
  explicites, piloté par les commandes `trace ...` (pas de piles matérielles).

#### Échantillonneur de piles

Construire l’ISO série profilable puis la démarrer avec une fenêtre QEMU
(clavier) et un log série fichier :

```sh
cargo make profile-iso
cargo make run-profile-iso
```

Puis dans la fenêtre QEMU :

```sh
profile start 10
profile stop
profile stats
profile dump 512
```

La sortie shell est capturée dans `build/profile-serial.log`.

L'intervalle est exprimé en ticks du timer : `profile start 10` échantillonne
toutes les 10 interruptions, soit ~100 Hz lorsque le timer tourne à 100 Hz. Les
prélèvements concurrents (anneaux par CPU tenus en `try_lock` en contexte
d'interruption) sont **abandonnés** et comptés dans `dropped` au lieu de
bloquer. Le coût statique est d'environ **~12 Mio de BSS à 32 CPU** (16 frames
max par échantillon × 2048 échantillons × 32 anneaux).

Rediriger la sortie série de la VM vers `profile.log` pendant la capture.
`profile dump` émet déjà des lignes **folded** (`root;cpu=N;pid=N;tid=N;0x...;...
count`), ce qui correspond directement à l'entrée attendue par
`profile_html.py` ; aucun pré-traitement n'est nécessaire :

```sh
python3 -B tools/scripts/profile_html.py html \
  --input build/profile-serial.log --output build/profile.html \
  --symbols kernel.syms --title 'Boot profile'
```

Les piles **utilisateur** sont volontairement réduites à la feuille (RBP non
suivi depuis le noyau) ; les piles **noyau** sont plafonnées à 16 frames.
`kernel.syms` peut être créé avec `nm -n kernel.elf > kernel.syms`.

#### Flamegraph d'événements/traces

Activer le suivi mémoire puis vider 512 événements ; rediriger la sortie série
de la VM vers `trace.log` :

```sh
trace mem on
trace mem dump 512
```

Générer ensuite le format folded et le SVG :

```sh
python3 -B tools/scripts/trace_flamegraph.py folded --input trace.log --symbols kernel.syms --output trace.folded
tools/scripts/profile-flamegraph.sh trace.log kernel.elf build/trace-flamegraph.svg
```

`kernel.syms` peut être créé avec `nm -n kernel.elf > kernel.syms`; le wrapper
le crée aussi temporairement lorsque `kernel.elf` est fourni. Cette flamegraph
est **basée sur des événements** (samples `kind`/RIP), et non sur le timer ou
les frame pointers comme l'échantillonneur ci-dessus.

---

## 2. Matrice module → couches

| Module | L0 | L1 | L2 | L3 | L4 |
|---|---|---|---|---|---|
| `strat9-abi` | ✅ | ✅ | — | — | — |
| `kernel/ipc` (codec, rings, mailbox, channels) | ✅ | ✅* | ✅ | ✅ | ✅ |
| `kernel/memory` (buddy, frame, boot_alloc) | — | partiel | ✅ | ✅ | ✅ (`test_mem_region`) |
| `kernel/process` (sched, signals, futex) | — | — | ✅ | ✅ | ✅ |
| `kernel/vfs` (schemes, router, pipes) | — | — | ✅ | ✅ | ✅ |
| `kernel/syscall` (mapping d'erreurs) | — | ✅ | ✅ | — | — |
| `strate-fs-abstraction` | — | ✅ | — | — | ✅ |
| `strate-fs-ext4` / `ramfs` | — | partiel | — | — | ✅ |
| `strat9-syscall` (error, dirent, flags) | — | ✅ | — | — | — |
| `strat9-bus-drivers` | — | ✅ (37 tests) | — | — | — |
| drivers (e1000, virtio, ahci) | — | partiel | — | ✅ | ✅ (loopback QEMU) |

\* via la crate ombre L2 ou l'extraction `pure`.

> `strat9-bus-drivers` est désormais inclus dans `test-host` : sa suite hôte de
> 37 tests répartie sur 7 fichiers entre dans le gate CI.

---

## 3. Conventions

1. **Nommage** : `tests/<module>_*.rs` (intégration), `#[cfg(test)] mod tests`
   (unitaires in-crate quand le crate compile en std pour les tests).
2. **Un test = un comportement** ; tables de cas (`for case in CASES`) privilégiées
   pour les parseurs/codecs.
3. **Golden values** pour toute constante cross-binaire (numéros syscall, layouts,
   opcodes IPC) : la régression est détectée même si aucun consumer n'est compilé.
4. **Roundtrip systématique** pour codecs : `decode(encode(x)) == x` + tests de
   corruption/troncature (octets aléatoires déterministes, pas de RNG non seedé).
5. Chaque PR qui touche un module doit être accompagnée des tests de sa couche.

---

## 4. CI

Stages GitLab (`.gitlab-ci.yml`), **dans cet ordre** :

```text
test  →  test-qemu  →  build  →  release
```

> Les versions précédentes de cette page indiquaient `test` **entre** `build` et
> `release`. C'est faux : `test` est le **premier** stage, et le stage `test-qemu`
> n'existait pas.

| Stage | Jobs | Contenu |
|-------|------|---------|
| `test` | `test-host` | `cargo make test-max` |
| `test` | `build-docs` | Construction du site de documentation |
| `test-qemu` | `build-selftest-iso` | `tools/ci/build-selftest-iso.sh` sur un runner taggé `[qemu, kvm, proxmox]` |
| `test-qemu` | `qemu-proxmox` | `./tools/scripts/qemu-selftest.sh --iso … --timeout 180` — `allow_failure: true` |
| `build` | `build-os-release` | Image de release |
| `release` | `release-latest` | Publication |

Le job bloquant `test-host` installe les cibles `x86_64-unknown-linux-gnu` et
`x86_64-unknown-none`, puis exécute `cargo make test-max`. Cet agrégat reprend
`ci-tests` (`test-host`, `test-host-alloc`, `test-kernel-l2`, `test-s9vm`,
`test-bootloader`, `test-uefi-tools`) et ajoute `kernel-test-max`. La compilation
kernel maximale fait donc partie du gate ; `kernel-test` avec seulement
`selftest` reste une commande dédiée. `test-kernel-l2`, `test-s9vm` et
`test-bootloader` utilisent aussi `--all-targets --all-features`.

Limite restante : le harness `no_std` direct est indisponible (`E0463`, cf.
section L1), car la cible ne fournit pas le crate `test` ; aucune tâche
`kernel-check-tests-max` cassée n'est ajoutée.

**Point à surveiller.** Le stage `build` construit encore la release via
`cargo make uboot-image-release`, c'est-à-dire par le chemin U-Boot marqué
`[LEGACY]`, et non par le chemin UEFI (`uefi-image-release`) que la CI QEMU
utilise. Voir `docs/mr-u-boot-replacement.md`.

---

## 5. Questions ouvertes (à arbitrer)

1. **L2 kernel-hôte** : l'extraction de modules purs (refactor plus large,
   meilleure couverture) ou la duplication des tests in-QEMU (zéro refactor,
   exécution plus lente) ? La crate ombre a résolu le problème sans refactor ;
   la question ne se pose plus que pour les modules qui restent couplés à l'arch.
2. **QEMU en CI** : le runner Proxmox est provisionné et `qemu-proxmox` est en
   `allow_failure`. Faut-il le rendre bloquant ?
3. **Tests des binaires `no_std` restants** : extraire leurs modules purs dans
   des crates ombres hôte dédiées, plutôt que de compiler leurs binaires avec le
   harness `std` et ses conflits `panic_impl`/`alloc_error_handler`.
4. **Chemins morts** : `tools/scripts/rebuild-and-test.sh` assemble encore
   `bootloader/asm/x86_64/stage2.asm` par un chemin inexistant et cible le flux
   BIOS retiré ; `tools/scripts/test-boot.sh` démarre une image brute sans
   firmware et est désormais orphelin (la tâche `cargo make test-boot` fait le
   même travail en UEFI). Supprimer ou recâbler ?

## Voir aussi

- [Testing Findings Report](./testing-findings.md) — l'inventaire des findings numérotés et l'état de chaque correctif
- [ABI Overview](./abi.md) — la couche L0 en détail
