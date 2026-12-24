# Synthèse — Revue exhaustive performance & sécurité (checklist finale)

Branche de consolidation : `review/perf-sec-summary`. Ce document consolide les 15 rapports
`docs/reviews/perf-sec-*.md` et les résultats d'orchestration de l'intégration finale.
Aucun code source n'a été modifié par cette consolidation.

## 1. Périmètre initial et checklist finale

Tous les modules fonctionnels initiaux sont cochés (`[x]`). Les noms de crates sont les noms
réels de package (vérifiés contre les 57 `members` de la racine `Cargo.toml` et tous les
`Cargo.toml` trouvés sous `workspace/` et `tools/`).

### Chaîne de boot / bootloader / ABI / ELF / KASLR
- [x] Bootloader UEFI, carte mémoire, tables de pages, env, paging, chargement ELF, graphiques,
      CPU : `strat9-bootloader`.
- [x] ABI de handoff, validation cmdline/régions mémoire, structures ABI : `strat9-abi`.
- [x] Parseur/écrivain ELF borné : `strat9-elf-core`.
- [x] Entrée noyau, DTB, TOML, FAT32, `virtio_blk`, KASLR, panic/symboles : `strat9-kernel`.
- [x] Harnais hôte et miroirs : `bootloader-tests` (`perf-sec-boot.md`).

### Drivers
- [x] Bus PCI/MMIO et drivers de bus : `strat9-bus-drivers`.
- [x] Cœur réseau NIC, buffers, queues, protocole, e1000, Intel ethernet, iwlwifi :
      `net-core`, `nic-buffers`, `nic-queues`, `driver-net-proto`, `e1000`,
      `intel-ethernet`, `iwlwifi-ax201` (`perf-sec-drivers.md`).
- [x] Matériel noyau (NIC, stockage, USB, vidéo, timers), ACPI, couche bus/BT :
      `strat9-kernel`, `strate-bus`, `strate-bt` (`perf-sec-hw.md`).

### Mémoire / allocateurs / DMA / tables de pages / arch / HAL / IOMMU
- [x] Gestion mémoire noyau, buddy/zones/frames, heap, vmalloc, address_space/COW,
      ownership, region_cap, userslice, DMA/bounce/mapper, TLB x86_64, paging riscv64 :
      `strat9-kernel`.
- [x] Allocateurs : `strat9-slab-core`, `alloc-freelist`.
- [x] Arch x86_64 + riscv64, HAL, VGA, IOMMU VT-d et facade RISC-V : `strat9-kernel`.
- [x] Composant IOMMU : `strate-iommu` (`perf-sec-memory.md`, `perf-sec-arch.md`).

### IPC / capacités / silos / namespace / audit / crypto / entropie ; ipc-core
- [x] Modèle IPC portable : `strat9-ipc-core`.
- [x] IPC noyau (message, port, canal, reply, sémaphores, rings, mailbox, N1/N3, transport,
      quota, lifecycle, v2 endpoint/handle/notif/memobj/async_ops), silos/grants/sandbox,
      capacité, namespace v1/v2, audit, crypto, entropie : `strat9-kernel`
      (`perf-sec-ipc-silo.md`).

### Process / scheduler / sync / async_io / ostd / errlog / profiling / trace / log / time / power
- [x] Scheduler et classes Fair/RT/nice/idle, signaux, tasks/threads/kthread/process, ELF
      processus, tests/selftests, locks/waitqueues/gen_event/fixed_queue/blocking_mutex/IRQ,
      async_io (ring/dispatch/complete/ops), ostd, errlog, profiling, trace, log_ring,
      power, debug, rtc_math : `strat9-kernel` (`perf-sec-proc.md`).

### Syscalls / privilèges / compatibilité musl
- [x] Dispatcher et toutes les familles de syscalls, `privilege.rs` : `strat9-kernel`.
- [x] Wrappers utilisateur x86_64/riscv64 et ABI fil : `strat9-syscall`.
- [x] Traducteur Linux/musl (paths, stat, socket, poll, futex, signaux) : `musl-compat`
      (`perf-sec-syscall.md`).

### VFS / abstraction FS / ext4 / ramfs / XFS / volume manager
- [x] VFS noyau (fd, file, mount, scheme, bulk, pipe, pty, procfs, threads, ipcfs,
      blkdev, ramfs, vmm/vmm_net, console/log/input/bt, meminfo, router) et volume manager
      (`volmgr.rs`) : `strat9-kernel`.
- [x] Abstraction, ext4, ramfs : `strate-fs-abstraction`, `strate-fs-ext4`,
      `strate-fs-ramfs`.
- [x] XFS (crate hors members, manifeste cassé) : `strat9-fs-xfs` et `xfs-rs`
      (`perf-sec-fs.md`).

### Stack GUI
- [x] Framebuffer noyau (generic/x86/aarch64/FPU/gpu) et état d'ownership :
      `strat9-kernel` (`vasistas_state`).
- [x] Surfaces, formatage SGR : `fbsurface`, `ansi-sgr`.
- [x] Protocole/serveur/client/backend/affichage : `vasistas-protocol`, `vasistas-core`,
      `vasistas-backend`, `vasistas-client`, `vasistas`.
- [x] Desktop, thème, terminal, entrées/clavier : `lucarne`, `lucarne-theme`,
      `terminal-core`, `input-protocol`, `input-client`, `strate-input`, `strat9-keymap`
      (`perf-sec-gui.md`; revue produit associée `gui-win95.md`).

### Init / init-config / console / console-admin / components-api / rendezlarjan / test silos
- [x] Init, config, console, console-admin, API composants, rendezlarjan, silos de test :
      `strate-init`, `init-config`, `strate-console`, `strate-console-admin`,
      `strat9-components-api`, `rendezlarjan`, `silo-test`, `mem-test`
      (`perf-sec-system.md`).

### Réseau et services
- [x] Pile réseau/silo et utilitaires/services : `strate-net`, `dhcp-client`, `ping`,
      `telnetd`, `ice-candidate`, `udp-tool`, `strate-web-admin`, `strate-webrtc`,
      `strate-llm`, `strate-wasm` (`perf-sec-net.md`).

### s9vm (noyau + tests + guest + console/VMM)
- [x] 62 modules noyau s9vm (VMM/SVM, MMU/EPT/NPT, CPUID/MSR, émulation, devices,
      firmware/boot, virtio, selftest) : `strat9-kernel`.
- [x] Suites, guest et outils : `s9vm-tests`, `s9vm-guest`, `s9vm-console`, `s9vm-vmm`
      (`perf-sec-s9vm.md`).

### Shell noyau / init composants / macro composant / glue noyau
- [x] Shell Chevron et commandes, `lib.rs`/`components.rs`/`main.rs` : `strat9-kernel`.
- [x] Conteneur d'init composants et macro procédurale : `component`, `component-macro`
      (`perf-sec-shell.md`).

### Outillage / CI / scripts QEMU-UEFI / kernel-lock-tests
- [x] `Makefile`, `Makefile.toml`, `.gitlab-ci.yml`, scripts de publication, setup réseau,
      tools/ci, demo broker, elf-fuzz, framebuffer-perf, outils Python/shell/UEFI :
      `framebuffer-perf`, `elf-fuzz`, `elf-fuzz-fuzz`, `kernel-lock-tests`
      (`perf-sec-tools.md`).

### Harnais et extras
- [x] `bootloader-tests`, `kernel-l2-tests`, `kernel-lock-tests`, `s9vm-tests`,
      `s9vm-guest`, `strat9-fs-xfs`, `xfs-rs`, `component`, `component-macro`,
      `framebuffer-perf`, `elf-fuzz`, `elf-fuzz-fuzz` et les bibliothèques
      `fbsurface`, `ansi-sgr`, `strat9-slab-core` (rapports boot/memory/proc/s9vm/tools/fs ;
      `kernel-l2-tests` et `kernel-lock-tests` sont des workspaces séparés).

## 2. Synthèse par module

| Module / crates | Rapport | Statut | Correctifs High/Critical clés (1 ligne) | Risques résiduels notables |
| --- | --- | --- | --- | --- |
| Boot/ABI/ELF/KASLR — `strat9-bootloader`, `strat9-abi`, `strat9-elf-core`, `strat9-kernel`, `bootloader-tests` | `perf-sec-boot.md` | revu/corrigé | KASLR via DRBG + logs retirés ; validation handoff/cmdline/régions ; layout bounce virtio_blk ; FAT32/TOML/ELF bounds ; `MemoryMapBuilder` rejette chevauchements | FDT legacy unsafe mort ; jitter PIE non câblé ; entropie de secours rdtsc ; `cmdline_bytes` safe sur ptr brut |
| Drivers — `strat9-bus-drivers`, `net-core`, `nic-buffers`, `nic-queues`, `driver-net-proto`, `intel-ethernet`, `e1000`, `iwlwifi-ax201` | `perf-sec-drivers.md` | revu/corrigé | Rings DMA volatils ; RX/TX + reinit e1000 ; zero DMA/TX iwlwifi, EAPOL bounds, MIC constant-time/replay, rejet data non protégé ; bounds MMIO bus | SNonce déterministe ; AES non constant-time ; secrets non effacés ; fuites DMA au teardown ; panic backstop MMIO |
| Matériel/ACPI/bus/BT — `strat9-kernel`, `strate-bus`, `strate-bt` | `perf-sec-hw.md` | revu/corrigé | Bounds ACPI RSDP/IVRS/SLIT/MADT ; virtqueues/tokens/DMA (blk, net, GPU, RNG/console) ; AHCI/NVMe/ATA ; xHCI/EHCI/UHCI/HID/BTUSB ; lifecycle IOMMU ; vidéo/HPET/RTC/thermal ; switch NIC ; BT/bus | virtio-console/RNG incomplets ; `DmaMapper` fail-open ; ordre IRQ AHCI ; vecteur NVMe global ; seqlock framebuffer ; volmgr (voir FS) |
| Mémoire/allocateurs/DMA/pages — `strat9-kernel`, `strat9-slab-core`, `alloc-freelist` | `perf-sec-memory.md` | revu/corrigé | Refs ownership dupliquées ; ordre unmap→shootdown→free ; TLB collapse en `Range` ; protect COW/export ; limite VA canonique ; validation buddy/slab/freelist ; HHDM sous verrou ; paging riscv | W^X RWX/mprotect non forcé ; `DmaMapper` fail-open ; pas de cache maintenance DMA ; tables intermédiaires non recyclées ; stack riscv hors Sv39 |
| Arch/HAL/IOMMU — `strat9-kernel`, `strate-iommu` | `perf-sec-arch.md` | revu/corrigé | VT-d level-aware + QI/CCMD/WAIT ; IDs domaine/shadow/contexte validés ; bitmap MSI ; alignement pile IDT ; trap/SBI/timer/PLIC/virtio_mmio/DTB riscv ; VGA/série bornés ; clamp `strate-iommu` | IR VT-d désactivé et IRTE non validé matériel ; scalable rejeté ; ancien `trap64.S` mort ; fenêtres SwapGS ; contiguïté DMA/Sv39 riscv ; bounds texte HAL |
| IPC/silos/caps/ns/audit/crypto/entropie — `strat9-ipc-core`, `strat9-kernel` | `perf-sec-ipc-silo.md` | revu/corrigé | `verify_signature` fail-closed + CMOD signé ; reply cross-AS via page tables cible ; clone capacité avec IDs uniques + registration idempotente ; canonicalisation namespace ; sandbox/config/grant silo ; lost wakeup async_ops ; DRBG ChaCha20 + RDRAND | Ed25519 désactivé (bloque CMOD signés) ; ELF modules non authentifiés ; coloration IPC non implémentée ; takeover `/net` et `/srv/strate-*` ; grants sans plafond ; drop `LockFreeRing` ; `mem_max=0` illimité |
| Process/scheduler/sync/async/log/trace/temps/power — `strat9-kernel` | `perf-sec-proc.md` | revu/corrigé | Double free `AsyncRing` + bornes ring SQ/CQ ; deadlocks waitqueue/completions ; `pending_writers` rwlock ; wake/deadline/scheduler locks ; signaux (pile, SIGKILL/SIGSTOP) ; ELF SMAP/TLS/reloc ; `TaskRef::clone` ; power/rtc bornés | IFUNC `R_X86_64_IRELATIVE` en Ring 0 non gaté ; `signal_actions` race `SyncUnsafeCell` ; CR3 profiling brut ; pas de harnais runtime scheduler ; port poweroff QEMU inconditionnel |
| Syscalls/privilèges/musl — `strat9-kernel`, `strat9-syscall`, `musl-compat` | `perf-sec-syscall.md` | revu/corrigé | OOB index SIGACTION ; ARCH_GS/SWAPGS ; SIGRETURN IOPL/NT/VM ; permissions tgkill ; futex par tgid + GC ; robust list ; sigsuspend ; chemins/stat/getdents/socket/poll/altstack musl ; `restrict_limit` transactionnel | FS_BASE non rechargé au switch ; sigaltstack/red zone ignorés ; `privilege.rs` non intégré ; SIGTIMEDWAIT/SIGQUEUE partiels ; race signaux ; grant PID sans policy ; fuite quota port ; futex hors `USER_COPY_LOCK` |
| VFS/FS/volmgr — `strat9-kernel`, `strate-fs-abstraction`, `strate-fs-ext4`, `strate-fs-ramfs`, `strat9-fs-xfs`, `xfs-rs` | `perf-sec-fs.md` | revu/corrigé | `MAX_FDS` + resize fallible ; mount canonicalisé ; budgets ramfs ; `/dev/random` DRBG ; `/ipc` hors lock + caps admin ; caps `/dev/vmm-net` ; preflight superblock ext4 ; bounds parseurs XFS ; rename ramfs ; volmgr double release/refcounts | `ext4_rs` externe non durci ; pas de journaling ext4 ; serveurs ramfs/ext4 sans permissions par sender ; offsets partagés/state par file_id global ; chemins string ; claims input globaux ; procfs expose PIDs ; XFS désactivé/cassé |
| GUI — `strat9-kernel`, `fbsurface`, `ansi-sgr`, `vasistas-protocol`, `vasistas-core`, `vasistas-backend`, `vasistas-client`, `vasistas`, `lucarne`, `lucarne-theme`, `terminal-core`, `input-protocol`, `input-client`, `strate-input`, `strat9-keymap` | `perf-sec-gui.md` (et `gui-win95.md`) | revu/corrigé | Buffer client validé + accesseurs pixels `unsafe` ; `MAX_MESSAGE`/bornes input/chemin event ; géométrie/cursor ; clamp terminal + truecolor ; scrollbar Win95 ; ownership display atomique ; saturations fbsurface/damage | Révocation mapping client coopérative (quota pinning) ; identité PID/endpoint non liée ; data race `copy_visible` ; SGR partiel ; perte d'événements input ; `docs/CONSOLE_MODES.md` absent ; Win95 : 5 correctifs + 3 notes design |
| Init/config/console/admin/API/rendezlarjan/test silos — `strate-init`, `init-config`, `strate-console`, `strate-console-admin`, `strat9-components-api`, `rendezlarjan`, `silo-test`, `mem-test` | `perf-sec-system.md` | revu/corrigé | Grants strates validés + mode >9 bits rejeté ; renderer stride/geometry/UTF-8 ; auth `/srv/init` PID live ; reload cmdline/SID ; caps config ; Once/Barrier/threads ; bornes silos de test | Auth `/srv/init` approximée par PID ; stop silo multi-strate ; backoff inline ; `wait_for_service` séquentiel ; `CAPACITY=64` ; rendu zéro-copie dépend du backend ; `api` sans tests runtime |
| Réseau/services — `strate-net`, `dhcp-client`, `ping`, `telnetd`, `ice-candidate`, `udp-tool`, `strate-web-admin`, `strate-webrtc`, `strate-llm`, `strate-wasm` | `perf-sec-net.md` | revu/corrigé | Réparation merge/hardening strate-net (descripteurs, bulk, caps handles) ; web-admin getdents/slowloris/401/timeouts ; telnetd OOM/échappements ; ping UTF-8/ICE CSPRNG ; webrtc label/clock/token ; wasm iovecs/limites/fuel ; llm checkpoint/tokenizer | telnetd **non authentifié** TCP/23 auto-démarré ; web-admin HTTP clair + GET non auth ; mono-connexion ; WebRTC sans ICE/DTLS complet ; bulk ring confiance noyau ; wasm fuel remis à zéro par appel ; LLM charge tout le fichier |
| s9vm — `strat9-kernel`, `s9vm-tests`, `s9vm-guest`, `s9vm-console`, `s9vm-vmm` | `perf-sec-s9vm.md` | revu/corrigé | Permissions d'écriture EPT/NPT ; bornes GPA/linéaires et off-by-one ; prévalidation string INS ; CR8/TPR conversion + décodage ; offsets devices sans alias ; CPUID/timing/virtio/zeropage ; shadow interrupts SVM | Validation AMD-V matérielle non faite ; interception CR0/CR4 SVM partielle ; `PHYSICAL_ADDRESS_BITS=36` vs 48 ; reconfiguration queue virtio ; framing console coupé ; boot KVM non exécuté |
| Shell/composants/glue — `strat9-kernel`, `component`, `component-macro` | `perf-sec-shell.md` | revu/corrigé | Completion Unicode ; injection `watch` ; budget global d'étapes ; cp/mv streaming et erreurs ; redirections complètes ; validation NTP/hostname ; capture 4 MiB ; scan linker/macro composant ; `BOOT_ARGS` atomique | Aucune autorisation privilégiée shell ; kill/top sans garde ; `read_all` OOM restants ; échappement TOML ; `selftest.rs` orphelin ; lignes tronquées |
| Outillage/CI/QEMU/UEFI — `kernel-lock-tests`, `framebuffer-perf`, `elf-fuzz`, `elf-fuzz-fuzz` | `perf-sec-tools.md` | revu/corrigé | Injection shell QEMU/podman ; chemins root `/tmp` ; env publication ; fuite mot de passe/HMP demo VM ; broker Origin/token/nginx ; KVM/runner pinnés+vérifiés ; PVH/ESP/FAT bornés+atomiques ; flamegraph itératif ; harnais QEMU/selftest | `curl rustup` et mdbook non pinnés ; binaires `xorriso-win32` non audités ; token GitLab en CLI ; tests QEMU/KVM/demo/réseau réels non exécutés ; `pwsh`/`shellcheck` absents ; mot de passe VNC loggé |
| Harnais/extras — `bootloader-tests`, `kernel-l2-tests`, `kernel-lock-tests`, `s9vm-tests`, `s9vm-guest`, `strat9-fs-xfs`, `xfs-rs`, `component`, `component-macro`, `framebuffer-perf`, `elf-fuzz`, `elf-fuzz-fuzz` | tous les rapports ci-dessus | revu/corrigé (XFS hors manifeste) | Suites hôte ajoutées/restaurées (boot 467, L2 miroirs rwlock/flags, lock 4, s9vm 1472, tools 221+18, component 3+4, xfs-rs 31 en copie temporaire, framebuffer-perf 17, elf-fuzz 7) | Manifeste `xfs-rs`/`strat9-fs-xfs` cassé et exclu ; `elf-fuzz-fuzz` seulement `cargo check` ; guest/console/VMM compile-only ; runtime noyau/QEMU non couvert par les tests hôte |

## 3. Vérification

### 3.1 Résultats d'orchestration finale (consignés)

| Commande | Exit | Résultat |
| --- | --- | --- |
| `cargo make test-host` | 0 | OK |
| `cargo make ci-tests` | 0 | OK |
| `cargo make kernel-test-max` | 0 | OK |
| `cargo make kernel-profile` | 0 | OK |
| `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml` | 0 | OK (suite L2 complète) |
| `cargo check --manifest-path workspace/kernel/Cargo.toml --target x86_64-unknown-none` | 0 | OK (documenté dans les rapports) |
| check noyau riscv64 (`-Zjson-target-spec -Z build-std=... --target ../../targets/riscv64-strat9.json`) | 0 | OK (documenté arch/memory) |
| `cargo check --target x86_64-unknown-uefi -p strat9-bootloader` | 0 | OK (documenté boot) |
| `cargo make selftest-iso-uefi` | 0 | ISO produite, 67 518 464 octets (voir §4) |

### 3.2 Commandes et résultats capturés dans les rapports

| Domaine | Commande exacte | Exit | Résultat capturé |
| --- | --- | --- | --- |
| Boot hôte | `cargo test --manifest-path workspace/bootloader-tests/Cargo.toml --all-targets --all-features` | 0 | 467 tests passés |
| ABI/ELF | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-abi -p strat9-elf-core` | 0 | ABI 146 + elf-core 11 passés |
| Bootloader UEFI | `cargo check --target x86_64-unknown-uefi -p strat9-bootloader` | 0 | compile |
| Drivers | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p nic-queues -p net-core -p nic-buffers -p driver-net-proto -p intel-ethernet -p iwlwifi-ax201 -p e1000` | 0 | 70 passés |
| Bus drivers | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-bus-drivers` | 0 (avec stubs temporaires `strat9-syscall`) / 101 en baseline | 57 passés ; baseline bloquée par stubs syscall pré-existants |
| HW/BT/bus | `cargo test --manifest-path workspace/components/bt/strate-bt/Cargo.toml` ; `cargo test --manifest-path workspace/components/strate-bus/Cargo.toml` | 0 ; 0 | 78 passés ; 3 passés |
| HW ACPI/L2 ciblé | `cd workspace/kernel-l2-tests && cargo test --test acpi_tables --test kernel_volmgr --test framebuffer_gpu --test framebuffer_generic --test boot_graphics --test hardware_switch` | 0 | 5 + 20 + 70 + 72 + 10 + 4 passés |
| Mémoire hôte | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-slab-core -p alloc-freelist` | 0 | slab-core 10, alloc-freelist 8 passés |
| Mémoire L2 (harnais isolé) | `cargo test --target x86_64-unknown-linux-gnu --test buddy_allocator --test buddy_allocator_exhaustive --test boot_memory --test kernel_meminfo` et `cargo test --lib` | 0 | buddy 6, exhaustive 105 (+9 ignorés), boot_memory 23, meminfo 5, lib 45 passés |
| Arch/IOMMU | `cargo test --manifest-path workspace/components/strate-iommu/Cargo.toml --lib --target x86_64-unknown-linux-gnu` ; `... --target x86_64-unknown-none` ; kernel `cargo check --target x86_64-unknown-none` | 0 ; 0 ; 0 | 3 passés ; compile ; compile |
| RISCV | `cd workspace/kernel && cargo check -Zjson-target-spec -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem --target ../../targets/riscv64-strat9.json` ; idem `cargo build --lib` | 0 ; 0 | check + assemblage asm OK |
| Arch L2 | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test percpu_registry` ; `cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml` | 0 ; 0 | 51 passés ; 4 passés |
| IPC/silo | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-ipc-core` ; kernel check x86_64-none | 0 ; 0 | 30 passés ; compile |
| IPC L2 ciblé | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --lib --test kernel_channels --test kernel_pipes --test kernel_n1_semaphores --test kernel_sync_namespace` (workaround temporaire feature syscall reverted) | 0 | lib 41, channels 9, pipes 9, n1 6, sync_namespace 12 passés |
| Crypto/entropie/capacité | harnais hôte temporaires (reverted) | 0 | crypto/entropie 7 passés ; capacité 4 passés (test intersection corrigé, non relancé dans le harnais) |
| Process/sync | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml` ; `--test kernel_rwlock` ; `--test profiling` ; lock tests | 0 ; 0 ; 0 ; 0 | L2 complète OK ; 8 ; 59 ; 2 inline + 4 rwlock |
| Process ciblé | `--test trace_ring --test kernel_errlog --test kernel_sync_namespace` ; `--lib` | 0 ; 0 | 55 + errlog + 14 ; lib 46 |
| Process checks | kernel `cargo check --target x86_64-unknown-none` ; `--features selftest` | 0 ; 0 | compile ; compile |
| s9vm | `CARGO_TARGET_DIR=/tmp/opencode/s9vm-review-target cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --target x86_64-unknown-linux-gnu --all-targets --all-features` | 0 | 1472 passés, 0 échec |
| s9vm checks | kernel x86_64-none ; `cargo check --manifest-path workspace/guest/s9vm-guest/Cargo.toml --target x86_64-unknown-none` ; `cargo check -p s9vm-console -p s9vm-vmm --target x86_64-unknown-none` | 0 ; 0 ; 0 | compiles |
| Syscall/musl | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strat9-syscall -p musl-compat` | 0 | musl 48, dirent_wire 11, error_and_flags 8 passés |
| Syscall L2 ciblé | `--lib` ; `--test kernel_privilege` ; `kernel_errlog` ; `kernel_vfs_fd` ; `kernel_pipes` ; `kernel_channels` ; `kernel_n1_semaphores` ; `kernel_vfs_scheme` ; `kernel_sync_namespace` ; `trace_ring` ; `percpu_registry` ; `kernel_meminfo` ; `kernel_volmgr` | 0 (chacun) | 43, 23, 13, 14, 11, 9, 6, 7, 12, 55, 51, 5, 20 passés |
| Syscall L2 échecs | `--test kernel_rwlock` ; `--test profiling` ; full L2 | 101 ; 101 ; 101 | Échecs de compilation pré-existants des miroirs L2 à l'époque ; corrigés depuis, full L2 final exit 0 |
| FS composants | `cargo test --target x86_64-unknown-linux-gnu -p strate-fs-abstraction --all-features --lib --tests` ; `-p strate-fs-ext4 --lib` ; `-p strate-fs-ramfs --lib` ; bin checks | 0 ; 0 ; 0 ; 0 ; 0 | abstraction 47 (10+23+13+1), ext4 4, ramfs 13, bins compilent |
| FS bin all-targets | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p strate-fs-abstraction -p strate-fs-ext4 -p strate-fs-ramfs` | 101 | Conflit `alloc_error_handler`/`panic_impl` pré-existant des bins no_std |
| FS L2 ciblé | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test kernel_vfs_fd --test kernel_vfs_scheme --test kernel_volmgr --test kernel_pipes --test kernel_vfs_mount --test kernel_vfs_ramfs --test kernel_vfs_pty` | 0 | 68 passés (17+7+22+13+3+5+1) |
| XFS | `cargo test --manifest-path workspace/components/strate-fs-xfs/xfs-rs/Cargo.toml --lib` ; copie temporaire avec path dep | 101 ; 0 | manifeste cassé/exclu ; 31 passés en copie temporaire |
| GUI packages | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p fbsurface -p ansi-sgr -p vasistas-protocol -p vasistas-core -p vasistas-backend -p vasistas-client -p input-protocol -p input-client -p lucarne-theme -p strat9-keymap -p terminal-core -p lucarne -p vasistas -p strate-input` | 0 | tous passés (ex. fbsurface 51+164, vasistas-protocol 28, core 65, backend 60, client 24, lucarne-theme 49, terminal 9, strate-input 10) |
| GUI L2/checks | `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test framebuffer_gpu --test framebuffer_generic --test boot_graphics` ; `cargo check -p vasistas --target x86_64-unknown-none` ; rustc test `vasistas_state.rs` | 0 ; 0 ; 0 | 70 + 72 + 10 passés ; compile ; 1 passé |
| GUI Win95 | `cargo test -p lucarne-theme -p lucarne` ; `cargo check -p lucarne --target x86_64-unknown-none` ; `cargo fmt --check -p lucarne -p lucarne-theme` | 0 ; 0 ; 0 | 51 + 7 passés ; compile ; fmt OK |
| System | `cargo test --target x86_64-unknown-linux-gnu --all-targets --all-features -p init-config -p rendezlarjan -p strat9-components-api -p strate-init -p strate-console -p strate-console-admin` | 0 | init-config 55+151, rendezlarjan 7, api 0, init 3, console 3, console-admin 3 passés |
| System no_std | `cargo check --target x86_64-unknown-none -p strate-init -p init-config -p strate-console -p strate-console-admin -p strat9-components-api -p rendezlarjan -p silo-test -p mem-test` | 0 | compile |
| Net libs | `cargo test --target x86_64-unknown-linux-gnu --all-features -p strate-net --lib` (-p strate-web-admin/strate-webrtc/strate-llm/strate-wasm/ice-candidate) | 0 (chacun) | 56, 2, 4, 2, 4, 3 passés |
| Net checks | `cargo check --target x86_64-unknown-linux-gnu -p ...` ; `cargo check --target x86_64-unknown-none -Z build-std=core,alloc -Z build-std-features=compiler-builtins-mem -p ...` | 0 ; 0 | host + no_std compiles (warnings LLM pré-existants) |
| Shell | `cargo test --manifest-path workspace/kernel/libs/component-macro/Cargo.toml` ; `.../component/Cargo.toml` ; `cargo test --manifest-path workspace/kernel-l2-tests/Cargo.toml --test shell_core` ; `--lib` | 0 ; 0 ; 0 ; 0 | 3 ; 4 ; 12 ; 42 passés |
| Shell checks | kernel check `--features selftest` ; `--target x86_64-unknown-none` ; lock tests | 0 ; 0 ; 0 | compiles ; 4 passés |
| Tools Python | `python3 -B -m unittest discover -s tools/scripts/tests -p 'test_*.py' -v` ; `cargo make test-uefi-tools` ; `python3 -B -m unittest discover -s tools/bt-dump/windows -p 'test_*.py'` | 0 ; 0 ; 0 | 221 ; 221 ; 18 passés |
| Tools Rust | `cargo test --manifest-path tools/framebuffer-perf/Cargo.toml --quiet` ; `cargo test --manifest-path tools/elf-fuzz/Cargo.toml --quiet` ; `cargo check --manifest-path tools/elf-fuzz/fuzz/Cargo.toml --quiet` ; `cargo test --manifest-path workspace/kernel-lock-tests/Cargo.toml --quiet` | 0 ; 0 ; 0 ; 0 | 17 (+1 doc ignoré) ; 7 ; check OK ; 4 passés |
| Tools syntax | `bash -n $(find tools scripts -name '*.sh' -type f \| sort)` ; parse AST Python/YAML/TOML ; `make -n kernel` ; dry-run `discover-components.sh` ; `fetch-rom.sh` | 0 (chacun) | OK ; scripts/python/YAML/TOML valides ; `workspace/kernel` ; Makefile inchangé ; assets vérifiés |
| Tools absents | `command -v shellcheck` ; `command -v pwsh` | 1 ; 1 | non installés, non exécutés |

Note : plusieurs rapports ont été rédigés sur des branches parallèles avant l'intégration ; leurs
échecs 101 (stubs `strat9-syscall`, miroirs L2 `kernel_rwlock`/`profiling`, bins no_std) sont
consignés comme pré-existants/hors périmètre. Les résultats finaux d'orchestration (§3.1)
établissent `cargo make test-host`, `cargo make ci-tests`, `cargo make kernel-test-max`,
`cargo make kernel-profile` et la suite L2 complète à exit 0.

## 4. Runtime QEMU/UEFI

- `cargo make selftest-iso-uefi` : **succès, exit 0**, ISO UEFI produite (67 518 464 octets).
- Boot QEMU réel via `qemu-selftest.sh --skip-build --timeout 120` : **PASS**
  (`SELFTEST-HARNESS RESULT: PASS (2 expected results, orchestrator complete, QEMU exit 0)`),
  marqueur `[selftest] orchestrator done` atteint, aucune ligne `FAIL` dans le log série,
  `[sched][test] summary ... fail=0 overall=PASS`, self-tests ABI/errno/process-id/time/silo
  et `[selftest][strate]` tous PASS.

### Défauts runtime réels trouvés et corrigés pendant cette validation

Commits `b061aeef` (`fix(kernel): correct runtime regressions found by UEFI selftest boot`) :
1. `arch/x86_64/tss.rs` : lecture/écriture `RSP0` volatile sur un champ non aligné de
   `TaskStateSegment` (`repr(C, packed(4))`) — UB de précondition d'alignement ; remplacée par
   des déplacements non alignés en asm (`load_rsp0_slot`/`store_rsp0_slot`).
2. Instrumentation lockdep manquante dans `schedule_on_cpu`/`yield_dead_task` (acquire/release
   ajoutés autour du scheduler local).
3. `hardware/nic/hotplug.rs` : boucle d'attente HPET (`delay_ms(500)`) du kthread hotplug
   monopolisant le CPU0 (tâches Ring 0 non préemptées) ; remplacée par
   `sleep_current_task_ticks` + `yield_task`.
4. `process/sched_classes/{fair,real_time}.rs` : `enqueue` laissait tomber les tâches lorsqu'un
   remappage dynamique de table de classes routait une politique Fair/Idle/RT vers une autre
   classe ; fallback nice 0 / priorité RT minimale.
5. `process/scheduler.rs` (et `runtime_ops.rs`) : validation d'invariants scheduler sujette à
   courses inter-CPU (snapshots `try_lock` indépendants) ; remplacée par une validation
   sérialisée sous `GLOBAL_SCHED_STATE`.

Commit `009f669a` (`test(selftest): make task-exit and IPC handoff checks SMP-safe`) :
6. `ipc/test.rs` : course de teardown de port dans le selftest IPC (le sender sortait et
   détruisait le port avant consommation par le receiver en SMP) ; ajout du handshake
   `TEST_RECV_DONE` et sécurisation des checks task-exit/selftest.

Commits `96a09cb7` et `8a16609f` (cause racine et complétion du self-test) :
7. **Corruption mémoire `vfs-ops-test`** : `vfs/pipe.rs` stockait `[u8; 65536]` inline dans
   `PipeInner` ; `Pipe::new` matérialisait ~192 Kio de temporaire sur la pile noyau de 64 Kio
   de la tâche test, écrasant les pages physiques adjacentes (`Arc<Task> strong=0`, slab
   `free_head` nul, panic buddy frame 0x0). Le tampon est désormais un `Vec<u8>` alloué sur le
   tas (frame de `Pipe::new` ramenée à ~1 Kio).
8. `process/scheduler/runtime_ops.rs` : `finish_switch` exécute `cleanup_task_resources` et
   `flush_deferred_silo_cleanups` pour les tâches mortes, y compris le self-kill par signal,
   permettant aux stops de silo (`SIGTERM`) d'atteindre `Stopped`.

Commit `234db7f4` (`test(selftest): align ABI, errno, identity and time checks with current ABI`) :
9. Self-tests alignés : `IpcMessage` 1024 octets et `ABI_VERSION_MINOR=5`,
   `SyscallError::NotSupported=-95`, validation des pointeurs user de `clock_gettime`
   (`EFAULT`), restauration des creds après `setuid`, `setpgid` du session leader (`EPERM`
   POSIX), extraction de label `/srv/strate-fs-*`, module `virtio_rng` du harnais
   `s9vm_emulate`.

### Runtime restant

- Aucun blocage restant dans le self-test UEFI TCG courant (`SELFTEST-HARNESS RESULT: PASS`).
- Restent non exécutés : boot QEMU/KVM matériel hors self-test TCG, nidification s9vm
  matérielle, runtime RISC-V userspace/QEMU, et `shell-util-test` explicitement sauté
  (module orphelin).

## 5. Registre des risques résiduels (top ~10, par sévérité)

### Critique / Élevé
1. **Crypto/CMOD** : vérification Ed25519 désactivée (blocage dépendance/toolchain) ;
   `verify_signature` est fail-closed et rejette donc tous les CMOD signés, et le chargement
   ELF de modules n'authentifie aucune signature ; les métadonnées CMOD hors payload signé.
2. **FS externe ext4** : `ext4_rs` fait confiance aux métadonnées disque inode/extent/
   répertoire/journal ; un superblock valide forgé peut paniquer/boucler dans la dépendance.
   Ext4 sans journaling ni ordre d'écriture crash-consistent.
3. **Exposition réseau** : `telnetd` non authentifié sur TCP/23, auto-démarré dans l'image ;
   `strate-web-admin` en HTTP clair sans TLS, GET télémétrie non authentifiés, une seule
   connexion à la fois.
4. **W^X / exécution** : `sys_mmap`/`sys_mprotect`/stack exécutable acceptent RWX (seul le
   parseur ELF rejette W+X) ; `R_X86_64_IRELATIVE` appelle un résolveur utilisateur en Ring 0
   sans gate effectif (`unsafe_ifunc_ring0` non appliqué).
5. **Modèle de sécurité IPC/silos** : coloration IPC (`IpcLabel`/Biba/familles) uniquement
   typée, jamais appliquée ; `privilege.rs` non intégré aux `Task`/syscalls ; shell Ring 0
   sans autorisation privilégiée ; grants de handles sans plafond de silo.
6. **DMA/IOMMU/TLB** : `DmaMapper::translate`/`KernelDma::map` retombent silencieusement en
   physique si `map_auto` échoue (fail-open) ; activation VT-d/QI/IRTE jamais validée
   matériellement (IR compile-time désactivé, scalable rejeté) ; TLB/SMP runtime non validé.
7. **Runtime noyau/QEMU** : self-test UEFI TCG validé PASS (corrections pipe/scheduler/ABI
   incluses, aucun blocage restant) ; boot QEMU/KVM matériel hors self-test, nidification s9vm
   matérielle et runtime RISC-V userspace/QEMU non testés ; `shell-util-test` reste sauté.
8. **Frontière user/kernel** : `user_fs_base` jamais rechargé au changement de tâche ;
   `signal_actions` mutées sans verrou (`SyncUnsafeCell`), `sigaltstack` ignoré et red zone
   x86 non réservée ; course CR3/profiling.
9. **GUI coopérative / permissions FS composants** : révocation mapping client absente côté
   serveur (pinning/quota bypass), identité PID/endpoint non liée (usurpation focus/ports),
   `copy_visible` lit une mémoire partagée en data race formelle ; serveurs ramfs/ext4 ne
   vérifient pas uid/gid/mode per-sender.
10. **Chaîne d'outillage** : scripts `curl https://sh.rustup.rs | sh` non épinglés, mdbook/refs
    mutables, binaires `xorriso-win32` non audités, token GitLab en CLI ; tests réels QEMU/KVM,
    broker/nginx, PowerShell, réseau TAP et provisioning Proxmox non exécutés.

### Moyen (regroupés)
- Drivers : SNonce iwlwifi déterministe, AES table non constant-time, secrets non zeroïsés,
  fuites DMA au teardown, timeout reset e1000 non signalé.
- VFS/FS : permissions par sender absentes, offsets partagés/keying `file_id` global,
  résolution de chemins relative à une string, claims input globaux, procfs sans hidepid,
  XFS manifeste cassé/code incomplet.
- s9vm : validation AMD-V/KVM réelle absente, interception CR0/CR4 SVM partielle,
  `PHYSICAL_ADDRESS_BITS=36` vs GPA 48 bits.
- Réseau : WebRTC sans ICE/DTLS complet, confiance bulk ring kernel, fuel WASM réinitialisé
  par appel, LLM charge tout le checkpoint.
- Shell/système : `kill`/`top` sans garde critique, `read_all` OOM restants, auth `/srv/init`
  par PID, stop silo multi-strate, `CAPACITY=64`, backoff inline.

## 6. Liste des fichiers de rapport

| Fichier | Périmètre (une ligne) |
| --- | --- |
| `docs/reviews/perf-sec-arch.md` | Architecture x86_64/riscv64, HAL, VGA, VT-d, composant `strate-iommu`. |
| `docs/reviews/perf-sec-boot.md` | Bootloader UEFI, ABI de handoff, ELF, FAT32/TOML/DTB, KASLR, `bootloader-tests`. |
| `docs/reviews/perf-sec-drivers.md` | Bus, NIC core/buffers/queues/proto, e1000, intel-ethernet, iwlwifi, sécurité WPA2. |
| `docs/reviews/perf-sec-fs.md` | VFS noyau, abstraction FS, ext4, ramfs, XFS/xfs-rs, volume manager. |
| `docs/reviews/perf-sec-gui.md` | Framebuffer, fbsurface, ANSI/SGR, Vasistas, Lucarne, terminal, input/keymap. |
| `docs/reviews/perf-sec-hw.md` | Matériel noyau (stockage/USB/vidéo/NIC/timers), ACPI, `strate-bus`, `strate-bt`. |
| `docs/reviews/perf-sec-ipc-silo.md` | IPC/ipc-core, capacités, silos, namespace, audit, crypto, entropie. |
| `docs/reviews/perf-sec-memory.md` | Mémoire/buddy/heap/vmalloc/address spaces, DMA, TLB, paging riscv, slab/freelist. |
| `docs/reviews/perf-sec-net.md` | `strate-net`, netutils (DHCP/ping/telnetd/ICE/UDP), web-admin, WebRTC, LLM, WASM. |
| `docs/reviews/perf-sec-proc.md` | Processus, scheduler, sync, async_io, ostd, errlog, profiling, trace, log, temps, power. |
| `docs/reviews/perf-sec-s9vm.md` | Virtualisation s9vm (VMM/SVM, MMU/EPT/NPT, devices, firmware, virtio) + guest/tests/console/vmm. |
| `docs/reviews/perf-sec-shell.md` | Shell Chevron, commandes, init composants, macro composant, glue noyau. |
| `docs/reviews/perf-sec-syscall.md` | Frontière syscall, privilèges, compatibilité musl et wrappers `strat9-syscall`. |
| `docs/reviews/perf-sec-system.md` | Init/init-config, console/console-admin, API composants, rendezlarjan, silos de test. |
| `docs/reviews/perf-sec-tools.md` | Outillage build/test, CI, Makefile, scripts QEMU/UEFI/réseau/demo, `kernel-lock-tests`. |
| `docs/reviews/gui-win95.md` | Revue produit associée Win95 (lucarne/lucarne-theme) — hors ensemble perf-sec. |

### Couverture des crates — écarts constatés

Tous les 57 members du workspace et les crates hors members (`bootloader-tests`,
`kernel-l2-tests`, `kernel-lock-tests`, `s9vm-tests`, `s9vm-guest`, `component`,
`component-macro`, `strat9-fs-xfs`, `xfs-rs`, `framebuffer-perf`, `elf-fuzz`,
`elf-fuzz-fuzz`) sont inclus ci-dessus. Deux noms de package n'étaient pas cités
explicitement dans les rapports d'origine : `strat9-fs-xfs` (référencé par le répertoire
`strate-fs-xfs`, contenu XFS bien revu) et `elf-fuzz-fuzz` (seule la commande
`cargo check --manifest-path tools/elf-fuzz/fuzz/Cargo.toml` figure dans `perf-sec-tools.md`).
