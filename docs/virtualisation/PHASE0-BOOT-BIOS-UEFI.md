# s9vm, phase 0 : démarrer un OS invité en BIOS ou en UEFI — plan v2

Document de travail autonome pour un LLM de codage. Base : branche `feat/s9vm-websocket`, commit `46b2d534`, 2026-12-30 ; relu sur `main` `52f48951` (identique pour `s9vm`). Plusieurs points marqués bloquants sont **partiellement implémentés** : relire le code avant de coder, ne pas refaire l'existant.

## 0. Mode d'emploi

### 0.1 Mission

Rendre s9vm capable de démarrer un OS x86 **non modifié** depuis un disque ou un ISO : **SeaBIOS** pour le BIOS hérité, **OVMF** pour l'UEFI, piloté par le daemon `s9vm-vmm`. Hors périmètre : console graphique, virtio-gpu/input, migration, passthrough, Secure Boot, TPM. Preuve par **port série, debugcon** et compteurs, pas par l'écran.

Choix de firmware, figé : **SeaBIOS 1.17.0** seul BIOS, **OVMF** seul firmware UEFI. Pas de Bochs BIOS, coreboot, LinuxBoot ni firmware VMware : SeaBIOS couvre IDE, ATAPI, virtio-blk et fw_cfg ; Bochs BIOS n'a ni virtio ni CD moderne ; coreboot n'est qu'une initialisation matérielle sans services BIOS.

### 0.2 Inspiration ESXi 9.1, sans recopie

Le dépôt `C:\src\reverse-esxi9` contient le désassemblage du monitor ESXi 9.1 (`monitor/disasm/`, `monitor/{vmcs,fields}.txt`) et des analyses (`ADMIN-LINUX-VMM-ANALYSE.md` §8, `S9VM-vs-ESXI9-VMM-COMPARE.md`, `TIMER-HRTIMER-STRAT9-vs-ESX.md`).

- **Interdit** : coller des octets, du pseudo-code décompilé ou une traduction ligne à ligne du binaire ESXi dans les sources (binaire propriétaire Broadcom, noyau GPLv3). Le blob est de surcroît inexploitable : adresses fixes, `call rel32` non résolus.
- **Autorisé** : réimplémenter le **comportement** observé, à partir des spécifications publiques (SDM Intel, APM AMD, SeaBIOS, OVMF, KVM). Les adresses ESX servent de preuves et d'oracle dans les commentaires de conception et les tests.
- Les seules reprises directes sont des faits imposés par le matériel (encodage des champs VMCS, raisons d'exit, MSR) et des réglages factuels (gap/fenêtre PLE).
- **Piège de transcription** : `ADMIN-LINUX-VMM-ANALYSE.md` §8.3 décale quatre champs de sortie. Les valeurs SDM, celles de `control.rs`, sont les bonnes : `EXIT_INTERRUPT_INFO=0x4404`, `EXIT_INTERRUPT_ERROR_CODE=0x4406`, `IDT_VECTORING_INFO=0x4408`, `IDT_VECTORING_ERROR_CODE=0x440A`, `EXIT_INSTRUCTION_LENGTH=0x440C`, `EXIT_INSTRUCTION_INFO=0x440E`.

Récapitulatif de ce qui est repris d'ESX : cache de VMCS et VPID/INVVPID (§L1.0), réinjection par `IDT_VECTORING_INFO` et types d'événements (§L0.4), MSR par défaut en exit et bascule matérielle des MSR (§L0.5), TSC offset et temps mural séparé (§L0.6), sortie E/S par défaut et progression `REP` (§L0.7), PLE (§L1.3), NMI (§L1.4). Non repris en phase 0 : APICv/VID/posted, PML/A-D, TDX/SGX, nested, hypercall/backdoor VMware, vendeur CPUID VMware, architecture monitor/VMkernel séparée. Les lots BIOS, ACPI, OVMF et IDE n'ont **aucun** équivalent ESX dans le dépôt : ils restent fondés sur SeaBIOS, OVMF et le SDM.

### 0.3 Niveaux de preuve et règles

`[V]` lu dans le code du dépôt ; `[S]` source amont ; `[H]` à confirmer avant de coder dessus.

1. Lire `CLAUDE.md` (racine et `strat9-os/`). `#![no_std]`, `// SAFETY:` sur chaque `unsafe`, types de `crate::sync`, `#[repr(C)]` sur l'ABI.
2. Un lot = une branche, des commits, une barrière de tests. Ne pas commencer un lot tant que la barrière du précédent n'est pas verte.
3. Aucune E/S bloquante, aucune allocation non bornée dans `run_vcpu` : il tourne IRQ masquées et préemption bloquée (`vm.rs:4702`, `:4724`) [V].
4. Ne jamais tenir `WORLDS` pendant une copie ou une E/S. Ordre : `WORLDS` → `runtime` → `apic`. `deliver_guest_ipi` est appelé hors verrous (`vm.rs:2433-2438`) [V].
5. Toute donnée invitée est hostile : longueurs, GPA, index, chaînes virtio, PRDT.
6. Les modules purs restent testables sur l'hôte (`workspace/s9vm-tests`, compilation par `#[path]`). Y ajouter chaque nouveau module pur.
7. ABI append-only. Ne pas créer de trait à une seule implémentation. Pas de ligne de signature d'outil dans les commits.
8. Toute fonctionnalité annoncée par CPUID a un handler d'exit, ou n'est pas annoncée.
9. Aucun code ESX recopié ; toute référence à une adresse du monitor reste un commentaire ou une preuve de test.

### 0.4 Cible graduée

| Rang | Invités | Lot |
|---|---|---|
| A | FreeDOS, memtest86+, chargeurs, petits OS BIOS | L4 |
| B | Linux 64 bits BIOS, *BSD | L6 |
| C | Linux/BSD en UEFI | L7 |
| D | OS 32 bits, ReactOS, Haiku | L8 |
| E | Windows 10 (hors phase 0) | après L8 |
| Exclu | Windows 11 sans contournement, macOS | — |

## 1. État vérifié

### 1.1 Briques existantes à réutiliser

VT-x et AMD-V derrière `HwVcpu` (`backend.rs:124-542`) et `run_vcpu` (`vm.rs:1938`, `:4679`) ; unrestricted guest (`vcpu.rs:1448`) ; `wait_until_deadline` (`vm.rs:4596`) ; modèles PIC, IOAPIC, LAPIC, PIT, RTC, HPET, UART, 8042, FDC, DMA ; `fw_cfg` avec fichiers (`fwcfg.rs:254`) ; SeaBIOS+SeaVGABIOS embarqués (`firmware.rs:104-111`), déjà démarrés dans la boucle `dosboot.rs` ; PCI mécanisme #1, BAR, MSI-X, virtio-pci, pont `0x1237` (`pci.rs:1738-1757`) ; virtio-blk/net/console/rng/balloon/vsock ; alias mémoire (`vm.rs:458`) ; tables ACPI de base (`acpi.rs`), DSDT vide ; `OpenFile::pread/pwrite/size/sync` (`vfs/file.rs:128-184`). Des modèles APICv existent déjà (`apicv.rs`, `apicv_vmx.rs`, `vcpu.rs::apicv_plan`) mais ne sont pas un prérequis de phase 0.

Déjà présents, à ne pas refaire : VPID activé (`vcpu.rs:512-521,1450-1451`), `INVEPT` conditionnel (`vm.rs:2053-2058`), `tsc_offset` par vCPU et syscall 604 (`vm.rs:5120-5128`), PLE activé si la capacité existe (`vcpu.rs:1453-1454`), `IA32_APIC_BASE` émulé (`msr.rs`), réinjection d'événements et `ensure_event_slot` (`vcpu.rs:893-907,1781-1793`), NMI de base (`pending_nmi`, `inject_nmi`, livraison avant entrée). Les lots ci-dessous couvrent seulement ce qui manque et les tests correspondants.

### 1.2 Bloquants et bugs

| # | Constat | Preuve | Lot |
|---|---|---|---|
| B1 | Le daemon ne charge que des ELF ≤ 1 Mio, tables d'identité fixes de 4 Mio ; ACPI, disque et boot params existent par syscalls séparés, mais aucun chemin firmware/disque au reset ni RAM > 1 Gio | `s9vm-vmm/src/main.rs:261,281-283,1559-1598` | L3 |
| B2 | `HLT` termine la VM (`STOPPED`) | `main.rs:2267-2292` | L1 |
| B3 | Deux boucles vCPU : `run_vcpu` et celle de `dosboot.rs`, VT-x seule | `dosboot.rs:783`, `:2998` | L4 |
| B4 | `CR0/CR4_GUEST_HOST_MASK` et shadows à 0 ; `MOV CR4` invité sans VMXE lève #GP sur Intel | `vcpu.rs:1206-1209` | L0 |
| B5 | `validate()` refuse `LME=1` avec `PG=0` et tourne à chaque tranche | `guest.rs:649-652`, `vm.rs:2031` | L0 |
| B6 | `validate()` impose base 0/limite 4 Gio à DS/ES/SS en mode long | `guest.rs:667-677` | L0 |
| B7 | CPUID n'annonce ni PSE ni PGE | `cpuid.rs:292-305` | L0 |
| B8 | OSXSAVE publié dès que l'hôte et XCR0 le permettent (`enable_xsave_avx`), pas selon `CR4.OSXSAVE` invité | `cpuid.rs:429-431`, `machine.rs:196-209` | L0 |
| B9 | `pending_vector` choisit le vecteur le plus bas | `apic.rs:449-453` | L0 |
| B10 | Conversion cycles→ticks tronquée à chaque appel dans `machine.rs` (PIT/HPET/timer) ; le RTC a déjà son reste interne | `machine.rs:271-313`, `rtc.rs:296-298,394-414` | L0 |
| B11 | Temps compté seulement dans l'invité, chaque vCPU avance les horloges communes | `vm.rs:2213-2227` | L0 |
| B12 | `complete_exit` écrit RAX entier, même pour `OUT` | `vm.rs:5007` | L0 |
| B13 | Accès 16/32 bits à un périphérique 8 bits refusé | `emulate.rs:1651`, `:1748-1769` | L0 |
| B14 | `WRMSR` refusé → exit de politique, avance 0 | `emulate.rs:1980`, `main.rs:1262` | L0 |
| B15 | Lectures de MSR non modélisés non interceptées | `msr.rs:48-52` | L0 |
| B16 | Livraison PIC figée : `legacy_pic` ou vecteur dans l'IRR LAPIC (ignore < 16) | `emulate.rs:2411-2465`, `apic.rs:442` | L1 |
| B17 | Port `0x61` absent | `emulate.rs:1135-1156` | L2 |
| B18 | FADT annonce PM1a `0x600` et timer PM `0x608`, aucun port ne répond | `acpi.rs:199-203` | L2 |
| B19 | DSDT de 7 octets | `acpi.rs:237` | L6 |
| B20 | Pas de PIIX3/PM PIIX4 | `pci.rs:1788-1802` | L2 |
| B21 | Reset non traité dans `run_vcpu` | `dosboot.rs:3231` seul | L2 |
| B22 | Disque en `Vec<u8>`, 16 Mio au plus | `virtio_blk.rs:153`, `abi/src/vmm.rs` | L5 |
| B23 | Quota fixe 262 144 pages (1 Gio) | `vm.rs:98` | L3 |
| B24 | Budget virtio-blk partagé : dépassement rend la chaîne avec longueur 0, sans statut | `virtio.rs:86-107`, `virtio_blk.rs:433-441` | L5 |
| B25 | Décodeur limité (`mov`, `movzx/sx`, `cmp/test`) ; `REP`/`LOCK` refusés | `decode.rs:252-289` | L2 |
| B26 | Premier `RUN` sans segments : mode réel plat, base CS 0 | `guest.rs:515-547` | L3 |
| B27 | PM/PCI, `INVD`, `VMCALL`, commutation de tâche non traités | `vm.rs:2253-2261`, `:1800-1808` | L0/L8 |
| **B28** | Réinjection `IDT_VECTORING_INFO` et garde `ensure_event_slot` déjà écrites (`vcpu.rs:893-907,1781-1793`), mais la réinjection n'a pas de test et l'ordre événement réinjecté > NMI > PIC > LAPIC n'est pas formalisé ni testé | `vcpu.rs` | L0 |
| **B29** | `IA32_APIC_BASE` (0x1B) est déjà émulé (`msr.rs:74-75,153-160,380-398,533-541`), mais son bit enable n'est pas consulté par la livraison PIC/ExtINT et il n'a pas de test de bout en bout | `msr.rs`, `emulate.rs:2411-2465` | L0/L1 |
| **B30** | NMI partiellement câblé (`pending_nmi`, `inject_nmi`, `NMI_EXITING`, livraison avant entrée), mais pas de blocage NMI jusqu'à IRET ni de NMI window / `virtual NMIs`, et pas de test de réveil HLT à IF=0 | `vm.rs:776-777,2133-2139`, `vcpu.rs:825-840,1423` | L1 |
| **B31** | VPID activé et `INVEPT` conditionnel, mais chaque `RUN` fait encore `VMCLEAR`+`VMPTRLD` et réécrit tous les champs VMCS | `vcpu.rs:512-521,1248,1450-1451`, `vm.rs:2053-2064,2509` | L1 |
| **B32** | TSC invariant et feuilles `0x15/0x16` publiés en permanence ; `tsc_offset` par vCPU existe (syscall 604) mais aucun test n'impose la cohérence hôte/offset ni la condition d'invariance | `cpuid.rs:165,691-693`, `vm.rs:5120-5128` | L0 |
| **B33** | PLE activé si la capacité existe, mais `PLE_WINDOW` reste fixe à `0xEA60`, non recalibré sur le TSC, et aucune boucle `pause` n'est testée | `vcpu.rs:1216-1218,1453-1454` | L1 |
| **B34** | x2APIC et TSC-deadline sont annoncés par défaut et interceptés, mais le contrat « annoncé → handler » n'est écrit nulle part et aucune matrice de test ne le vérifie | `cpuid.rs:281-289`, `emulate.rs:1971-2019` | L0 |

## 2. Architecture cible

### 2.1 Une machine « PC i440FX »

i440FX + PIIX3 + PIIX4, pas Q35 : le pont `0x1237` et SeaBIOS/OVMF sont déjà reconnus ; OVMF s'arrête sur `ASSERT` si l'ID du pont hôte est inconnu. Bus 0 : `00.0` 8086:1237 i440FX (PAM `0x59-0x5F`) ; `01.0` 8086:7000 PIIX3 ISA (PIRQ `0x60-0x63`, ELCR `0x4D0/0x4D1`) ; `01.1` 8086:7010 IDE ; `01.3` 8086:7113 PIIX4 PM (`PMBA` reg `0x40`, `PMREGMISC` reg `0x80`, bit `PMIOSE`, IRQ 9) ; `02.0` réservé VGA ; `03.0+` virtio. La fonction PM doit être en `(0,1,3)` pour OVMF. Les slots virtio du profil `Pc` ont leurs propres constantes.

### 2.2 Carte mémoire

`0x0` RAM basse 640 Kio ; `0xA0000` fenêtre VGA (RAM simple) ; `0xC0000` ROM/firmware inscriptible ; `0x10_0000` RAM jusqu'à min(RAM, 0xC000_0000) ; trou PCI `0xC000_0000` ; IOAPIC `0xFEC0_0000`, HPET `0xFED0_0000`, LAPIC `0xFEE0_0000` non mappés (émulés par exit) ; OVMF 4 Mio à `0xFFC0_0000` (ou SeaBIOS 256 Kio à `0xFFFC_0000`) ; reste de la RAM à `0x1_0000_0000`. `PHYSICAL_ADDRESS_BITS = 36` borne la RAM à moins de 64 Gio.

### 2.3 Flux d'exécution

```text
tâche noyau vCPU
  └─ execute_one_run
       └─ run_vcpu ──► SliceOutcome
            ├─ Expired  → yield
            ├─ Halted   → dort jusqu'à échéance ou réveil
            ├─ Reset    → réinitialise la machine
            ├─ PowerOff → STOPPED, réveil du daemon
            └─ Policy   → exit au daemon (ELF historiques seulement)
tâche noyau E/S (une par monde avec disque)
  file bornée ► BlockBackend ► copie RAM invitée ► complétion ► réveil vCPU
```

En profil `Pc`, aucun exit de politique en fonctionnement normal. Tout exit non géré est journalisé et traité par défaut (lecture : tout à 1 ; écriture : ignorée ; #GP si architected), jamais renvoyé au daemon.

## 3. Crates et code tiers

| Besoin | Décision |
|---|---|
| Décodeur x86 | **`iced-x86` 1.22.0**, MIT, `no_std` + `decoder` + `instr_info`, sans `std`. **Décodeur seulement, pas émulateur** : il rend opcode, longueur, opérandes, registre et déplacement ; s9vm applique la sémantique et calcule les drapeaux (ou injecte #UD). Utilisé **uniquement** quand `decode.rs` répond `Unsupported`, sur le chemin MMIO. Préchauffage dans `s9vm::init()`. Si le noyau grossit de plus de 1 Mio : `no_vex`, `no_evex`, `no_xop`, `no_d3now` |
| BIOS | SeaBIOS 1.17.0 (LGPLv3+) |
| UEFI | OVMF (BSD-2-Clause-Patent), `OvmfPkgX64`, 4 Mio, sans SMM ni Secure Boot |
| ACPI statique | garder `acpi.rs` |
| AML | ASL précompilé par `iasl`, `.asl`/`.aml` commités avec SHA-256 |
| Plan B DSDT dynamique | `acpi_tables` 0.2.1, seulement si nécessaire |
| `vm-superio`, `linux-loader`, `virtio-queue`, `vm-memory` | non, équivalents déjà présents |
| `bitflags`, `smallvec`, `heapless`, `zerocopy` | déjà dans le noyau |

À lever avant L2 (V1) : `iced-x86` compile pour la cible noyau et le nightly épinglé ; taille ajoutée ; allocation au premier décodage. Consigner origine, options et empreinte dans `assets/firmware/README.md`.

## 4. Contrats

- **Traits existants** : `VcpuOps` (+ injection d'événement), `GuestContext` (+ `segment_base`, `cpu_mode`), `PhysMemory`, `QueueMemory`, `RomMemory`, `BiosDisk`, `BiosMemory`. Ne pas transformer `Devices` en `Vec<Box<dyn Device>>`.
- **`BlockBackend`** (`s9vm/block.rs`, pur) : `sectors`, `read_only`, `read`, `write`, `flush`, erreurs `OutOfRange/ReadOnly/Io`. Implémentations : `RamDisk` (tests), `VfsDisk` (`s9vm/block_vfs.rs`, hors module pur, boucle sur lectures courtes), mock de test.
- **`TickScaler` / `ClockedDevice`** (`s9vm/clock.rs`, pur) : report du reste en u128, `advance_ticks`, `ticks_to_interrupt`. LAPIC garde son report et expose `cycles_to_interrupt(tsc_hz)`.
- **Événements** : remplacer `inject_exception` par
  ```rust
  pub enum EventKind { External, Nmi, HardwareException, SoftwareException }
  /// # Safety: contrôle chargé, invité non courant.
  unsafe fn inject_event(&mut self, kind: EventKind, vector: u8, error: Option<u32>) -> Result<(), VcpuError>;
  ```
  Types 0/2/3/6 de `VM_ENTRY_INTR_INFO`. Code d'erreur seulement pour une exception qui en porte un et si `CR0.PE=1`. Ne jamais injecter si `IDT_VECTORING_INFO` est valide. AMD : `inject_exception` existe ; Intel : généraliser `inject_general_protection`.
- **État** : `SliceOutcome { Expired, Policy, Halted { deadline_ns: Option<u64> }, Reset, PowerOff }` ; `BootState { Registers, Reset }` ; `MachineProfile { Direct, Pc }`. `Direct` reste strictement identique, hors corrections L0. `GuestState::reset()` : mode réel, `CS=F000`, base `0xFFFF_0000`, `RIP=0xFFF0`, `RDX`=signature.
- **État par vCPU** : `IA32_APIC_BASE` (base, enable bit 11, x2APIC bit 10), `tsc_offset`, `tsc_aux`, `nmi_blocking`, événement en attente. Le temps invité est `TSC hôte + tsc_offset`, en ns pour les devices.
- **ABI v7→v8** : `VmmMachineConfig` (64 o : firmware 1 SeaBIOS / 2 image lue sur `firmware_fd`, `ram_bytes` multiple de 2 Mio, `boot_order`, flags 0, réservé) et `VmmDiskAttach` (40 o : fd, slot 0..=3, kind 1 virtio-blk / 2 IDE disque / 3 IDE CD, lecture seule). Syscalls 605 `SYS_VMM_CONFIGURE` et 606 `SYS_VMM_ATTACH_DISK`, capacité VMM en écriture, monde `CREATED`. 607-609 restent à la phase graphique. Rejeter tout réservé non nul et toute taille inattendue ; mettre à jour `docs-site/src/abi-changelog.md`.

## 5. Lots

### L0. Corrections du moteur

- **L0.1 CR0/CR4** (B4, Intel) : `CR4_GUEST_HOST_MASK=VMXE`, shadows = valeurs vues par l'invité. `CR0_GUEST_HOST_MASK=NE`. Gérer `MOV CR0/CR4`, `CLTS`, `LMSW` : écrire `GUEST_CR0 = nouveau | NE` et le shadow ; si `PG && LME` poser `EFER.LMA` et « IA-32e mode guest », sinon retirer ; PAE sans mode long : recharger `GUEST_PDPTE0..3` depuis CR3 ; avancer RIP. Séparer partout valeur matérielle et valeur invitée ; `SYS_VMM_GET_REGS` rend la seconde. AMD : rien à forcer.
- **L0.2 Validation** (B5, B6) : `validate()` seulement pour `BootState::Registers`. En reprise, importer l'état matériel puis ne vérifier que les bits fixes CR0/CR4 ; l'entrée matérielle valide le reste. Tester « LME posé, PG absent, fin de tranche » et une modification DS/ES/SS légale en mode long.
- **L0.3 CPUID** (B7, B8, B32, B34) : contexte `{apic_id, cr4}`. Ajouter DE, PSE, MCE, MTRR, PGE, MCA, PSE36 à `leaf1_edx`, VME seulement si l'hôte l'a ; intersection avec l'hôte. OSXSAVE calculé depuis le CR4 invité. ID APIC du vCPU courant dans les feuilles 1, `0xB`, `0x1F`. Vendeur : hôte en `Pc`. Hyperviseur : soit bit 31 à 0 (état actuel), soit bit 31 + feuille `0x40000000` de signature `S9VM` et zéro feature, jamais l'un sans l'autre. TSC invariant et `0x15/0x16` seulement après V14. Écrire le **contrat annoncé → handler** : x2APIC, TSC-deadline, RDTSCP, PSE/PGE/MTRR/MC sont annoncés donc émulés ; restent non annoncés tant que non traités : MONITOR/MWAIT, RDTSC/RDPMC interceptés, PAUSE, XSETBV/XSAVE, AVX, PCID/INVPCID, VMX/SVM, SGX/TDX, 5 niveaux, CET.
- **L0.4 Injection d'événements** (B28) : ordre unique : événement réinjecté depuis `vectoring_info` → NMI → PIC/ExtINT → LAPIC. La réinjection et `ensure_event_slot` existent : les conserver et ajouter les tests manquants ; si l'entrée échoue, réessayer sans consommer l'acquittement PIC. Tests : événement pendant exit EPT, exit MSR, HLT.
- **L0.5 MSR** (B14, B15, B29) : lectures interceptées sauf `FS_BASE`, `GS_BASE`, `KERNEL_GS_BASE` si le profilage le demande ; `IA32_APIC_BASE` déjà émulé : le tester (enable bit 11, x2APIC bit 10, base) et le relier à la règle ExtINT de L1.2 ; `MTRRcap` `0xFE`, `0x200-0x20F`, `0x250`, `0x258-0x259`, `0x268-0x26F`, `0x2FF` en stockage simple ; fixes `IA32_BIOS_SIGN_ID` `0x8B`, `IA32_PLATFORM_ID` `0x17`, `IA32_FEATURE_CONTROL` `0x3A`=1, `MCG_CAP` `0x179`=0, `MCG_STATUS` `0x17A`=0 ; `IA32_TSC`/`TSC_ADJUST` via l'offset ; `IA32_TSC_AUX` par vCPU. Tout autre MSR ou valeur invalide : #GP(0), journal limité une fois par MSR et par monde. Jamais d'exit de politique.
- **L0.6 Temps** (B10, B11) : `Machine::last_tsc` et temps mural en ns ; delta positif seulement ; le HLT et le temps hôte comptent. Chaque LAPIC a son `last_tsc`. Sur pause, recaler sans rattrapage. PIT : compter les ticks manqués, plafonner à 20, les rendre un par EOI. PIT/RTC/HPET/timer PM via `TickScaler`.
- **L0.7 Ports et exits par défaut** (B12, B13, B27) : découper tout accès large à un port 8 bits en tête de `serve_port` (sauf fw_cfg sélecteur 16 bits, PCI, données IDE). Port I/O : décoder depuis `EXIT_QUALIFICATION` et `INSTRUCTION_INFO`, jamais en relisant l'instruction invitée ; `REP INS/OUTS` : un élément par exit, borne 4096, mise à jour RCX/RSI/RDI sans avancer RIP. Profil `Pc` : lecture inconnue = tout à 1 sur la largeur, écriture ignorée, MMIO idem, journal limité. `complete_exit` ne touche à RAX que pour `IN`, fusion selon 8/16/32 bits. `INVD` sans effet, RIP avancé ; `VMCALL/VMMCALL` #UD ; `MWAIT`/`MONITOR` comme HLT si annoncés, sinon #UD.
- **L0.8 Reset et fin de tranche** : conserver l'état par vCPU ; un `Reset` pendant un exit ne perd ni événement ni `io_inflight`.

**Barrière L0** : tests hôte rouges avant correction : 10 000 avances de 500 cycles à 3 GHz = une seule avance (PIT/RTC/HPET) ; deux vCPU n'accélèrent pas le PIT ; priorité LAPIC ; `outw 0x3D4` ; RAX intact après `OUT` ; #GP sur MSR inconnu ; CPUID PSE/PGE/OSXSAVE ; réinjection d'événement. Selftest matériel : passage réel → long en écrivant soi-même CR4=PAE **sans VMXE**, EFER.LME, CR0.PG, avec `CPUID` entre chaque étape. `cargo make test-s9vm` et `test-s9vm-kvm` verts, sans régression `Direct`.

### L1. HLT, interruptions, latence

- **L1.0 Hygiène du chemin d'exit** (B31, inspiré ESX) : VMCS gardé chargé par CPU, `VMPTRLD` seulement si le VMCS courant change, champs comparés à une ombre avant `VMPTRST`/écriture ; `VMLAUNCH` une fois puis `VMRESUME`, et `VMCLEAR+VMPTRLD+VMLAUNCH` seulement sur échec de `VMRESUME` ; VPID et `INVEPT` conditionnel déjà en place : les conserver et couvrir `INVVPID` type 0/2 aux changements de traduction ; `ACK_INTERRUPT_ON_EXIT` seulement si aucun événement ne peut être perdu. Critère : compteurs `vmwrite/run`, `vmclear/run`, `invept/run` ; `Direct` inchangé fonctionnellement.
- **L1.1 HLT bloquant** (B2) : sur `ExitClass::Halt`, avancer RIP (efface l'ombre STI). Profil `Direct` : `Policy`. Profil `Pc` : si IF=0 sans NMI ni INIT en attente → `Halted { deadline: None }`, journal « guest halted with IF=0 » ; sinon si interruption livrable → continuer ; sinon `Halted { deadline }`. Réveils : interruption, NMI, INIT, SIPI, reset, debug, complétion disque, trame, console, pause, destruction ; `kick_world(id)` hors verrou. Échéance = min des `ticks_to_interrupt` des horloges et du LAPIC, plafond 1 s. Attente sur `run_wait` avec `wait_until_deadline` et condition complète relue dans la fermeture (course à éviter). IRQ et préemption relâchées dans `execute_one_slice`.
- **L1.2 PIC en ExtINT** (B16) : toute ligne GSI alimente le PIC (si ISA) et l'IOAPIC. Injection : d'abord événement réinjecté, puis NMI, puis PIC si ExtINT accepté, puis LAPIC. ExtINT accepté = bit 11 de `IA32_APIC_BASE` à 0, ou LVT0 non masqué en mode ExtINT. Acquittement PIC seulement après entrée réussie. Reset `Pc` : SVR `0xFF`, LVT0 `0x700`, IOAPIC masqué (état `Direct` inchangé). `legacy_irq_grace` conservé. ELCR `0x4D0/0x4D1`. Fenêtre d'interruption : `pending = lapic || pic`.
- **L1.3 Latence et PLE** (B33) : `AtomicBool work_pending` par monde testé en tête de boucle, `prepare_run_devices` sans attendre la fin des 64 exits. PLE : bit secondaire, `PLE_GAP=0x50`, `PLE_WINDOW=0xEA60` déjà posés et activés : recalibrer la fenêtre sur la fréquence TSC, replanifier `PAUSE`, tester une boucle `pause` ; AMD : `PAUSE_FILTER`. Compteurs atomiques par raison d'exit (HLT, PAUSE, APIC/EOI, EPT, MSR, TSC) sans `rdtsc` dans le chemin de production.
- **L1.4 NMI** (B30) : injection type 2 déjà présente : compléter le blocage NMI jusqu'à IRET, la NMI window si un NMI arrive pendant le blocage, le réveil d'un HLT à IF=0, `virtual NMIs` si VT-x l'accorde sinon modèle logiciel, et les tests de ces cas.
- **L1.5 APICv (optionnel, non bloquant)** : seulement si les mesures de L1.3 dépassent 1 ms ; sinon reporté.

**Barrière L1** : PIT à 100 Hz, `sti; hlt`, 500 ticks = 5 s ± 2 %, CPU hôte < 5 % ; idem LAPIC, HPET, RTC ; passage PIC → IOAPIC en cours d'exécution ; entrée série pendant HLT ; NMI réveille HLT IF=0 ; aucun événement perdu sous 10^6 exits EPT ; `vmclear/run` et `invept/run` nuls hors changement.

### L2. Plateforme PC

Port `0x61` (gate canal 2, haut-parleur, bascule bit 4, sortie bit 5 ; gate et sortie dans `pit.rs` ; V10) ; PIIX3 ISA + PIRQ ; PIIX4 PM (`PMBA`, `PMREGMISC`, IRQ 9, ports actifs si `PMIOSE`) ; PM1_STS/EN/CNT, timer PM 24 bits à 3 579 545 Hz, décodés à `PMBA` **avant** le `match` de `port_kind` ; GPE0 `0xAFE0` ; port `0xB2` (`0xF1`/`0xF0`) ; PAM `0x59-0x5F` mémorisés sans effet ; arrêt par `PM1_CNT.SLP_EN` type S5 → `PowerOff` ; reset `0xCF9`, `0x92` bit 0, 8042 `0xFE`, triple faute → `Reset`. **Reset machine** : arrêter les vCPU, vider les E/S, attendre `io_inflight`, réinitialiser `Devices` en gardant disques/console/config, réinstaller le firmware original, BSP à `GuestState::reset()`, AP en attente de SIPI, MSR/APIC_BASE/NMI/tsc_offset remis à zéro ; plus de 3 triple fautes en 10 s → arrêt. INTx PCI : INTA-D → PIRQ → IRQ 10/10/11/11, niveau partagé, OU des périphériques, même numéro PIC/IOAPIC, déclaré niveau actif haut dans le MADT 5/9/10/11. Lignes fixes `BLK_IRQ_LINE` seulement en `Direct`.

Chemin lent MMIO (B25) : `iced` décode `MOV/MOVZX/MOVSX/MOVS/STOS/LODS` avec `REP`, `AND/OR/XOR/ADD/SUB/CMP/TEST/XCHG/BT*` ; toute instruction modifiant les drapeaux calcule ses drapeaux, sinon #UD journalisé. Traduire la page de chaque élément (un `REP MOVS` peut franchir une page). Priorité à l'information matérielle (GPA, qualification) ; `iced` seulement quand elle manque.

**Barrière L2** : tests par registre ; timer PM exact à 1 % ; différentiel `decode.rs` contre `iced` sur toutes les formes acceptées (adresse, taille, RIP suivant) ; `outw` VGA ; PAM lu par SeaBIOS.

### L3. ABI, RAM, daemon

Implémenter 605/606 et `BootState::Reset`. `SYS_VMM_CONFIGURE` : valide, fixe le quota à `ram + firmware`, mappe selon 2.2, crée les périphériques `Pc`, tout ou rien avec retour arrière. RAM en blocs de 2 Mio : tenter l'allocation d'ordre 9 (EPT 2 Mio), repli sur le chemin actuel ; `free_guest_frames` doit retenir l'ordre ; plafond global (ex. 50 % de la RAM hôte) ; points de préemption pendant le mappage hors verrou. Protocole `s9vm-control` : `START_PC = 0x09` (id, ram_mib, firmware, disk_kind, cd_len, cd, disk), noms validés par `valid_image_name`, chemin fixe dans un répertoire d'images, jamais fourni par le web ; images : `/initfs` pour les petites, volume monté pour les ISO (Q2). REST `POST /api/vms/<id>/start?...` avec la même validation.

**Barrière L3** : tailles ABI ; rejets (RAM non alignée, réservé non nul, monde démarré, double configuration) ; 100 VM de 512 Mio créées/détruites sans fuite de trames.

### L4. SeaBIOS par la boucle commune

1. `firmware::install` en `0xC0000`, alias `0xFFFC0000` (existe).
2. Entrée par `BootState::Reset`.
3. `fw_cfg` : `etc/e820` (entrées 20 o `addr u64, len u64, type u32`, petit-boutiste, RAM=1) ; `NB_CPUS`, `MAX_CPUS` ; `vgaroms/vgabios-stdvga.bin` ; `bootorder` facultatif.
4. CMOS : `0x34/0x35` RAM au-dessus de 16 Mio, `0x5B-0x5D` au-dessus de 4 Gio, par blocs de 64 Kio ; `0x30/0x31` existe.
5. Noms `fw_cfg` : 55 octets max, zéro final compris.
6. Debugcon `0x402` relayé au journal et à la console.
7. Virtio-blk : SeaBIOS officiel lit le transport moderne et exige `VIRTIO_F_VERSION_1`, déjà annoncé.
8. Supprimer la branche SeaBIOS de `dosboot.rs` ; le firmware factice reste jusqu'à décision sur `vm dos` (Q3).

**Barrière L4** (série ou debugcon) : bannière SeaBIOS ; « No bootable device » sans disque ; FreeDOS par disquette puis par virtio-blk ; memtest86+ une passe ; reboot invité dix fois ; mêmes résultats sur AMD (V13).

### L5. Stockage

Tâche noyau E/S par monde, sur le modèle des tâches vCPU. `BlockJob { device, token, op, sector, segments: SmallVec<[HostSegment; 8]> }` ; GPA résolues en HPA **au dépôt**, page par page, avec contrôle de permission (`EPT_WRITE` pour une lecture disque) ; `World::io_inflight` : reset et destruction attendent zéro (risque mémoire principal) ; file bornée 128, pleine → requête laissée dans l'anneau et reprise à la complétion ; complétion : reprendre `runtime`, écrire statut et anneau utilisé, lever la ligne, `kick_world` ; tampon de transfert 128 Kio par tâche, copie par la fenêtre HHDM. Aucune copie > 64 Kio dans `run_vcpu`.

virtio-blk : disque = `Arc<dyn BlockBackend>` ; budget testé **avant** `pop_available`, requête reportée jamais rendue fausse ; toute chaîne retirée rend un octet de statut dès que le descripteur est valide ; annoncer `SIZE_MAX`, `SEG_MAX`, `BLK_SIZE` ; `write_status(0)` attend les E/S en cours et conserve le support ; snapshot : taille + identité seulement, `S9DEVS4`. IDE PIIX3/ATAPI : ports `1F0-1F7/3F6`, `170-177/376`, IRQ 14/15, PIO seul d'abord ; ATA `IDENTIFY`, `READ/WRITE SECTORS` LBA28/48, `READ/WRITE MULTIPLE`, `SET FEATURES`, `FLUSH CACHE`, reset logiciel ; ATAPI `IDENTIFY PACKET`, `INQUIRY`, `TEST UNIT READY`, `REQUEST SENSE`, `READ CAPACITY`, `READ(10/12)`, `READ TOC`, `MODE SENSE`, `GET CONFIGURATION`, secteurs de 2048 o ; `BSY=1` jusqu'à la complétion, IRQ après ; `rep insw/outsw` un mot par exit. DMA plus tard si mesuré.

**Barrière L5** : écriture/relecture aléatoire de 1 Gio avec somme de contrôle sur virtio et IDE ; destruction en pleine E/S 1 000 fois ; support plus petit que déclaré ; ISO amorçable par CD sous SeaBIOS.

### L6. ACPI et Linux en BIOS

DSDT précompilée : `\_SB.PCI0` (`_HID PNP0A03`, `_CRS` bus 0, E/S `0-CF7`/`D00-FFFF`, mémoire `A0000-BFFFF`/`C0000000-FEBFFFFF`, `_PRT` vers GSI 10/11) ; ISA clavier `PNP0303`, COM1 `PNP0501`, RTC `PNP0B00`, PIT `PNP0100` ; `_S5 = {0,0,0,0}`. Ajouter une FACS de 64 o alignée 64 pointée par le FADT ; FADT : `SMI_CMD=0xB2`, `ACPI_ENABLE=0xF1`, `ACPI_DISABLE=0xF0`, adresses PM tirées de `PMBA` **courant** ; construire les tables quand l'invité sélectionne le fichier `fw_cfg` (SeaBIOS écrit `PMBA` lui-même dans `B000-BFFF`). MADT : dérogations 5/9/10/11 ; `IAPC_BOOT_ARCH=0`. Livraison par `fw_cfg` : `etc/acpi/rsdp`, `etc/acpi/tables`, `etc/table-loader` (commandes 128 o : ALLOCATE, ADD_POINTER, ADD_CHECKSUM, pointeurs relatifs au fichier source, sommes à 0 avant calcul, ordre allocations → pointeurs → sommes) ; `acpi.rs` construit avec base 0 et émet une commande par pointeur. Diagnostic : ISO isohybrid en virtio-blk ou IDE ; `console=ttyS0 earlyprintk=serial`, puis `nokaslr`, `noapic`, `nolapic`, `acpi=off`.

**Barrière L6** : `iasl -d` et `acpidump` dans l'invité sans erreur ; Alpine jusqu'à `login:` en série ; `poweroff` ; `dmesg` sans « IRQ nobody cared » ni horloge instable ; FreeBSD et NetBSD jusqu'à l'installateur.

### L7. UEFI avec OVMF

Construire `OvmfPkgX64.dsc` (DEBUG puis RELEASE), `FD_SIZE_4MB`, sans `SMM_REQUIRE` ni Secure Boot ; fichier hors noyau chargé par `firmware_fd` ; consigner commit edk2, options, empreinte. C'est le **seul** firmware UEFI du plan : pas d'EFI VMware ni de DUET.

Exigences OVMF : pont `0x1237` ; PM `(0,1,3)`, `PMBA`, `PCICMD.IOSE`, `PMREGMISC.PMIOSE` (L2) ; mémoire par `etc/e820` sinon CMOS `0x34/0x35`, `0x5B-0x5D` (L4) ; MTRR si CPUID les annonce (L0.5) ; `NB_CPUS`/`MAX_CPUS` ; debugcon `0x402` (L4) ; `fw_cfg` DMA facultatif, `ID` doit valoir 1 au lieu de 0 (`fwcfg.rs:115`). Démarrage : mapper l'image à `4 Gio - taille`, entrée `BootState::Reset` (L0 prérequis dur). Variables NVRAM : étape 1 volatile (image mappée en RAM, OVMF se replie sur variables en mémoire) ; étape 2 persistante (CODE en lecture/exécution, VARS jamais mappée, chemin lent CFI lecture/statut/effacement/programmation, sauvegarde par VM). OS : disque GPT ou ISO avec `\EFI\BOOT\BOOTX64.EFI`. Console série sans GOP ; les chargeurs qui exigent un framebuffer attendent la phase graphique.

**Barrière L7** : trace debugcon jusqu'à BDS ; shell UEFI en série ; Alpine et Debian installés puis redémarrés en UEFI ; `efibootmgr` persistant après l'étape 2 ; Intel et AMD.

### L8. Robustesse et élargissement

SMP 2-4 vCPU : router IPI/INIT/SIPI vers **tous** les LAPIC (aujourd'hui seul le courant, `emulate.rs:2430-2432`) ; état AP (attente SIPI, vecteur) ; `tsc_offset` par vCPU pour aligner les TSC invités ; réveil de l'AP par `kick_world` ; TLB shootdown. Commutation de tâche (exit VMX inconditionnel, [H]). PAE 32 bits, VM86, x87/SSE : tests dédiés. Overcommit : 8 VM au repos, mesurer le CPU hôte. Fuzzing hôte (`fw_cfg`, IDE, chaînes virtio, chemin lent, graine fixe). S3 non annoncée, non prise en charge.

**Barrière L8** : 2 vCPU invités exécutent une charge SMP avec IPI et TSC alignés ; un OS 32 bits (ReactOS ou Haiku) atteint son chargeur ; 8 VM au repos mesurées sous le plafond CPU ; fuzzing 24 h sans panique ni fuite de trames.

## 6. Points à vérifier avant ou pendant le codage

| # | Question | Bloque |
|---|---|---|
| V1 | `iced-x86` compile pour la cible noyau et le nightly épinglé ? taille ? allocation au premier décodage ? | L2 |
| V2 | `MOV CR4` sans VMXE : #GP observé sur machine réelle ? (KVM imbriqué peut différer) | L0 |
| V3 | `run_wait.wait_until_deadline` sert-il à deux types d'attente ? Lire `sync::WaitQueue` | L1 |
| V4 | API d'allocation/libération d'ordre 9 dans l'allocateur de trames | L3 |
| V5 | `OpenFile::pread` depuis une tâche noyau sur fichier `IpcScheme` | L5 |
| V6 | `Arc<OpenFile>` suffit-il après la mort du daemon ? | L5 |
| V7 | Options du `bios.bin` officiel (virtio-blk, ATA, CD, table loader) | L4 |
| V8 | IDs PIIX et `PMBA` écrit par OVMF | L2 |
| V9 | Repli d'OVMF sans flash (trace DEBUG) | L7 |
| V10 | `Channel` du PIT expose-t-il gate/sortie du canal 2 ? | L2 |
| V11 | BAR virtio 64 bits placé au-dessus de 4 Gio par le firmware ? | L4 |
| V12 | `refresh_system_state` ne relit ni ombre d'interruption ni activité (`vcpu.rs:1864-1925`) | L0 |
| V13 | Intercepts AMD identiques (MSR, CR, HLT, INVD) dans `svm_state.rs` | L0 |
| **V14** | TSC hôte invariant, constant et synchronisé entre pCPU (`CPUID 0x80000007`, MSR `0xCE`) ? | L0.3/L0.6 |
| **V15** | Chaque bit CPUID annoncé a-t-il un handler d'exit (x2APIC, TSC-deadline, RDTSCP, PSE/PGE/OSXSAVE) ? | L0.3 |
| **V16** | `inject_event` maîtrise-t-il type (0/2/3/6), code d'erreur et refus quand `IDT_VECTORING_INFO` est valide ? | L0.4 |
| **V17** | `IA32_APIC_BASE` émulé par vCPU (enable bit 11, x2APIC bit 10, base) ? | L0.5 |
| **V18** | Combien de `vmwrite`/`vmclear`/`invept` par run ? Le cache VMCS + VPID tiennent-ils sans casser `Direct` ? | L1.0 |
| **V19** | Combien de `rdtsc` par exit dans la boucle de production ? | L1.3 |
| **V20** | x2APIC annoncé par défaut est-il testé de bout en bout (MSR `0x800-0x8FF`, self-IPI, EOI) ? | L0.3/L1 |

## 7. Risques

| Risque | Gravité | Parade |
|---|---|---|
| Copie disque vers des trames libérées | Critique | `io_inflight`, test destruction en pleine E/S |
| `INVD`/MSR exécuté sur l'hôte | Critique | Interception totale, valeurs par défaut sûres |
| Gestion CR0/CR4 fausse (LMA, PDPTE) | Élevée | Selftests par transition, machine réelle |
| Événement perdu/dupliqué autour d'un exit | Élevée | Règle L0.4, tests de réinjection, NMI L1.4 |
| Régression des invités ELF | Élevée | `MachineProfile::Direct` inchangé, `test-s9vm-kvm` à chaque lot |
| Réveil perdu en HLT | Élevée | Condition relue, plafond 1 s, `kick_world` hors verrou |
| Longue émulation IRQ masquées | Élevée | Bornes par exit ; copie > 64 Kio dans la tâche d'E/S |
| Interblocage `WORLDS`/`runtime`/`apic` | Élevée | Ordre du 0.3 |
| L1.0 casse le chemin commun | Élevée | Cache et VPID derrière compteurs + tests `Direct` avant bascule |
| AMD non testé | Moyenne | Machine AMD ou KVM AMD imbriqué avant de fermer L4/L7 |
| Contamination GPL par du code ESX | Moyenne | Comportement seulement, provenance en commentaire, revue avant merge |
| Mémoire hôte épuisée | Moyenne | Plafond global, refus propre |
| Décodage `iced` faux ou coûteux | Moyenne | Chemin lent seulement, test différentiel, #UD si doute |
| Dérive vers Windows | Moyenne | Rang E hors phase 0 |

## 8. Validation

```bash
cd strat9-os
cargo make test-s9vm
cargo make clippy
cargo make kernel
cargo make s9vm-iso
cargo make test-s9vm-kvm
```

Étendre `tools/scripts/qemu-s9vm.py` d'un marqueur par lot : `[s9vm] seabios-boot PASS`, `[s9vm] linux-bios PASS`, `[s9vm] ovmf-boot PASS`. Le script lance QEMU via KVM+VT-x imbriqué quand `S9VM_REQUIRE_NESTED=1` ou `--accel kvm`, et accepte `--accel tcg` pour un démarrage sans VMX (les selftests VT-x échouent alors, c'est attendu). Script de téléchargement des ISO avec SHA-256, sur le modèle de `fetch-seabios.py`, sans commiter d'image.

Oubli corrigé côté Windows : la première version du gate refaisait sa propre recherche de QEMU et ne déclenchait donc pas l'installation automatique utilisée par `cargo make run-gui-smp-release` (`tools/scripts/run-gui-qemu.py` : `ensure_qemu` télécharge et installe QEMU sous Windows dans le cache du projet, `find_qemu` cherche aussi `PATH` et `Program Files`, `find_firmware` localise OVMF dans le partage QEMU). Le gate importe désormais ce module pour la détection, l'installation et la recherche OVMF : mêmes variables (`QEMU`, `OVMF_CODE`, `OVMF_VARS` ou `OVMF_VARS_TEMPLATE`), même cache, `STRAT9_QEMU_AUTO_DOWNLOAD=1` pour installer sans invite. Sous Windows sans QEMU, le gate propose donc l'installation comme `run-gui-smp-release` ; avec un QEMU déjà installé, il le trouve sans rien télécharger.

**Phase 0 terminée quand**, depuis l'API web et sans modifier l'invité : FreeDOS démarre en BIOS et reste 10 minutes au repos ; Alpine s'installe en BIOS et en UEFI, redémarre et s'éteint proprement ; un BSD atteint son installateur ; une VM au repos consomme moins de 2 % d'un cœur ; sur machine Intel et machine AMD.

## 9. Questions au mainteneur

| # | Question | Recommandation |
|---|---|---|
| Q1 | Ajouter `iced-x86` au noyau ? | Oui si V1 concluant ; sinon décodeur manuel limité au même sous-ensemble |
| Q2 | Emplacement et accès aux images pour le silo `s9vm-vmm` | Répertoire dédié, ISO en lecture seule |
| Q3 | Garder le firmware factice et `vm dos` ? | Supprimer après L4 |
| Q4 | Vendeur CPUID | Hôte en `Pc` |
| Q5 | OVMF embarqué ou téléchargé à la construction ? | Téléchargé et vérifié, SHA-256 commité |
| Q6 | Références ESX dans les sources ? | Commentaires de conception et tests uniquement, jamais de pseudo-code décompilé |
