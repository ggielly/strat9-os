# s9vm — fonctionnalités implémentées

> Journal des fonctionnalités et optimisations livrées dans le noyau
> strat9-os et le noyau invité `s9vm-guest`. Ce document est mis à jour au
> fur et à mesure des commits ; il ne décrit que du code présent dans l'arbre.

## Moteur de virtualisation — VT-x

- **VPID** : chaque vCPU reçoit un identifiant non nul unique ; le contrôle
  secondaire `ENABLE_VPID` est activé et l'invalidation EPT est différée aux
  changements de traduction (`vm.rs`, `vcpu.rs`, `backend.rs`).
- **Invalidation EPT ciblée** : les changements de mapping d'un monde arment
  un drapeau par vCPU ; `INVEPT` n'est exécuté qu'au premier passage ou après
  un changement de mapping, plus avant/après chaque `RUN`.
- **Pause-loop exiting (PLE)** : le contrôle secondaire est activé lorsque le
  processeur le permet, avec `PLE_GAP`/`PLE_WINDOW` configurés.
- **Cache d'écritures VMCS** : les champs hôte et de contrôle dont la valeur
  est stable ne sont réécrits dans le bloc de contrôle que lorsqu'ils changent
  (`control.rs`). Les champs d'état invité, d'injection et de sortie restent
  toujours écrits car le processeur les met à jour.
- **Listes MSR** : les listes de commutation ne sont réécrites que si les
  valeurs hôte ou invitées changent ; la restauration logicielle des MSR hôte
  n'est faite qu'en cas d'échec d'entrée ou d'échec de chargement MSR.
- **Histogrammes d'exit optionnels** : option de démarrage `s9vm.timing=0`
  pour désactiver la collecte des latences par exit dans le chemin d'exécution.
- **Suivi des pages sales EPT** : sur les CPU exposant les bits A/D EPT, le
  noyau parcourt les feuilles 4 Kio, 2 Mio et 1 Gio, fusionne les plages
  contiguës sales et peut les remettre à zéro avec invalidation EPT ; exposé
  par `/dev/vmm/<id>/dirty` (lecture) et la commande `clear-dirty` de
  `/dev/vmm/<id>/control`. Les backends sans A/D (NPT) rapportent
  `supported=false`. Tests unitaires : `workspace/s9vm-tests/tests/s9vm_mmu.rs`.
- **Verrouillage APIC ciblé** : quand aucune ligne d'interruption de
  périphérique n'est assertée, la boucle d'exécution ne verrouille ni ne copie
  aucun APIC local ; le service des files de périphériques est séparé de la
  propagation des lignes.
- **Attente d'exit sans polling** : `SYS_VMM_IRQ_WAIT` bloque sur une
  waitqueue réveillée à chaque événement déposé et à la destruction du monde.
- **Affinité de vCPU** : `SYS_VMM_SET_AFFINITY` applique un masque CPU au task
  noyau qui porte le vCPU.

- **XSAVE/AVX côté invité** : lorsque l'hôte expose XSAVE, OSXSAVE, AVX et
  les composants XCR0 x87/SSE/AVX, la politique CPUID par défaut du monde
  active `CPUID.1:ECX.{XSAVE,OSXSAVE,AVX}`, `CPUID.7:EBX.AVX2` si disponible,
  et les feuilles `CPUID.0xD` cohérentes (XCR0=0x7, taille d'aire XSAVE,
  composant AVX 256 o à l'offset 576). Le profil reste désactivé par défaut
  dans les tests purs et les CPU hôtes sans AVX.

## Moteur de virtualisation — AMD-V

- **VMCB clean bits** : les groupes stables (bases des cartes de permissions,
  ASID) restent marqués propres entre deux entrées sur le même CPU ; les
  autres groupes sont rechargés.
- **Pause filter** : interception `PAUSE` avec compteur et seuil par défaut
  lorsque le processeur annonce la capacité correspondante.

## Firmware invité — ACPI

- **Table HPET** : la table ACPI `HPET` est construite selon le format
  standard (identifiant de bloc de minuterie, adresse générique 64 bits,
  numéro, tick minimum, protection de page) et référencée par la XSDT et la
  RSDT, en plus de la FADT, la MADT et la SPCR.

## Noyau invité et pilotes

- **Réception réseau virtio-net** : le pilote invité programme la file de
  réception (file 0), publie un tampon inscriptible par le périphérique et
  expose `received_frame_len` / `copy_received_frame` ; le modèle noyau
  conserve les trames en attente lors d'un reset du périphérique.
  Test de contrat hôte : `workspace/s9vm-tests/tests/s9vm_guest_virtio_contract.rs`.
- **Réception console virtio-console** : le pilote invité programme la file de
  réception (file 0), expose `Console::receive` et republie son tampon après
  chaque message consommé ; l'entrée poussée avant ou après l'initialisation
  est restituée sans boucle d'interruption.
  Test de contrat hôte : `workspace/s9vm-tests/tests/s9vm_guest_virtio_contract.rs`.
- **Périphérique d'entropie virtio-rng** : modèle noyau pur (file de requêtes 0,
  remplissage des tampons inscriptibles, interrupteur de ligne, remise à zéro
  en conservant la graine), transport MMIO à `0xFEB0_3000` sur la ligne I/O
  APIC 20, mélange d'entropie hôte par monde, pilote invité `virtio_rng::fill`
  et marqueurs `Q`/`q` dans le noyau invité. Test de contrat hôte et
  compilation noyau/invité vérifiés.
- **Remappage MSI et file de fautes IOMMU** : le modèle noyau pur
  `s9vm/iommu.rs` ajoute le remappage d'interruptions (`MsiRoute`, table
  `(device, vecteur source) -> (adresse, donnée)` avec activation
  `set_interrupt_remapping`, `map_msi`/`unmap_msi`, `translate_msi` borné à
  1024 entrées) et une file de fautes bornée à 64 enregistrements
  (`IommuFault` : device, IOVA, accès, cause `Translation`/`Permission`/
  `UnknownDevice`/`Interrupt`, compteur `faults_dropped`, `next_fault`). Les
  traductions par dispositif et MSI alimentent cette file ; l'état complet
  (routes MSI, file de fautes, drapeau de remappage) est inclus dans les
  snapshots (format v5) et validé par `from_snapshot`. Tests L2 `s9vm_iommu` :
  routage MSI, fautes permission/traduction/interruption, dépilement, et
  aller-retour snapshot ; `s9vm_snapshot` couvre les nouveaux champs.
- **Passthrough IOMMU** : le modèle noyau pur `s9vm/iommu.rs` gère désormais
  des dispositifs en mode passthrough explicite (`enable_passthrough`,
  `disable_passthrough`, `is_passthrough`, `passthrough_perms`,
  `passthrough_count`) : traduction identité dans la plage 48 bits avec
  contrôle des permissions lecture/écriture/exécution, sans repli implicite
  pour les dispositifs liés à un domaine, et exclusion mutuelle avec la table
  de contextes (`AlreadyBound` dans les deux sens). Les opérations de
  traduction par dispositif (`translate_device`, `translate_device_access`,
  `translate_device_entry`) couvrent le passthrough ; `destroy` et
  `device_count` tiennent compte de ces dispositifs. Intégration monde/syscall :
  `vm::iommu_set_passthrough`, `SYS_VMM_IOMMU_PASSTHROUGH` (598) et
  `VmmIommuPassthrough` (24 octets, flags `ENABLE`, permissions 1..=7, monde
  arrêté requis). Tests L2 `s9vm_iommu` : traduction identité et permissions,
  refus croisés domaine/passthrough, désactivation, destruction et
  snapshot/restauration complet de l'IOMMU.
- **Virtio-PCI exposés par défaut avec moteur de files** : `Devices::new()`
  (machines complètes) ajoute les fonctions modernes virtio-PCI console (slot
  2), bloc (slot 3), réseau (slot 4), entropie/RNG (slot 5), balloon (slot 6)
  et vsock (slot 7) sur le bus 0, tandis que
  `Devices::new_legacy()` reste sans fonction virtio. `serve_pci_mmio`
  identifie la fenêtre BAR et la fonction, puis reflète les écritures de la
  configuration commune moderne (features pilote, statut, sélection/taille
  de file, adresses desc/avail/used, ready) vers le modèle virtio-MMIO
  correspondant ; une notification dans la fenêtre notify réveille le moteur
  de file du modèle (traitement réel des chaînes de descripteurs en mémoire
  invité), acquitte l'interruption du modèle et signale l'achèvement côté
  virtio-PCI (ISR ou MSI-X), les messages MSI-X étant livrés à l'APIC local.
  Tests L2 : fonctions présentes par défaut et absentes en mode legacy,
  requête blocs IN complète servie à travers la BAR PCI (descripteurs,
  avail/used, statut, compteur d'achèvement, ISR), requête RNG servie à
  travers la BAR PCI (octets générés, used ring, compteur, ISR), notification
  MSI-X virtio-PCI livrée à l'APIC local.
- **Selftests noyau SMP autonome et APICv (validation VMX)** : ajout dans
  `s9vm/selftest.rs` de deux phases exécutées par la tâche `smptest` quand
  VT-x est actif. `run_smp_autonomous` crée un monde à deux vCPU en mode réel :
  le BSP écrit l'ICR de l'APIC (INIT puis SIPI vecteur `0x20`) et sort sur le
  port de test, l'AP démarre de manière autonome à `0x20000`, écrit son
  marqueur, active les interruptions et exécute `HLT` (absorbé sans exit
  policy) ; le BSP est relancé et envoie un IPI fixe (vecteur `0x42`) à l'AP,
  dont le handler IVT écrit son second marqueur après réveil. Le selftest
  vérifie l'absence d'exit HLT dans la file policy, les compteurs
  `auto_sched_stats` de l'AP (`auto_runs`, `suppressed_halts`, `wakeups`,
  `policy_waits`) et BSP non autonome, puis journalise
  `smpautotest PASS`. `run_apicv` active `SYS_VMM_SET_APICV_HW` sur un vCPU
  réel, exécute un invité minimal sous les contrôles VMX APICv programmés
  (page APIC virtuelle, descripteur posté) et journalise `apicvtest PASS`
  (ou `SKIP` si les capacités/masques hôtes ne permettent pas APICv). Ces
  phases sont compilées et vérifiées, mais leur exécution matérielle reste à
  faire sur un hôte Linux KVM/QEMU (absent de l'environnement de
  développement actuel).
- **Démarrage SMP invité avec AP autonome** : test de séquence complet
  combinant BSP/APIC local, INIT puis STARTUP, activation `AutoSched` de
  l'AP, HLT absorbé par le noyau et réveil de l'AP autonome par un IPI fixe
  matériel du BSP livré dans l'APIC de l'AP cible (`s9vm_smp_ipi`), avec
  reprise de la boucle de runs autonome.
- **Offset TSC par vCPU** : champ `tsc_offset` (64 bits, complément à deux)
  par vCPU, programmé dans `VMCS.TSC_OFFSET` (VT-x) et `VMCB.TSC_OFFSET`
  (AMD-V) à chaque configuration matérielle, préservé dans les snapshots
  (format v4) et réglable via `vm::set_vcpu_tsc_offset` /
  `SYS_VMM_SET_VCPU_TSC_OFFSET` (604, handle VCPU avec permission d'écriture).
  Permet de décaler l'horloge timestamp guest pour la migration/reprise sans
  changer le TSC hôte.
- **Activation matérielle VMX de l'APICv** : nouveau planificateur pur
  `s9vm/apicv_vmx.rs` traduisant les capacités VT-x et les masques de contrôles
  autorisés en bits secondaires (`APIC_REGISTER_VIRTUALIZATION`,
  `VIRTUAL_INTERRUPT_DELIVERY`) et pin (`POSTED_INTERRUPTS`). `vcpu.rs` porte
  l'activation opt-in (`set_apicv_hw`), alloue et initialise la page APIC
  virtuelle (ID/VERSION/LDR/DFR/SVR) et le descripteur posted-interrupt
  (64 octets, vecteur de notification `0xFE`), écrit les champs VMCS
  `VIRTUAL_APIC_ADDRESS`, `POSTED_INTERRUPT_DESCRIPTOR` et les quatre
  `EOI_EXIT_BITMAP`, et ajoute les bits de contrôle correspondants dans
  `write_controls` ; les frames sont libérées au drop. `HwVcpu::set_apicv_hw`
  transmet la demande au backend VT-x (AMD-V sans effet). Surface syscall :
  `SYS_VMM_SET_APICV_HW` (599), activable par vCPU via
  `vm::set_apicv_hw` (refusé `NotSupported` si les capacités/masques hôtes ne
  permettent pas APICv). Tests L2 `s9vm_apicv_vmx` : plan complet, posted
  interrupts optionnels et refusés par masque, capacités partielles ou
  contrôles masqués désactivant l'APICv.
- **APICv et posted interrupts** : module noyau pur `s9vm/apicv.rs`
  modélisant la page APIC virtuelle de 4 Kio (`VirtualApic` : ID/VERSION/TPR/PPR/
  SVR/LDR/DFR, IRR/ISR/TMR, livraison virtuelle `VIRR -> VISR` selon la
  priorité PPR et interruptibilité, EOI), le descripteur d'interruption postée
  de 64 octets (`PostedInterruptDescriptor` : PIR 256 bits, PON, SN, vecteur et
  destination de notification, encodage/décodage), et `Apicv` combinant les
  deux avec le bitmap EOI-exit (256 bits). `post_interrupt` positionne le bit
  PIR, le gestionnaire de notification déplace PIR -> IRR virtuelle, et
  `evaluate_delivery` délivre le vecteur prioritaire ; `evaluate` EOI renvoie
  l'exit requis selon le bitmap. Chaque vCPU porte un état `Apicv`
  (`vm.rs`), avec livraison des vecteurs vers l'APIC local ; surface
  ABI/syscall : `SYS_VMM_POST_INTERRUPT` (596),
  `SYS_VMM_APICV_INFO` (597), `VmmApicvInfo` et constantes de capacités.
  Tests L2 `s9vm_apicv` : page virtuelle, priorité PPR/SVR/interruptibilité,
  descripteur PIR/SN/encodage, notification PIR -> IRR, vecteurs en attente,
  EOI et bitmap EOI-exit.
- **Snapshots et migration de mondes** : module noyau pur `s9vm/snapshot.rs`
  définissant `WorldSnapshot` (nom du monde, silo, ligne de commande, vCPUs
  avec bloc de registres ABI, état d'APIC local complet et drapeaux
  SMP/NMI, état complet du scheduler autonome AP (`AutoSchedSnapshot` :
  état, compteurs), état APICv par vCPU (`ApicvSnapshot` : page APIC
  virtuelle 4 Kio, descripteur posted-interrupt 64 o, bitmap EOI-exit,
  compteur de vecteurs livrés), indicateur d'activation APICv VMX et offset
  TSC par vCPU, régions mémoire invité, blobs d'état de dispositifs et état
  IOMMU complet, table de remappage MSI et file de fautes IOMMU). Encodage
  canonique little-endian versionné (magic `S9VMSNAP`, version 5, compteurs
  bornés, longueurs vérifiées, checksum FNV-1a final) et
  décodage validant l'intégralité du flux sans panique (erreurs typées :
  magie, version, checksum, troncature, limites, valeur invalide, octets
  résiduels). `apic.rs` expose `snapshot`/`from_snapshot` ; les dispositifs
  capturent/restaurent le disque bloc, le générateur RNG, l'ensemble de pages
  du balloon, les entrées/sorties du console, l'état/cadres du réseau, les
  paquets vsock, le HPET (compteur, config, ISR, comparateurs) et le CMOS RTC
  (horloge, statuts, accumulateurs, RAM), ainsi que tous les dispositifs
  legacy : PIC 8259 (deux chips, IRR/ISR/IMR/ICW/OCW), PIT (3 canaux, modes,
  compteurs, latchs), UART 16550 (registres, files entrée/sortie), VGA
  (registres indexés + indices DAC), clavier 8042 (files, compteurs, flags),
  contrôleur FDC (image, commande/résultats, transfert en attente), fw_cfg
  (sélecteurs, curseur, fichiers nommés, entrées legacy), IOAPIC (ID,
  redirections 24 pins, niveaux de lignes, remote-IRR) et pont PCI complet
  (adresse CAM, routage, espaces de configuration 256 o, BARs avec état de
  probe, fonctions host bridge et virtio-PCI avec configuration commune,
  files, ISR, notifications, table/PBA/MSI-X, messages MSI en attente). L'IOMMU expose
  `IommuModel::snapshot`/`from_snapshot` : domaines, feuilles 4K/2M avec
  permissions, table de contextes, dispositifs passthrough, compteurs et
  allocation d'identifiants, avec validation complète (chevauchements,
  alignements, domaines inconnus, doubles liaisons, quotas). `vm.rs` fournit
  `export_snapshot` (monde arrêté uniquement) et `restore_snapshot` (valide
  vCPUs, régions mémoire, IOMMU et état dispositifs avant application
  atomique ; le modèle IOMMU restauré remplace celui du monde). Surface
  ABI/syscall : `SYS_VMM_SNAPSHOT_EXPORT` (594) et
  `SYS_VMM_SNAPSHOT_IMPORT` (595), `VmmSnapshotInfo` et constantes de format.
  Tests L2 : `s9vm_snapshot` (aller-retour vide/complet avec IOMMU,
  déterminisme, corruption magie/checksum/version, troncature/octets
  résiduels, limites), `s9vm_iommu` (round-trip domaines/mappings/devices/
  passthrough et rejet de snapshots malformés) et round-trip complet des
  dispositifs (`S9DEVS3`, y compris legacy et pont PCI/virtio-PCI/MSI-X) dans
  `s9vm_emulate`.
- **Ordonnancement autonome des APs** : nouveau module pur
  `s9vm/ap_sched.rs` (`AutoSched`, états `Disabled`/`Runnable`/`Halted`/
  `WaitingPolicy`) et intégration dans `vm.rs`. Un STARTUP active le mode
  autonome de la vCPU cible : sa tâche noyau réclame et boucle ses runs sans
  requête policy (`vcpu_wait_next_run`/`poll_vcpu_run`). Un `HLT` de l'AP est
  absorbé par le noyau (état `Halted`, aucun événement poussé dans la file
  d'exits) et un IPI, NMI ou post d'interruption le réveille ; tout autre
  exit policy passe l'AP en `WaitingPolicy` jusqu'à `complete_exit`, évitant
  l'inondation de la file d'exits. Un INIT repasse l'AP en `Disabled`, une
  erreur de run aussi. Compteurs diagnostiques (`auto_runs`,
  `suppressed_halts`, `wakeups`, `policy_waits`). Tests L2 `s9vm_ap_sched` :
  boucle autonome, absorption HLT et réveil, parking policy/complete,
  INIT pendant HLT, désactivation sur erreur.
- **SMP invité réel (IPI, INIT/SIPI)** : chaque vCPU possède son APIC local,
  les écritures ICR (xAPIC MMIO et x2APIC MSR) sont désormais queued dans
  l'APIC émetteur (`take_pending_ipi`) puis décodées par le contrôleur SMP du
  monde (`smp_ipi::decode_icr`). Les vecteurs fixed/lowest sont injectés dans
  les APIC locaux cibles, NMI pose `pending_nmi` sur la vCPU cible, INIT
  réinitialise l'APIC (en conservant son identifiant) et marque la vCPU pour
  un état réel à `0xFFFF0`, STARTUP place la vCPU cible en mode réel à
  `vector << 12`, met à jour l'état SMP et réveille sa tâche noyau pour
  l'exécuter. La table SMP est tenue à jour à la création/suppression des
  vCPUs. Tests L2 `s9vm_smp_ipi` : file ICR self/externe/x2APIC, IPI fixe
  ciblée et diffusion, NMI, rejet d'un SIPI sans INIT, séquence INIT puis
  STARTUP avec remise à zéro de l'APIC, INIT vers soi ignoré.
- **MSI-X des fonctions virtio-PCI** : la table MSI-X (16 o par vecteur,
  adresse 64 bits, donnée, bit de masquage) et le PBA sont désormais
  adressables dans la fenêtre BAR ; le registre de contrôle de la capacité
  autorise l'activation et le masquage global en conservant la taille de
  table en lecture seule. Une notification de file sur un vecteur assigné
  produit un message MSI `(adresse, donnée)` si MSI-X est actif, non masqué
  et le vecteur non masqué, sinon positionne le bit du PBA ; le démasquage
  libère les vecteurs en attente. L'achèvement de file (`complete_queue`,
  `PciHostBridge::complete_virtio_queue`) et les notifications de file
  routent vers le vecteur MSI-X de la file ; un changement de configuration
  (`notify_config_change`) incrémente la génération et signale le vecteur
  config, MSI-X désactivé retombant sur les bits ISR classiques (`0x01` used
  ring, `0x02` config). `PciHostBridge::take_pending_msi` draine les messages
  et le chemin MMIO d'émulation ainsi que les écritures de configuration PCI
  par ports les injectent dans l'APIC local via `deliver_msi`. Tests L2 :
  table/PBA, activation, masquage global/vecteur, attente PBA, livraison des
  messages, routage file/config, repli ISR, et injection réelle d'une
  notification virtio-PCI dans l'APIC local via `s9vm_emulate`.
- **Périphérique virtio-vsock** : modèle noyau pur avec files RX (0) et TX (1),
  en-tête `virtio_vsock_hdr` de 44 octets, service d'écho intégré sur le port
  hôte 1024 et CID invité 3 exposé en configuration (`0x100`) ; transport MMIO
  à `0xFEB0_5000` sur la ligne I/O APIC 22 et vecteur `0x26`. Pilote invité
  `virtio_vsock::echo`/`echo_with` (chemin TX/RX complet, validation de la
  réponse, borne de 1024 octets de charge utile), auto-test au boot et
  marqueurs `Y`/`y` dans le noyau invité et `s9vm-vmm`. Test de contrat hôte :
  paquet TX traité, écho relu côté invité, compteurs et CID en configuration,
  rejet d'une charge utile trop grande.
- **Périphérique virtio-balloon** : modèle noyau pur avec files gonflage (0)
  et dégonflage (1), ensemble des PFN gonflés sans doublon, configuration
  `num_pages`, transport MMIO à `0xFEB0_4000` sur la ligne I/O APIC 21 et
  vecteur `0x25` ; pilote invité `virtio_balloon::inflate`/`deflate` avec
  bornage à 16 PFN par requête, auto-test de gonflage/dégonflage au boot et
  marqueurs `U`/`u` dans le noyau invité. Test de contrat hôte : gonflage,
  dégonflage, configuration `num_pages` et rejet d'une requête trop grande.
- **Écriture et flush virtio-blk invités** : le pilote bloc invité partage un
  chemin de requête unique (`IN`, `OUT`, `FLUSH`), négocie
  `VIRTIO_BLK_F_FLUSH` lorsqu'il est proposé, expose `write_sector` /
  `write_sector_with` et `flush` / `flush_with`, et rejette les données de plus
  d'un secteur avant toute mise en file. Test de contrat hôte : secteur écrit
  vérifié dans le disque de backing store et requête `FLUSH` complétée.

## Tests

- Tests hôte : `cargo test --manifest-path workspace/s9vm-tests/Cargo.toml`.
- Vérification noyau : `cargo check -p strat9-kernel --target x86_64-unknown-none`.
- Vérification invité : `cargo check --manifest-path workspace/guest/s9vm-guest/Cargo.toml --target x86_64-unknown-none`.
