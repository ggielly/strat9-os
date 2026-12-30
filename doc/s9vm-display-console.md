# s9vm — console graphique (état implémenté, branche `feat/s9vm-display-console`)

> Document d'état : décrit **le code présent dans l'arbre**, pas le plan théorique.
> Date de relevé : 2026-12-30.
> **Portée v1 : OS x86 16/32 bits démarrant en BIOS, texte VGA puis VBE.**
> **Hors portée v1 : Windows, UEFI, OVMF.** Le pointeur absolu, virtio-input et
> virtio-gpu visent Linux en phase 4. Le pointeur absolu navigateur est activé
> dès que la capacité `VMM_DISPLAY_FLAG_ABSOLUTE` est annoncée (tablette
> virtio-input prête après initialisation du pilote invité) ; sinon la console
> garde le pointeur relatif avec pointer lock (OS legacy DS/BIOS).
> **Dépendance externe :** la phase 0 (démarrage piloté par le daemon, `HLT`
> bloquant, corrections VGA) est développée sur une autre branche et n'est pas
> incluse ici. **Sans elle, l'affichage runtime n'est pas encore exploitable de
> bout en bout** ; ce dépôt livre les modèles, l'ABI, le broker et la session WS.

## 1. Architecture

```
invité x86 BIOS (VGA texte à 0xB8000, curseur BDA 0x450 ; VBE via Bochs DISPI)
│ (phase 0 à venir : moteur de boot/exécution + VGA)
▼
noyau strat9-os — s9vm/display.rs (texte 80×25 et pixels VBE 64×64 tuiles, dirty rects, seq)
│ ABI VMM v8 : structs VmmDisplayInfo / ReadRequest / InputEvent
│ syscalls 605 / 606 / 607 (+ MAP_MEM 562 pour la LFB fixe)
▼
s9vm-vmm (daemon /srv/s9vm/vmm)
├─ DisplayInfo / DisplayRead / DisplayInput (relais 605-607)
├─ DisplayOpen / DisplaySync / DisplayClose + région partagée S9DISP1
├─ mappe la LFB fixe 0xE0000000 (4 Mio) via SYS_VMM_MAP_MEM avant START
└─ disque en blocs 64 Kio : DISK_BEGIN 608 / DISK_WRITE 609
│ protocole s9vm-control (IPC, en-tête 12 o, messages <= 1008 o)
│ grant read-only d'une région 4096 + surface vers le port webadmin
▼
s9vm-webadmin — route WS GET /api/vms/<id>/display/ws
├─ mode texte : DISPLAY_INFO + DISPLAY_READ (JSON + frame binaire cellules)
└─ mode pixels : région partagée + DISPLAY_SYNC (chunks 64 Kio, RLE PackBits)
│ WebSocket : JSON de contrôle + frames binaires
▼
dashboard.html — canvas ESX (texte CP437 8×16 / pixels XRGB8888),
clavier PS/2 scancodes set 1, souris relative pointer lock ou absolue selon
la capacité `ABSOLUTE` annoncée
```

La console série existante (`/api/vms/<id>/console/ws` et le panneau texte)
est conservée en parallèle via un onglet vue série / vue graphique.

## 2. Inventaire réellement codé

### 2.1 Noyau et ABI (`workspace/abi`, `workspace/kernel/src/s9vm`, `syscall`)

- `workspace/abi/src/vmm.rs` : `VMM_ABI_VERSION = 9`, `VMM_DISPLAY_ABI_VERSION = 1`.
- `VmmDisplayInfo` (300 octets, alignement 4) : `abi_version, mode, format,
flags, seq, width, height, stride, cursor_x, cursor_y, rect_count, rects[16]`.
- `VmmDisplayReadRequest` (32 octets) : `abi_version, seq, x, y, width, height,
offset, reserved`.
- `VmmDisplayInputEvent` (16 octets) : `kind: u8, flags: u8, code: u16,
x: i32, y: i32, data: i32`.
- Constantes : `VMM_DISPLAY_MODE_OFF/TEXT/PIXELS = 0/1/2`,
`VMM_DISPLAY_FORMAT_TEXT_CELLS/XRGB8888 = 0/1`,
`VMM_DISPLAY_FLAG_CURSOR = 1<<0`, `VMM_DISPLAY_FLAG_FULL = 1<<1`,
`VMM_DISPLAY_FLAG_ABSOLUTE = 1<<2` (dynamique : tablette virtio prête),
`VMM_DISPLAY_MAX_RECTS = 16`, `VMM_DISPLAY_MAX_READ = 64 Kio`,
`VMM_DISPLAY_INPUT_KEY/POINTER/RELEASE_ALL = 0/1/2`.
- Disque : `VMM_DISK_MAX_BYTES = 16 Mio` (limite `SYS_VMM_LOAD_DISK` 593),
`VMM_DISK_MAX_CHUNKED_BYTES = 512 Mio` (limite `DISK_BEGIN` 608 /
`DISK_WRITE` 609).
- `workspace/abi/src/syscall.rs` : `SYS_VMM_DISPLAY_INFO = 605`,
`SYS_VMM_DISPLAY_READ = 606`, `SYS_VMM_DISPLAY_INPUT = 607`,
`SYS_VMM_DISK_BEGIN = 608`, `SYS_VMM_DISK_WRITE = 609`, `SYS_VMM_LOAD_LINUX = 612` (boot protocol 64 bits, `linuxload.rs`) ;
`SYS_VMM_MAP_MEM = 562`, `SYS_VMM_LOAD_DISK = 593` inchangés.
- `workspace/kernel/src/s9vm/mod.rs` : déclare `display`, `keyboard`, et
réexporte `pub use emulate::{vbe, virtio_gpu, virtio_input};` et
`pub use keyboard::mouse;` (chemins publics `s9vm::vbe`, etc.).
- `workspace/kernel/src/s9vm/emulate.rs` : `vbe`, `virtio_gpu` et
`virtio_input` sont définis sous `emulate` via `#[path]` et intégrés à
`Devices` (`vbe`, `virtio_gpu`, `virtio_keyboard`, `virtio_tablet`) ;
`keyboard.rs` héberge `mouse` (enfant `#[path = "mouse.rs"]`, réexporté) dans
`Keyboard` (`keyboard.mouse`). Ports VBE `0x1CE/0x1CF` classés
`PortKind::Vbe` et routés vers `Devices.vbe` ; pont PCI virtio (slots 8/9/10,
types GPU=16 / INPUT=18), pages MMIO `GPU_BASE=0xFEB0_6000`,
`INPUT_KEYBOARD_BASE=0xFEB0_7000`, `INPUT_TABLET_BASE=0xFEB0_8000`, lignes
IOAPIC 23/24/25 et vecteurs `0x27/0x29/0x2A` ; souris PS/2 AUX sur le 8042
(`0x60/0x64`, commandes `0xD4/0xD5`, IRQ12 ligne ISA 12). `Devices::add_display_pci()`
est appelé par `Machine::new()` ; `Machine::service_device_queues` sert
`service_control/cursor` du GPU et `service_events/status` clavier/tablette.
- `workspace/kernel/src/s9vm/display.rs` :
- modèle texte 80×25 (une cellule `u16` LE par case : octet bas = caractère,
octet haut = attribut), dirty rects (runs horizontaux, fusion verticale des
lignes alignées), `FULL` au-delà de 16 rectangles, `seq` incrémenté quand
l'écran ou le curseur change, `read_cells`/`copy_cells_bytes`.
- modèle pixels VBE : suivi par hashes FNV-1a de tuiles 64×64
(`PIXEL_TILE`, max 16×12 = `[u64; 192]` via `Vec`), `sync_pixels(width,
height, stride, tile_hashes)`, dirty tiles fusionnées en rectangles, repli
`FULL` si overflow/tout l'écran change, premier sync/géométrie changée/
transition texte→pixels en `FULL`, mêmes bornes 1024×768, `stride` de sortie
= largeur × 4. `decode_source_pixel` décode 32/24/16/15 bpp (LE) vers `0x00RRGGBB` ; `decode_source_pixel_with_palette`/`decode_indexed_pixel` decodent 8 bpp via la palette DAC VGA (LFB `Indexed8` et mode 13h) ; `planar_byte_index`/`planar_bit`/`planar_color_index`/`planar_pixel_xrgb` convertissent les pixels planaires 16 couleurs (plans 0..3, palette attribut 6 bits + bits color-page `AR 0x10/0x14` puis DAC 8 bits).
Helpers d'entrée : `scancode_to_linux_key`, `pointer_button_bits`,
`pointer_to_absolute_axis`, `pressed_insert/remove/release_all`.
- `workspace/kernel/src/s9vm/vga.rs`/`emulate.rs` : VGA 4 plans de 64 Kio (`VRAM_LEN = 256 Kio`), latches, pipelines d'écriture/lecture planaire (write modes 0–3, masks, rotate/ALU, set/reset, read modes 0/1), odd/even (SR4 bit2, GR5 bit5, GR6 bit1), modes mémoire GR6 bits 2–3 (fenêtre 0/1 `A0000-AFFFF` ; modes 2/3 `B0000`/`B8000` hors aperture piégée → 0xFF/ignoré), décalages CRTC doubleword/word (`CR14` bit6, `CR17` bit3), palette attribut 16 entrées masquées 6 bits avec color-page bits (`attribute_color`, `AR 0x10` bit7 + `AR 0x14`) et enable des plans (`color_plane_enable`), géométrie planaire générique dérivée du CRTC (`planar_geometry`, largeur multiple de 8 ≤ 1024, hauteur ≤ 768), mode 13h linéaire (`mode_13h`). La fenêtre `A0000-AFFFF` est laissée non mappée en EPT et piégée dans `handle_mmio_exit` (accès mémoire 1/2/4/8 octets servis octet par octet via `mem_read`/`mem_write` ; `REP MOVS/STOS` exécutés par `execute_string_memory`, budget `MAX_STRING_ITERATIONS = 1024` éléments/exit, budget épuisé avec `RCX != 0` laisse `RIP` sur l'instruction). Le mapping DOS (`dosboot.rs`) garde `00000-9FFFF` et `B0000..` en RAM (texte `B8000` inclus) ; la phase 0/daemon devra utiliser le même trou.
- `workspace/kernel/src/s9vm/vbe.rs` : Bochs DISPI `0x01CE/0x01CF`, ID
`0xB0C5`, registres XRES/YRES/BPP/ENABLE/VIRT_WIDTH/VIRT_HEIGHT/X_OFFSET/
Y_OFFSET, `PixelFormat` (`Indexed8`, 15/16/24/32 bpp), LFB fixe
`LFB_BASE = 0xE000_0000`, `MAX_LFB_BYTES = 4 Mio`, max 1024×768.
- `workspace/kernel/src/s9vm/mouse.rs` : PS/2 AUX sur 8042, `push_state`,
file de sortie bornée, `irq_pending` (IRQ12).
- `workspace/kernel/src/s9vm/virtio_gpu.rs` : virtio-gpu 2D MMIO v2 (device
ID 16), files contrôle (0)/curseur (1), backings `(addr, len)`, transferts/
flushes en file bornée (`take_transfers`/`take_flushes`).
- `workspace/kernel/src/s9vm/virtio_input.rs` : virtio-input MMIO v2 (device
ID 18), `new_keyboard`/`new_mouse`/`new_tablet`, files `eventq` (0)/
`statusq` (1), file d'événements bornée (`EVENT_CAPACITY = 64`), constantes
`EV_KEY`/`EV_SYN`/`EV_ABS`/`KEY_*`/`BTN_*`.
- `workspace/kernel/src/s9vm/vm.rs` :
- état display et file d'entrée par monde (`display`, `display_input`,
`display_pressed`, `display_buttons`), file bornée
`MAX_DISPLAY_INPUT_QUEUE = 64` ; `RELEASE_ALL` prioritaire : vide la file et
reste seul événement en attente ; file pleine : un pointeur remplace le
dernier pointeur en attente, le reste est abandonné.
- `sync_display_text` (nom conservé) : ordre VBE > VGA planaire > VGA mode 13h > texte. Si `vbe::config()` existe, hache la LFB fixe (32/24/16/15 bpp, ou 8 bpp indexé converti via la palette DAC VGA) par lignes lues via `read_guest_bytes` puis `DisplayModel::sync_pixels` ; sinon si une géométrie planaire reconnue est active, copie plans/palettes sous verrou runtime puis hache les pixels convertis (attribut + DAC, enable des plans) après relâchement du verrou ; sinon si `vga.mode_13h()`, lit `linear_byte` + palette DAC du modèle VGA (plus de lecture RAM de `0xA0000`) ; sinon lit la grille texte `0xB8000` et le curseur BDA `0x450` ; LFB non mappée → `OFF`.
- `map_display_lfb` mappe `LFB_BASE` sur `MAX_LFB_BYTES` en lecture/écriture
(idempotent, refuse `Busy` pendant un run) ; le daemon mappe la même plage
via `SYS_VMM_MAP_MEM` avant `START`.
- `display_info` synchronise puis renvoie le snapshot et draine les dirty rects ;
ajoute `VMM_DISPLAY_FLAG_ABSOLUTE` si `virtio_tablet.ready()` (DRIVER_OK du
pilote invité).
- `display_read` exige `seq` courant (sinon `VmError::Busy` → `EAGAIN`) ;
en texte copie les cellules ; en pixels décode la LFB guest (`stride`-aware,
32/24/16/15 bpp), le mode VGA 13h ou le VGA planaire 16 couleurs (modèle VGA,
palette attribut/DAC, enable des plans) vers XRGB8888 ligne par ligne/fenêtre
bornée, `offset` en octets accepté au milieu d'une cellule/pixel, borne
`VMM_DISPLAY_MAX_READ` (≤ 64 Kio ; le verrou runtime n'est tenu que pour cette
conversion bornée côté VGA).
- `display_input` valide les drapeaux (KEY bit0, POINTER bits 0..4,
RELEASE_ALL 0) et met en file.
- Injection câblée au prochain `RUN` (`prepare_run_devices` →
`apply_display_event`) : KEY → `virtio_keyboard` si `ready()` (EV_KEY +
EV_SYN, mapping set 1→`KEY_*`) sinon PS/2 make/break (préfixe `0xE0` si
fourni) ; POINTER absolu (`bit0`) → `virtio_tablet` si `ready()` (EV_ABS
ABS_X/ABS_Y 0..=32767, boutons EV_KEY `BTN_*` sur changement, EV_SYN) sinon
mouvement absolu ignoré (dx=dy=0) mais boutons PS/2 ; POINTER relatif → PS/2
AUX clampé i8 ; molette (`data`) ignorée ; RELEASE_ALL libère touches
pressées (ensemble borné à 64) et boutons avant bascule.
- `workspace/kernel/src/syscall/vmm.rs` et `dispatcher.rs` : dispatch
605/606/607, validation ABI/pointeurs/bornes (max 64 événements par appel
607), `begin_disk`/`write_disk_range` (monde arrêté, `resize_disk` borné à
`VMM_DISK_MAX_CHUNKED_BYTES`).
- `virtio_blk.rs` : `resize_disk`, `write_disk_range` ; `SYS_VMM_LOAD_DISK`
(593) inchangé.

### 2.2 Protocole `s9vm-control` (`workspace/components/s9vm-control/src/lib.rs`)

- En-tête 12 o : `magic "S9VM"`, `version = 1 (u16)`, `opcode: u8`,
`status: u8`, `payload_len: u16`, `reserved: u16` ; total ≤ `MAX_PAYLOAD` 1008.
- Opcodes (inchangés côté display) :
- requêtes `OP_DISPLAY_INFO = 0x09`, `READ = 0x0A`, `INPUT = 0x0B`,
`OPEN = 0x0C`, `SYNC = 0x0D`, `CLOSE = 0x0E` ;
- réponses `RSP_DISPLAY_INFO = 0x87`, `DATA = 0x88`, `WRITTEN = 0x89`,
`OPENED = 0x8A`, `SYNCED = 0x8B` ; `DISPLAY_CLOSE` répond `RSP_OK` (`0x83`).
- Corps :
- `DISPLAY_INFO` : `id: u64`.
- `DISPLAY_READ` : `id: u64, seq, x, y, width, height, offset` (u32),
réponse `DATA` : `seq: u32, len: u16, bytes` (≤ `MAX_DISPLAY_READ = 960`).
- `DISPLAY_INPUT` : `id: u64` + 0..=60 événements de 16 o.
- `DISPLAY_OPEN` : `id: u64` + chemin de port ASCII imprimable ≤ 96 o.
- `DISPLAY_SYNC` / `DISPLAY_CLOSE` : `id: u64, session: u32`.
- `DISPLAY_OPENED` : `session, region_handle, region_len, mode, format, seq,
width, height, stride, cursor_x, cursor_y`.
- `DISPLAY_SYNCED` : `mode, format, flags, rect_count, seq, width, height,
stride, cursor_x, cursor_y, rects[16]`.
- Région partagée `S9DISP1` : page d'en-tête 4096 o puis surface à l'offset
4096 ; en-tête magic `"S9DISP1\0"` à 0, version u32=1 à 8, mode u8 à 12,
format u8 à 13, flags u16 à 14, seq u32 à 16, width/height/stride u32 à
20/24/28, cursor_x/y u32 à 32/36, rect_count u32 à 40, rects[16] (16 o) à 48 ;
taille max `4096 + 1024*768*4 = 3 149 824` octets.

### 2.3 Daemon `s9vm-vmm` (`workspace/components/s9vm-vmm`)

- `src/display.rs` : miroir des structs ABI et wrappers des syscalls 605-607
(numéros en littéraux, appels `strat9_syscall::syscall2/4`).
- `src/main.rs` :
- Broker display inchangé : `DisplayInfo`, `DisplayRead` (≤ 960 o/appel),
`DisplayInput` (décode 0..=60 événements, renvoie le nombre accepté),
`DisplayOpen` (≤ 4 sessions, une par monde, région `DISPLAY_REGION_MAX_LEN`
exportée en `CAP_RIGHT_READ` au port webadmin), `DisplaySync` (force `FULL`
si géométrie changée/premier sync, lectures noyau 4096 o, en-tête fence
release), `DisplayClose` idempotent et `daemon_display_drop_world`.
- `daemon_start` mappe la LFB fixe `0xE000_0000` (4 Mio, RW) via
`SYS_VMM_MAP_MEM` avant la création de vCPU/START.
- Phase 4 disque : `SYS_VMM_DISK_BEGIN = 608`, `SYS_VMM_DISK_WRITE = 609`,
`VMM_DISK_MAX_CHUNKED_BYTES = 512 Mio` ; `VirtioBlk::{resize_disk,
write_disk_range}`, `vm::{begin_disk,write_disk_range}`, daemon
`vmm_disk_begin`/`vmm_disk_write` ; lecture de `/initfs/...` par blocs de
64 Kio (`load_initfs_disk_chunked`) avec capacité arrondie au secteur 512 o.
- Aucun test unitaire `#[test]` dans `s9vm-vmm`.

### 2.4 Webadmin (`workspace/components/s9vm-webadmin`)

- Route WS exacte `GET /api/vms/<id>/display/ws HTTP/1.1` (`ws.rs`),
authentification par **première trame texte = token** (timeout 2 s, partage le
limiteur d'échecs avec le REST/console). Un seul slot WS graphique global
réservé sur les 4 clients simultanés.
- `display_proto.rs` : codec local des messages ci-dessus, parsing borné du
JSON client (`{"type":"key","code":N,"down":bool}`,
`{"type":"pointer","dx":N,"dy":N,"buttons":N}`,
`{"type":"pointer","abs":true,"x":N,"y":N,"buttons":N}` (x/y clampés
0..=65535), `{"type":"release"}` ; champs inconnus refusés, ≤ 9 champs).
- `display_session.rs` : boucle coopérative (~50 ms). En texte : `DISPLAY_INFO`
puis `DISPLAY_READ` par rectangles (≤ 4000 o), vérifie que `seq` n'a pas
changé avant d'émettre ; le JSON `info` inclut `absolute` et est renvoyé quand
la géométrie ou ce drapeau change. En pixels : `DISPLAY_OPEN`, mappe la région
en lecture seule, `DISPLAY_SYNC`, relit l'en-tête partagé à chaque sync
(`seq`, géométrie, `flags` dont `ABSOLUTE`), renvoie `info` si le drapeau
change, chunks de 64 Kio, RLE PackBits seulement si strictement plus court
sinon `raw`. Inputs :
file d'attente ≤ 4×60 événements, lots de 60 max, `release_all` au drop,
fermeture 1008 si backlog input dépassé.
- `rle.rs` : PackBits (0..=127 littéral n+1 octets, 129..=255 répétition
257-n, 128 ignoré, pas de répétition sous 3 octets).
- Frames serveur : JSON `info`/`text` (+ frame binaire cellules `u16` LE) et
`pixels` (+ frame binaire chunk `raw|rle`) ; toute trame client non texte ou
JSON invalide ferme la WS (1007/1008).
- `assets/dashboard.html` : onglet console graphique canvas, CP437 8×16 avec
palette VGA et curseur clignotant (530 ms), pixels XRGB8888, `fit`/plein
écran, reconnexion backoff. Clavier `KEY_SCANCODES` (set 1) inchangé. Souris :
si `info.absolute` est faux, pointer lock relatif inchangé (`movementX/Y`,
`e.buttons`) ; s'il est vrai, pas de pointer lock, `pointermove/down/up` dans
le canvas convertis en coordonnées 0..65535 relatives à la zone image
réellement dessinée (échelle/letterbox du canvas), envoi
`{"type":"pointer","abs":true,"x":N,"y":N,"buttons":mask}` (masque 0..7),
`pointerleave` renvoie `buttons=0` ; `Escape`/perte de focus → `release`.
Pas de molette UI. `node --check` OK.

## 3. Entrées clavier / souris

- Format filaire : 16 o `kind/flags/code/x/y/data`.
- `KEY (0)` : `flags bit0 = 1` appui, `code` = scancode PS/2 set 1.
- `POINTER (1)` : `flags bit0` absolu, `bit1` gauche, `bit2` droit,
`bit3` milieu, `bit4` molette ; `x/y` coordonnées (absolu) ou deltas signés
(relatif) ; `data` molette. Le webadmin envoie de l'**absolu** (`bit0=1`,
`x/y` 0..=65535) quand le JSON `info` annonce `absolute:true` (tablette prête),
sinon du **relatif** (`bit0=0`, `x/y` = `dx/dy`) avec gauche/droit/milieu
depuis `e.buttons` et `data=0`.
- `RELEASE_ALL (2)` : `flags=0`, libère tout.
- Acheminement (au RUN suivant) : clavier → `virtio_keyboard` si prêt sinon
PS/2 8042 ; pointeur absolu → `virtio_tablet` si prêt sinon mouvement ignoré
(boutons PS/2 conservés) ; pointeur relatif → PS/2 AUX ; molette ignorée.
- Sécurité : validation type/drapeaux (noyau et webadmin) ; file noyau
coalesce les pointeurs quand pleine ; `RELEASE_ALL` prioritaire ; ensemble
des touches pressées borné à 64 ; le webadmin ferme la WS si backlog > 4 lots.

## 4. Modèles phase 2-4 et phases

| Phase | Contenu | Statut réel |
|---|---|---|
| 0 | Boot via daemon, `HLT` bloquant, corrections VGA | **Absente de cette branche** (autre branche). Bloque l'usage de bout en bout. |
| 1 | Texte VGA 80×25 : modèle noyau, ABI 605-607, broker, WS, canvas | **Codée et câblée** jusqu'au canvas. Tests hôtes/purs uniquement ; pas de test QEMU/navigateur réel. |
| 2 | VBE Bochs DISPI + LFB fixe, pixels XRGB8888, région partagée, RLE, virtio-gpu | **Câblée** : `vbe`/`virtio_gpu` dans `Devices`/`Machine`, ports `0x1CE/0x1CF` et PCI slot 8/MMIO/IRQ câblés ; mode pixels noyau (tuiles 64×64, dirty rects, 32/24/16/15 bpp), daemon mappe la LFB et lit les pixels guest. ROM SeaVGABIOS Bochs DISPI/VBE reconstruite et intégrée (`seabios-vgabios-bochs-1.17.0.bin`). |
| 3 | Souris PS/2 et entrées | **Câblée** : `keyboard.mouse` (8042 AUX, IRQ12) et `virtio_keyboard`/`virtio_tablet` dans `Devices` ; injection `display_input` au RUN (clavier virtio/PS2, pointeur tablette/PS2). |
| 4 | Linux : virtio-gpu, virtio-input clavier/souris/tablette absolue | **Câblée côté hôte** : modèles déclarés, PCI slots 8/9/10, MMIO/lignes/vecteurs, files servies dans `service_device_queues`, disque chunké 512 Mio, chargement Linux bzImage branché (noyau `linuxload.rs`, `SYS_VMM_LOAD_LINUX=612`, détection `HdrS` dans le daemon, registres `boot_protocol_64`). Pas de test Linux réel sous VT-x. |

## 5. Sécurité et limites

- v1 **sans Windows, sans UEFI, sans OVMF** ; les guests concernés ne sont pas
supportés par cette console.
- Bornes : dirty rects ≤ 16 (sinon `FULL`), lecture noyau ≤ 64 Kio/appel
(broker 960 o/appel), région ≤ `4096 + 1024×768×4`, dimensions max
1024×768, tuiles pixels max 192, sessions display daemon ≤ 4, file input
noyau 64 événements, touches pressées ≤ 64, événements/appel ≤ 60
(webadmin/noyau ≤ 60/64), chunks pixels 64 Kio, backlog WS ≤ 240 événements,
disque chunké ≤ 512 Mio (chunk `DISK_WRITE` ≤ 16 Mio), grant mémoire
**lecture seule** (`CAP_RIGHT_READ`) via port IPC fourni par le webadmin
(pas de grant au client WS).
- Toute donnée invité/webadmin est validée (géométrie, `rect_fits`, `seq`,
en-tête partagé, JSON borné, statuts typés) ; parseurs testés sans panique.
- Limites réelles restantes :
- ROM SeaVGABIOS **Bochs DISPI/VBE reconstruite et intégrée**
(`seabios-vgabios-bochs-1.17.0.bin`, `CONFIG_VGA_BOCHS=y`, 39424 octets) ;
le modèle VBE noyau cible `0x1CE/0x1CF`.
- modes VGA planaires 16 couleurs, latches, odd/even, modes mémoire GR6 0–3, décalages CRTC doubleword/word, read modes 0/1, color-page bits attributs, géométrie planaire générique (≤ 1024×768), piégeage EPT `A0000-AFFFF` et `REP MOVS/STOS` sont implémentés (4 plans 64 Kio, rendu via palette attribut/DAC, budget `MAX_STRING_ITERATIONS = 1024` éléments/exit, mapping DOS avec trou `A0000-AFFFF`) ; le VBE linéaire et le mode VGA 13h (320×200×8 via le modèle VGA) sont câblés ; la palette DAC VGA est réelle (3C7/3C8/3C9/3C6) et sérialisée dans `S9DEVS4` avec latches + VRAM 256 Kio (`VGA_PLANAR_SNAPSHOT_LEN`). Limites restantes du modèle VGA : `bank_offset` (VBE bank, GR6 mode 1) non modélisé, modes mémoire 2/3 hors aperture piégée `A0000-AFFFF` (B0000/B8000 non piégés), pas de test runtime BIOS/QEMU réel.
- bzImage Linux : chargement noyau/syscall 612/daemon branché (`linuxload.rs`, `VMM_ABI_VERSION=9`), initrd daemon et noyau ≤ 16 Mio alignés (`VMM_LINUX_INITRD_MAX`), RAM invitée 128 Mio réellement mappée en EPT (RWX, hors trou VGA `A0000-AFFFF`, rollback compris) ; pas de boot réel vérifié sous VT-x ; BSS statique daemon mesurée 33 919 856 o (`GUEST_ELF` 16 Mio + `INITRD` 16 Mio, sous `MAX_ELF_SIZE` 64 Mio du loader ELF ; mémoire silo réelle non testée) ; le mapping EPT complet alloue ~128 Mio de frames invité par monde Linux (quota monde 1 GiB).
- snapshot `S9DEVS4` inclut VBE, souris PS/2, palette DAC VGA, latches et
VRAM VGA 256 Kio (`VGA_PLANAR_SNAPSHOT_LEN`), virtio-gpu et
virtio-input ; `S9DEVS3` reste lisible (sans ces champs, palette DAC remise à
zéro, VRAM/latches à zéro et nouveaux modèles réinitialisés).
- LFB suppose les offsets x/y nuls ; le 8 bpp indexé utilise la palette DAC VGA (pas de palette VBE dédiée) ;
pas de test runtime QEMU/navigateur ; pointeur absolu navigateur activé
seulement si le noyau/daemon annonce `ABSOLUTE` (tablette virtio prête après
initialisation du pilote invité Linux), sinon pointeur relatif pointer lock
(OS legacy DS/BIOS).
- pas d'audio, pas de glyphes hors CP437, pas de curseur matériel en pixels,
pas de molette UI, bascule texte↔pixels non prouvée en runtime, phase 0
externe indispensable.

## 6. Tests présents et vérification

Tests purs/hôtes présents (aucun test QEMU ni navigateur réel) :

- `workspace/s9vm-tests/tests/s9vm_display.rs` — 10 tests : layout ABI,
dirty rects/fusion/overflow `FULL`, curseur, `read_cells`, offsets mi-cellule,
mode `OFF`.
- `workspace/s9vm-tests/tests/s9vm_display_pixels.rs` — 15 tests : sync
pixels/full initial, hashes stables, dirty tiles/fusion, clamp bord,
overflow/plein écran → `FULL`, géométrie invalide, transition texte↔pixels,
`copy_pixel_bytes`, formats 32/24/16/15 bpp, conversion planaire
index4→attribut→DAC, `hash_bytes`, mapping scancodes, pointeur, touches
pressées.
- `workspace/s9vm-tests/tests/s9vm_vga_planar.rs` (12), `s9vm_decode_rep.rs`
et `s9vm_emulate.rs` couvrent le modèle planaire, le décodage REP et les
exits EPT VGA (MOV lecture/écriture multi-octets, REP STOSB budget/DF,
REP MOVSB VGA↔RAM).
- `workspace/s9vm-tests/tests/s9vm_display_devices.rs` — 24 tests : VBE,
souris PS/2, virtio-gpu, virtio-input.
- `workspace/s9vm-tests/tests/s9vm_display_wiring.rs` — 4 tests : ports VBE
routés via `handle_exit`, délégation souris AUX 8042, round-trip snapshot
clavier/souris 8042, identités PCI GPU/INPUT.
- `workspace/s9vm-tests/tests/s9vm_abi.rs` — 37 tests (dont version ABI 8,
tailles structs display et constantes disque).
- `workspace/s9vm-tests/tests/s9vm_virtio_blk.rs` — 28 tests (dont
`resize_disk`/`write_disk_range`), `s9vm_emulate.rs` (round-trip S9DEVS4,
legacy S9DEVS3, rejets, exits EPT VGA/REP),
`s9vm_pci.rs` (50), `s9vm_keyfeed.rs` (8).
- `workspace/components/s9vm-control/src/lib.rs` — 24 tests (display
roundtrips/layouts/région).
- `workspace/components/s9vm-webadmin` — tests lib (44) dont `display_proto.rs`
(8), `rle.rs` (3), `ws.rs` (19) ; `node --check` sur `dashboard.html` OK.
- `workspace/components/s9vm-vmm` — pas de test unitaire.

Commandes de vérification (non exécutées dans le cadre de ce document, pas de
build lourd demandé) :

```sh
cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --test s9vm_display
cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --test s9vm_display_pixels
cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --test s9vm_display_devices
cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --test s9vm_display_wiring
cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --test s9vm_abi
cargo test --manifest-path workspace/s9vm-tests/Cargo.toml --test s9vm_virtio_blk
cargo test --manifest-path workspace/components/s9vm-control/Cargo.toml
cargo test --manifest-path workspace/components/s9vm-webadmin/Cargo.toml
cargo check -p strat9-kernel --target x86_64-unknown-none
```

Non testé : exécution réelle QEMU/KVM, navigateur réel, parcours complet
boot→VBE→canvas, injection d'entrées dans un invité réel, snapshot/migration
du display et des nouveaux périphériques.
