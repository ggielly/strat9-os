# Serveur graphique userspace — audit, prérequis noyau et plan d'exécution

Statut : document de travail destiné à un agent de codage.
Remplace, pour l'exécution, la « Spécification et mandat d'implémentation » du serveur graphique Strat9 : le choix directeur (serveur en userspace, protocole natif, entrée centralisée, composition logicielle, terminal en fenêtre) est conservé ; l'ordre des travaux et les hypothèses sur le noyau sont corrigés d'après la lecture du code.

## 0. Comment lire ce document

- **Lu** : constaté en lisant le code à la date ci-dessus. **Non exécuté.** Chaque ligne « Lu » doit être confirmée ou infirmée par un test de la section 3 avant de s'y fier.
- **Mesuré** : produit par l'exécution d'un test. Aucune ligne n'a ce statut à la rédaction ; la section 9 est à remplir.
- **Décision** : choix proposé. Une décision n'est modifiée que par un résultat de test, écrit dans la section 9.
- Les chemins sont relatifs à `workspace/` (racine Cargo `strat9-os/`).
- Règle absolue : ne jamais inventer un syscall, un droit ou une garantie ; ne jamais déclarer un test réussi parce que le code compile.

## 1. Ce que le dépôt fait déjà (Lu)

| # | Propriété | Où | Constat | Conséquence |
| --- | --- | --- | --- | --- |
| E1 | Attente multiplexée | `kernel/src/syscall/poll.rs:52` `sys_poll` | `_timeout_ms` ignoré ; tout fd valide est déclaré prêt avec les événements demandés. `sys_handle_wait` (`dispatcher.rs:700`) attend **un seul** handle, avec échéance. | Pas d'attente « plusieurs sources + échéance ». La boucle serveur doit d'abord en disposer (K2). |
| E2 | Envoi non bloquant | `kernel/src/ipc/port.rs:112` `Port::send` | Bloque si la file est pleine (`PORT_QUEUE_CAPACITY = 16`). `Port::try_send` existe (`port.rs:161`). Aucun syscall d'envoi non bloquant trouvé dans `abi/src/syscall.rs` (seuls `SYS_IPC_TRY_RECV` 207 et `SYS_CHAN_TRY_RECV` 223 existent côté réception). `SYS_CHAN_*` (220-223) est à évaluer avant d'ajouter quoi que ce soit. | Un client qui ne lit plus gèlerait le serveur (K1). |
| E3 | Identité de l'émetteur | `kernel/src/syscall/ipc_port.rs:94-95` | Le noyau écrase `msg.sender` par `cap.badge` de la capability d'envoi. Le badge est copié tel quel par `handle_grant` (`dispatcher.rs:752`, `cap.clone()`) et par `fork` (`syscall/fork.rs:199`). | Non falsifiable, mais identifie une **capability**, pas un processus. L'identité de session = la capability de session. Le commentaire de `abi/src/data.rs:429` (« PID/TID ») est périmé. |
| E4 | Grant | `dispatcher.rs:752` `sys_handle_grant` | Destinataire désigné par PID (`get_task_by_pid`) ; exige le droit `grant` ; clone **tous** les droits ; aucune notion d'incarnation du PID. | Pas de masque de droits, pas de protection contre la réutilisation de PID (K3). |
| E5 | Export de région | `kernel/src/syscall/mmap.rs:684`, `kernel/src/memory/region_cap.rs` | L'export prend l'adresse de départ d'une région suivie ; la capability créée a **lecture, écriture, exécution, grant, revoke**. `map_region` applique `droits de la région ∩ droits de la capability` → l'importeur obtient RW si la région est RW. L'export enregistre une identité de mapping par page ; `map_region` épingle chaque bloc (refcount). | Pas de handle lecture seule (K4). Durée de vie des pages vraisemblablement correcte, **à mesurer** (M5, M6). |
| E6 | Propriété de l'écran | `kernel/src/vasistas_state.rs`, `kernel/src/hardware/video/vasistas_scheme.rs:186-230, 461, 585-612` | Compteur `VASISTAS_OWNERS` ; `OWNER_PID` posé uniquement à la transition 0→1 et effacé uniquement quand le compteur retombe à 0. L'open en écriture n'est pas exclusif. `DMG2` n'est accepté que du PID `OWNER_PID`. `mmap_frames` expose les frames de la surface noyau ; le commentaire dit explicitement que les frames survivent au handle et au mapping. Aucune révocation. L'open de `snapshot` n'est soumis à aucun contrôle. | Si la GUI ouvre avant que la console ferme, elle est refusée tant que **tous** les handles ne sont pas fermés. Un ancien mapping reste inscriptible. Capture d'écran ouverte à tous (K5). |
| E7 | Panic noyau | `vasistas_state.rs` (en-tête) | La sortie de panic reste série seule : le noyau ne reprend jamais le framebuffer. | Le risque « writer noyau concurrent pendant un panic » du plan source est sans objet. |
| E8 | PTY | `kernel/src/vfs/pty_scheme.rs` | `open/read/write/close/stat/readdir` ; aucune opération de taille de fenêtre. | Pas de redimensionnement PTY : limitation à documenter pour le terminal, ou K6. |
| E9 | Entrée | `strate-input`, `strate-console`, `strate-graphical`, `s9vm-console` | Après Jalon 3 : `inputd` est lancé, ouvre `/dev/input/kbd`+`mouse` en exclusif et distribue via `/srv/input` ; les quatre composants ne lisent plus `/dev/input`. | K7 actif ; un seul lecteur userspace. Le shell noyau reste un second consommateur clavier (limite §9.16). |
| E10 | Démo graphique | `components/strate-graphical/src/main.rs` (1107 l., un seul fichier) | Fenêtres dans le même processus, framebuffer mappé `MAP_SHARED`, repli sur un `Vec`. Un `memcmp` plein écran protège la présentation (`damage_bbox`). Licence `GPL-3.0-or-later`. | Réutilisable comme référence de rendu et d'entrée, pas comme base de serveur. **Retiré (2026-11-29)** |
| E11 | `fbsurface` | `kernel/libs/fbsurface` | Aucune dépendance. Sous `kernel/libs/` : à extraire avant usage par un binaire userspace. | Vérifier qu'il compile hors noyau (`no_std`). |
| E12 | Test existant | `components/strate-mem-test/src/mem_region_proc.rs` | Région de 2 pages, fork, grant par PID, écritures croisées, `handle_revoke` côté importeur. | Ne couvre pas : 5 pages, exporteur qui `munmap`/ferme, exporteur qui meurt, restriction de droits, re-grant. D'où `test_gui_mem`. |

Non vérifié (à lire avant de figer le transport) : le badge reçu par un client qui fait `ipc_connect` (`SYS_IPC_CONNECT`) ; le comportement d'un mapping après la mort de l'exportateur sous SMP (shootdown TLB) ; les compteurs mémoire disponibles.

## 2. Décisions révisées par rapport au plan source initial interne

1. **« Aucune modification noyau » est abandonné.** Les prérequis K1-K7 (section 5) sont des petits changements isolés, chacun avec un test. Ils précèdent le serveur.
2. **Transport : `SHM_CPU` coopératif est le chemin principal** ; `COPY_TILES` n'existe que comme faux transport des tests hôte. Justification : 1280×800 en tuiles de 16×14 px ≈ 4 600 messages/image à travers une file de 16 ; inutilisable comme transport réel.
3. **Client hostile et SHM.** Un client qui modifie les pixels pendant le blit produit au pire des pixels incohérents (sûr si le serveur ne lit que via un module `shared_pixels` à lectures bornées). Le risque réel est un mapping qui disparaît ou devient fautif pendant la lecture : c'est M5/M6 qui le tranche. Le mode « durci » (région en lecture seule côté serveur, pages dédiées par slot) dépend de K4 et reste hors MVP.
4. **Identité** = capability de session (badge, E3), jamais un PID du message. Le serveur crée un port de requêtes par client ; le badge de ce port identifie la session. Le bootstrap par PID (E4) n'est utilisé que pour des clients coopératifs approuvés tant que K3 n'est pas fait.
5. **Composition dans un backbuffer privé** par défaut, jamais de lecture-modification-écriture du framebuffer. Le `memcmp` plein écran de la démo est remplacé par la propagation explicite de damage.
6. **Gardés du plan source, inchangés** : séparation configuration / crédit / `BUFFER_RELEASE` / `FRAME_DONE` ; commit atomique ; serial de configuration acquitté ; le serveur conserve le buffer courant ; identifiants `u64` index+génération privés à la session ; tout calcul de taille avec opérations vérifiées ; stride réel du pilote ; files bornées ; quotas hors heap.
7. **Hors périmètre jusqu'à nouvel ordre** : zone de confiance et écran d'authentification, presse-papiers, glisser-déposer, capture, injection, multi-écran actif, alpha, WM séparé, toolkit, LVGL/Slint, accélération 3D, compatibilité Wayland/X11. Leur conception figure dans le plan source ; ne pas la reprendre ici.

## 2.1 Nommage des composants

`lucarne` est réservé au **bureau** (Jalon 5, non implémenté), propulsé par le compositeur Vasistas. Le crate client actuel n'est pas Lucarne : c'est le SDK/démo du client Vasistas.

Renommage effectué (mapping appliqué dans tout le dépôt) :

- `vasistas-protocol` / `vasistas_protocol` (ex-`display-protocol`) — protocole filaire v1.
- `vasistas-core` / `vasistas_core` (ex-`display-core`) — machine à états métadonnées du serveur.
- `vasistas-backend` / `vasistas_backend` (ex-`display-backend`) — contrat backend pixels/DMG2.
- `vasistas` (ex-`strate-display`) — binaire du serveur/compositeur, `/dev/vasistas`, `/srv/vasistas`.
- `vasistas-client` / `vasistas-demo` (ex-`display-client` / `display-demo`) — SDK client (lib `vasistas_client`) et démonstrateur. `lucarne` est réservé au bureau (Jalon 5, non implémenté).
- Noyau : `vasistas_state.rs` (ex-`display_state.rs`), `vasistas_scheme.rs` (ex-`display_scheme.rs`), `VASISTAS_OWNERS`, `try_acquire_vasistas`, `release_vasistas`, `vasistas_owner_pid`, `vasistas_owned`, `register_vasistas_scheme`.

Les identifiants de fil (`S9DP`, `DMG2`, opcodes, formats de pixels) et les noms de types (`DisplayCore`, `DisplayBackend`, `Server`, ...) sont inchangés.

## 3. Les trois tests d'audit

Fichiers : `components/strate-mem-test/src/gui_{common,mem,authority,display}.rs`, binaires `test_gui_mem`, `test_gui_authority`, `test_gui_display` déclarés dans `components/strate-mem-test/Cargo.toml`. Ils compilent (`cargo build --target x86_64-unknown-none --release -Z build-std=core,alloc -Z build-std-features=compiler-builtins-mem`, depuis le crate). **Aucun n'a été exécuté.**

### 3.1 Format des résultats

Chaque ligne est `[<test>] <TAG> <libellé> :: <détail>`.

- `CHECK-OK` / `CHECK-FAIL` : propriété indispensable. Un `CHECK-FAIL` fait sortir le binaire en code 1 et **bloque** le jalon concerné.
- `GAP-PRESENT` : la limitation existe aujourd'hui (constat d'audit, pas un échec). Chaque `GAP-PRESENT` correspond à un prérequis noyau ou à une règle de contournement (colonne « si présent » ci-dessous).
- `GAP-ABSENT` : la propriété voulue est déjà vraie.
- `INCONCLUSIVE` : l'expérience n'a pas pu trancher ; le détail dit pourquoi.

### 3.2 Branchement et exécution

Les tests existants se lancent depuis le shell noyau (`kernel/src/shell/commands/sys/mod.rs:1244` `cmd_test_mem_region_proc_impl` charge `/initfs/test_mem_region_proc`). Pour les nouveaux :

1. Vérifier comment `/initfs/test_mem_region_proc` est empaqueté (`Makefile.toml`, `kernel/src/lib.rs:1821`) et faire de même pour les trois binaires.
2. Ajouter trois commandes calquées sur `cmd_test_mem_region_proc` (`sys/mod.rs`, `sys/test_*.rs`, enregistrement dans `commands/mod.rs:147`, ligne d'aide dans `help/mod.rs:119`).
3. Lancer sous QEMU (`cargo make run-test` ou `run-gui-smp`) ; relancer `test_gui_mem` avec **SMP et sans SMP**, et `test_gui_display` en démarrant **sans** `strate-console`/`strate-graphical` propriétaires de l'écran (le test vérifie `owner=kernel` et sinon répond `INCONCLUSIVE`).
4. Coller la sortie brute dans la section 9. Ne pas résumer.

### 3.3 `test_gui_mem` — preuve 1 (mémoire)

Région anonyme de 5 pages, graine pseudo-aléatoire + marqueur au premier et au dernier octet de chaque page, exportée puis importée par un processus fils.

| Ligne | Vérifie | Si `CHECK-FAIL` / `GAP-PRESENT` |
| --- | --- | --- |
| M2 `fresh region is zero-filled` | Pages mises à zéro avant exposition | Fuite d'un autre processus : arrêt, corriger le noyau avant tout partage. |
| M1 `child mapped and verified all 5 pages`, `child writes visible to parent`, `parent writes visible to child` | Partage correct des 5 pages, y compris frontières, dans les deux sens | Bug de l'export/map multipage : corriger la primitive, ne pas la contourner par de la contiguïté physique. |
| M4 `importer can re-grant` | Possibilité de re-granter | `GAP-PRESENT` attendu : un client pourrait diffuser la région ; règle : le serveur ne remet jamais de handle de région à un client non approuvé avant K4. |
| M3 `exporter cannot make the region read-only for the importer` | Un `mprotect(READ)` de l'exportateur n'affecte pas l'importeur | `GAP-PRESENT` attendu : confirme K4 ; pas de mode durci. |
| M5 `pages survive exporter munmap + handle_close` | Les pages restent vivantes tant que l'importeur les mappe | `CHECK-FAIL` : `SHM_CPU` interdit. |
| M6 `pages survive exporter process exit` | Idem à la mort de l'exportateur | `CHECK-FAIL` : `SHM_CPU` interdit. |

Limites : pas de kill brutal de l'exportateur (aucune primitive trouvée), pas de mesure de comptabilité, pas de pression mémoire. À ajouter si une primitive apparaît.

### 3.4 `test_gui_authority` — preuve 2 (autorité)

| Ligne | Vérifie | Si présent |
| --- | --- | --- |
| A1 `kernel overwrites forged sender` | `sender` non falsifiable | `CHECK-FAIL` : le transport n'est pas utilisable pour l'identité ; arrêter. |
| A2 `receiver cannot tell two processes sharing a port capability apart` | Badge = capability, pas processus | `GAP-PRESENT` attendu (E3) : identité = capability de session, un port par client, jamais partagé. |
| A3 `grant to nonexistent pid` / `reaped pid is refused` | Refus d'un destinataire inexistant | `CHECK-FAIL` : grant inutilisable. |
| A4 `grant to an exited-but-unreaped process succeeds` | Livraison dans un zombie | `GAP-PRESENT` : fuite de handle dans un mort ; corrigé par K3. |
| A5 `grant addressed to a stale PID reaches a new process` | Réutilisation de PID | `GAP-PRESENT` : bootstrap par PID interdit hors clients approuvés ; K3 obligatoire pour un client non approuvé. `INCONCLUSIVE` si le PID n'est pas réutilisé en 400 forks : noter l'allocateur de PID (monotone ?) et traiter la course comme théorique, pas comme exclue. |
| A6 `SYS_HANDLE_WAIT_MANY` : port vide + pipe vide, échéance 100 ms | Attente multi-sources + échéance | `GAP-PRESENT` attendu (E1) : K2. Après K2 : `GAP-ABSENT` (timeout 100 ms, réveil sur le pipe, §9.2). |
| A7 `a non-blocking send returns EAGAIN when the port queue is full` | Envoi non bloquant | `GAP-PRESENT` attendu (E2) : K1. Après K1 : `GAP-ABSENT` (mesuré §9.2). |

### 3.5 `test_gui_display` — preuve 3 (propriété de l'écran)

N'écrit que la première page du framebuffer. Précondition : aucun processus userspace ne possède l'écran.

| Ligne | Vérifie | Si présent |
| --- | --- | --- |
| `owner can present` | Le propriétaire peut présenter | `CHECK-FAIL` : la précondition n'est pas remplie ou le scheme est cassé. |
| D1 `a second process can open the screen writable` | Exclusivité de l'open | `GAP-PRESENT` avant K5 ; après K5 `GAP-ABSENT` (second open `EBUSY`, §9.3). |
| D2 `non-owner DMG2 is refused` | Un non-propriétaire ne peut pas présenter | `CHECK-FAIL` : écritures concurrentes possibles, arrêter. |
| D3 `ownership is released on close and the next process can present` | Transfert/effacement de `OWNER_PID` | Après K5 `GAP-ABSENT` : propriétaire effacé, nouveau propriétaire peut présenter (§9.3). |
| D4 `an old writable mapping can write the live screen` | Révocation / innocuité du mapping | Après K5 `GAP-ABSENT` : écran régénéré à la restitution, le mapping ancien n'atteint pas le nouvel écran (§9.3). |
| D5 `an arbitrary process can open the full-screen snapshot` | Contrôle d'accès du snapshot | Après K5 `GAP-ABSENT` : snapshot réservé au propriétaire (§9.3). |

## 4. Questions bloquantes du plan source : statut

| Question | Statut |
| --- | --- |
| Identité d'émetteur non falsifiable ? | Oui (E3), par capability. Reste à lire : badge attribué par `ipc_connect`. |
| Distingue deux incarnations d'un PID ? | Le badge oui (propre à la capability) ; `handle_grant` non (E4, test A5). |
| Envoyer sans bloquer ? | Oui depuis K1 : `SYS_IPC_TRY_SEND` (209), `EAGAIN` si file pleine (A7 `GAP-ABSENT`, §9.2). |
| Attendre plusieurs sources + échéance ? | Oui depuis K2 : `SYS_HANDLE_WAIT_MANY` (7), handles et fds, échéance ns (A6 `GAP-ABSENT`, §9.2). |
| Droit pour écrire dans un port ? | `write` sur la capability de port (`ipc_port.rs:70-82`, `sys_ipc_send`). |
| Restreindre / annuler un grant ? | Non restreindre (E4). Annuler : `handle_revoke` existe côté détenteur (`dispatcher.rs:778`), annulation d'un grant non consommé à étudier. |
| Un mapping garde-t-il les pages vivantes ? | Vraisemblablement (E5), tests M5/M6. |
| Propriétaire initial peut invalider un mapping distant ? | Non, pas de primitive (test M3). |
| Pages initialisées avant exposition ? | Test M2. |
| Shootdown TLB multi-CPU ? | Non vérifié ; relancer `test_gui_mem` en SMP. |
| Ancien mapping de `/dev/vasistas` après restitution ? | Après K5 : écran régénéré, mapping ancien sans effet sur le nouvel écran (D4 `GAP-ABSENT`). |
| Exclusion writer noyau / userspace pendant un panic ? | Sans objet (E7). |
| Compteurs mémoire séparant heap, régions, mappings ? | Non vérifié. |

## 5. Prérequis noyau

Un changement = un commit = un test qui échoue avant et passe après. Ordre de priorité.

| ID | Changement | Dépend de | Test d'acceptation |
| --- | --- | --- | --- |
| K5 | Écran : open en écriture exclusif (`EBUSY`) ; `OWNER_PID` suit le détenteur restant ou est effacé à la fermeture du propriétaire ; mapping du framebuffer lié à une génération de propriétaire et révoqué (ou rendu inoffensif) à la restitution ; `snapshot` soumis à un droit | `test_gui_display` | D1, D3, D4, D5 deviennent `GAP-ABSENT`, D2 reste `CHECK-OK`. |
| K1 | Envoi non bloquant sur port (exposer `Port::try_send`, ou évaluer `SYS_CHAN_*`), erreur `EAGAIN` quand la file est pleine | A7 | A7 `GAP-ABSENT`, la file de 16 reste inchangée. |
| K2 | Attente multi-sources avec échéance sur handles (ports, pipes, fds de scheme). Préférer une primitive « wait-many » bâtie sur `poll_handle_events` plutôt que corriger d'abord le `poll` POSIX | A6 | Un test attend sur un port et un pipe vides avec échéance 100 ms : retour `ETIMEDOUT` après ≈100 ms, puis réveil sur le premier événement. |
| K7 | `/dev/input` : un seul lecteur à la fois (`EBUSY`) | — | Deux opens simultanés : le second échoue. |
| K3 | Grant avec masque de droits et vérification d'incarnation du destinataire (génération du PID, ou grant via endpoint plutôt que PID) | A4, A5 | A4 et A5 `GAP-ABSENT`. **Conditionnel** : à faire si le plan inclut des clients non approuvés. |
| K4 | Export de région avec droits explicites (handle lecture seule, sans `grant`/`revoke` par défaut) | M3, M4 | M3 et M4 `GAP-ABSENT`. **Conditionnel** : mode durci. |
| K6 | Taille de fenêtre du PTY | — | Le terminal peut communiquer colonnes/lignes. Sinon documenter la limitation. |

### 5.1 Confirmations du jalon 0 (GAP-PRESENT → ligne K)

| Constat mesuré | Ligne K | Statut |
| --- | --- | --- |
| M3 : `mprotect(READ)` de l'exporteur n'affecte pas l'importeur ; M4 : re-grant accepté, droits `0x1f` | K4 | **Confirmé** (pas de handle lecture seule ni de masque de droits). Reste hors MVP. |
| A4 : grant vers un processus sorti non reapé accepté | K3 | **Confirmé** (pas de vérification d'incarnation). |
| A6 : `SYS_POLL` renvoie `POLLIN` sur un pipe vide | K2 | **Corrigé (jalon 1)** : `SYS_HANDLE_WAIT_MANY` (7) attend handles+fds avec échéance ; A6 `GAP-ABSENT` (100 ms puis réveil pipe). |
| A7 : `ipc_send` bloque quand la file de 16 est pleine | K1 | **Corrigé (jalon 1)** : `SYS_IPC_TRY_SEND` (209) renvoie `EAGAIN` ; file de 16 inchangée. A7 `GAP-ABSENT`. |
| Deux opens de `/dev/input/kbd` simultanés | K7 | **Corrigé (jalon 1)** : second open `EBUSY`, fermeture libère. A8 `CHECK-OK`. |
| D1 : deuxième open écriture accepté ; D3 : `OWNER_PID` ne suit pas le détenteur restant ; D4 : mapping inscriptible après fermeture ; D5 : snapshot ouvert à tous | K5 | **Corrigé (jalon 1)** : open écriture exclusif (`EBUSY`), propriétaire unique libéré à la fermeture, écran régénéré à la restitution (mapping ancien inoffensif), snapshot réservé au propriétaire. D1/D3/D4/D5 `GAP-ABSENT`. |
| M1/M2/M5/M6 `CHECK-OK` | — | Le partage de pages et leur durée de vie sont valides **sous contrat coopératif** ; K4 reste requis pour le mode durci. |
| SMP : `TLB shootdown timeout` (`tlb.rs:641`) | K8 | **Corrigé** (§9.22) : échéance fixe remplacée par renvoi IPI périodique + drain, plus le verrou XSAVE et l'échéance de réveil. 10/10 boots `-smp 2`. |

## 6. Plan d'exécution

Un jalon à la fois, chacun avec son rapport (section 8). Les jalons 1 et 2 peuvent avancer en parallèle.

### Jalon 0 — Audit exécuté

- Brancher et exécuter les trois tests (3.2) ; coller les sorties brutes en section 9.
- Lire `ipc_connect` et le badge qu'il attribue ; répondre aux « Non vérifié » de la section 1.
- Pour chaque `GAP-PRESENT`, confirmer ou retirer la ligne K correspondante.
- Critère : section 9 remplie, aucune ligne de la section 1 laissée à « Lu » si un test la couvre.

### Jalon 1 — Prérequis noyau minimaux

- K5, K1, K2, K7 : **faits et vérifiés** (A7/A6/A8 `GAP-ABSENT`, D1/D3/D4/D5 `GAP-ABSENT`, §9.2/§9.3). K3/K4 restent conditionnels (clients non approuvés / mode durci) et ne sont pas requis pour le MVP.
- Critère : atteint — tests ciblés verts, `test_mem_region_proc` `pass=21 fail=0` (§9.9), aucune logique de widget/composition ajoutée au noyau. SMP reste bloqué par le shootdown TLB (§9.4).

### Jalon 2 — Protocole et cœur sur l'hôte (indépendant du noyau)

- `vasistas-protocol` : **fait** (§9.10) — en-tête, opcodes, features, COMMIT+rectangles, et les 30 corps de A.3.1 ; 20 tests hôte.
- `vasistas-core` : **fait** (§9.11, §9.13) — métadonnées, crédit, commit, damage, quotas, backend factice, transport/faux transport, `HELLO`/`WELCOME` et dispatch. `shared_pixels` et le `DisplayBackend` réel sont livrés avec le jalon 4 (§9.12, §9.18) ; tests hôte 40 (§9.20).
- Spécification : annexe A.
- Critères : tests de longueur/flags/réservés/overflow sans panic ; tests de séquences d'états (commit sans crédit, double commit, serial futur, objet d'une autre session, destruction pendant commit) ; rendu avec damage identique au rendu de référence pixel à pixel ; fuzz du décodeur et de la machine d'états.

### Jalon 3 — Entrée unique

- **Fait** : `inputd` lancé et lié à `/srv/input`, normalisation A.5 (`input-protocol`), abonnements par port, focus explicite (`INPUTD_MSG_FOCUS`, `request_focus`, `FOCUS_GAINED/LOST`), console de secours (`console-admin`) branchée sur inputd, `strate-console`/`strate-graphical`/`s9vm-console` migrés, manifeste/silo/Makefile.
- Critère : K7 actif et vérifié (A8 `EBUSY`) ; lettres/Shift/AltGr/répétition observés ; touches mortes validées **en hôte** (`^`+e → `ê`, `¨`+e → `ë`, §9.17) ; focus runtime et graphique/s9vm validés au build seulement (pas de silo graphique actif). Voir §9.15/§9.16/§9.17.

### Jalon 4 — Un client réel, SHM coopératif

- **Fait** : `fbsurface` extrait vers `workspace/libs/fbsurface` (le noyau le consomme via `workspace = true`) ; `vasistas` (prise de possession de l'écran selon K5, backbuffer privé anonyme, `DisplayBackend` seul module connaissant `/dev/vasistas` et `DMG2`) ; SDK client `vasistas-client` ; client de démonstration `vasistas-demo`.
- Mémoire partagée confinée dans `shared_pixels` : jamais de `&[u8]` de longue durée sur une zone modifiable à distance, lectures bornées vers une copie privée.
- Critères : un processus distinct affiche, redimensionne, ferme, sans fuite croissante (compteurs de sessions, surfaces, buffers, octets) ; crash du client sans effet sur le serveur ; crash du serveur → la console de secours reprend l'écran. **Mesuré** : §9.18–§9.22. Core v1 complet : UAF, budget global A.6, SMP (`-smp 2` 10/10), multi-sessions tuilées, entrée/focus/curseur, contre-pression. Hors périmètre v1 : `CONFIGURE`, `CLOSE_REQUEST`, multi-output/alpha, K3/K4 ; le bureau **Lucarne** (Jalon 5) est un projet distinct, non implémenté.

### Jalon 5 — Bureau minimal et terminal

- Plusieurs sessions, focus, z-order, déplacement/redimensionnement, curseur logiciel, contre-pression ; extraction du moteur de `strate-console` en `terminal-core` avec deux backends (plein écran de secours, surface GUI) ; terminal relié au PTY.
- Critères : un client qui ne lit plus ou qui envoie en boucle n'immobilise pas les autres ; le terminal est utilisable sans second writer ni lecteur d'entrée concurrent ; limitation PTY (K6) documentée si non faite.

Après le jalon 5 seulement : durcissement (K3/K4, mode `SHM` durci), zone de confiance, toolkit, extensions.

## 7. Règles d'implémentation (rappel des contraintes du dépôt et du plan)

- `#![no_std]` + `alloc` ; `unsafe` toujours accompagné d'un commentaire `// SAFETY:` ; ne jamais déréférencer directement un pointeur utilisateur dans le noyau ; pas d'allocation dans un handler d'interruption ; primitives `sync` du projet ; `#[repr(C)]` sur les structures ABI.
- Tous les appels spécifiques à Strat9 passent par des adaptateurs étroits (`transport_strat9`, `memory_strat9`, `vasistas_scheme_backend`) avec des types RAII pour handles, régions mappées et réservations de quota.
- Aucun client ne reçoit : la liste des fenêtres, les PID d'autres applications, le nombre global d'objets, les coordonnées globales.
- Ne pas journaliser texte saisi, keycodes, temporalités de frappe, pixels, titres, contenu PTY.
- Licences : les composants existants sont `GPL-3.0-or-later` ; vérifier la licence effective du composant avant d'ajouter une dépendance ; ne pas recopier de code Orbital.
- Préserver les changements non commités du dépôt ; livrer des étapes petites, testées et réversibles.

### 7.1 Contrat backend (implémenté par `vasistas-backend`)

Frontière : `vasistas-core` ne connaît que des métadonnées ; `vasistas-backend` fournit les copies de pixels bornées et l'encodage `DMG2` ; `vasistas` est le **seul** module qui parle à `/dev/vasistas`, `/dev/vasistas/damage` et au framebuffer.

Invariants obligatoires :

1. **Un seul writer** : seul le serveur appelle le backend. `present` n'alloue pas, n'attend aucun client, ne prend aucun verrou de client et ne retient ni `&[Rect]` ni slice de pixels après le retour.
2. **Aucune slice longue sur la mémoire client** : les pixels sont lus via `SharedPixels` et copiés dans le backbuffer privé pendant l'appel. `SharedPixels` n'expose jamais ses octets ; toute lecture est bornée par `width/height/stride` et la longueur du buffer.
3. **Régions** : `Backend::free` n'est appelé qu'après `DisplayCore::take_retired`, donc après révocation/démontage du mapping client. Une région n'est jamais réutilisée tant qu'un client peut la mapper ; un mapping périmé doit pointer sur des frames retirées, jamais sur l'écran vivant.
4. **Cycle** : allocate → import → commit (rects validés dans la surface) → copie des damage → `DMG2` → `present` → `FRAME_DONE` (crédit) ; l'ancien buffer reste `Ready` jusqu'à `take_release` → `BUFFER_RELEASE`.
5. **Erreurs** : par appel, sans panic ; tout champ contrôlé par le client (rects, stride, dimensions) est revalidé dans le backend ; une erreur ne modifie ni l'écran ni les métadonnées.
6. **Format** : `DMG2` = `"DMG2"`, `count u16le`, `display u16le`, puis `{x,y,w,h} u16le` par rect ; le parseur noyau ignore `w==0||h==0` et exige `len >= 8+count*8`. Le serveur n'émet que des rects non vides, dans la surface, et `count <= 32`.
7. **Quotas et bornes** : 4 buffers/surface, 16/session, 128 régions retirées en attente, copie par damage bornée ; aucun buffer de taille arbitraire.

Checklist du backend réel : implémenter `display_core::Backend` (allocate/free/present), alimenter `SharedPixels` depuis la région importée, encoder `DMG2`, appeler `take_retired` après révocation, tester les mappings périmés et le crash client.

## 8. Rapport attendu à chaque jalon

Fichiers modifiés ; commandes exécutées ; sorties de test **brutes** (pas de résumé) ; mesures disponibles (avec commit, build debug/release, résolution, RAM, vCPU, SMP ou non, TCG ou KVM, transport) ; écarts à ce document ; risques restants ; modifications noyau et leur justification ; jalon débloqué.

Ne pas déclarer : résistance à des clients hostiles si seul le contrat coopératif existe ; vsync ou scanout direct sans preuve du backend ; « zéro-copie de bout en bout » pour un blit CPU vers `/dev/vasistas`. Ne pas masquer une fuite derrière un redémarrage du serveur.

## 9. Résultats d'exécution (jalon 0)

Commit audité : `35bf451f` (parent `84e9b824`). Build : kernel **release**, binaires de test **release**, `tools/uefi-modules.manifest` avec `STRAT9_INCLUDE_TESTS=1`, `workspace/assets/boot/silo.toml` standard. QEMU : `KVM`, `1 vCPU`, `2048 Mo`, `virtio-gpu-pci`, `virtio-net-pci` + `e1000`, `intel-iommu`, disque UEFI. Exécution **depuis le shell noyau** (`>>>`), comme §3.2.

| Test | SMP | Sortie brute | Décisions prises |
| --- | --- | --- | --- |
| `test_gui_mem` | non | §9.1 — complète (`check_ok=11`) | M1/M2/M5/M6 OK ; M3/M4 `GAP-PRESENT`. |
| `test_gui_mem` | oui | §9.4 — bloqué au boot (panic TLB) | `SMP_ENABLED=true` + `-smp 2` : 2 cœurs en ligne puis `TLB shootdown timeout` ; aucun test exécuté. |
| `test_gui_authority` | — | §9.2 — complète (après K1/K2/K7) | A1/A3/A8 `CHECK-OK` ; A2/A4 `GAP-PRESENT` ; A6/A7 `GAP-ABSENT` ; A5 `INCONCLUSIVE`. |
| `test_gui_display` | — | §9.3 — complète (après K5) | D1/D3/D4/D5 `GAP-ABSENT`, D2/owner `CHECK-OK`. |

Décision de transport après jalon 0 : **`SHM_CPU` coopératif**, sous contrat coopératif uniquement. M1/M2/M5/M6 sont `CHECK-OK` ; M3/M4 restent `GAP-PRESENT` (K4 pour le mode durci). Le mode « client hostile » n'est pas couvert.

### 9.1 `test_gui_mem` — sortie brute

Commande shell : `test_gui_mem`. Les `[PF]` insérés au milieu d'une ligne sont des traces du noyau concurrentes (faute de page utilisateur), pas des caractères du test.

```text
=== [gui_mem] A: 5-page region, parent exporter, child importer ===
[gui_mem] CHECK-OK   mmap 5 pages
[gui_mem] CHECK-OK   M2 fresh region is zero-filled
[gui_mem] CHECK-OK   mem_region_export(5 pages)
[gui_mem] CHECK-OK   handle_grant(region, child pid)
[gui_mem] CHECK-OK   M1 child mapped and verified all 5 pages
[gui_mem] info parent_va=0x0000000063158000 child_va=0x0000000060000000 child_handle_perms=0x000000000000001f
[gui_mem] CHECK-OK   M1 child writes visible to parent (page 1 byte 1, page 4 byte -2)
[gui_mem] GAP-PRESENT M4 importer can re-grant a region handle onward (no grant restriction) :: handle_grant clones all permission bits
[gui_mem] CHECK-OK   M1 parent writes visible to child
[gui_mem] CHECK-OK   parent mprotect(READ) on exported region
[gui_mem] GAP-PRESENT M3 exporter cannot make the region read-only for the importer :: child wrote after parent mprotect(READ)
[PF][gui_mem] CHECK-OK   M5 pages survive exporter munmap + handle_close (importer data intact)
[gui_mem] CHECK-OK   child exit code 0
=== [gui_mem] B: exporter process exits while importer is mapped ===
[gui_mem] CHECK-OK   M6 pages survive exporter process exit (importer data intact)
[gui_mem] SUMMARY check_ok=11 check_fail=0 gap_present=2 gap_absent=0 inconclusive=0
```

Deux défauts noyau ont dû être corrigés pour obtenir ce résultat (voir §9.8) : le CoW au fork qui rendait l'exporteur privé, et la fermeture des descripteurs au reap au lieu de la sortie.

### 9.2 `test_gui_authority` — sortie brute

Commande shell : `test_gui_authority`. Run après K1 (`SYS_IPC_TRY_SEND`) et K2 (`SYS_HANDLE_WAIT_MANY`).

```text
=== [gui_authority] A1/A2: sender field and port capability badge ===
[gui_authority] info received sender=0x0000000000000c1e parent_pid=19
[gui_authority] CHECK-OK   A1 kernel overwrites forged sender
[gui_authority] GAP-PRESENT A2 receiver cannot tell two processes sharing a port capability apart :: sender is the capability badge, not a process identity
=== [gui_authority] A3-A5: handle_grant destination checks ===
[gui_authority] CHECK-OK   A3 grant to nonexistent pid is refused
[gui_authority] GAP-PRESENT A4 grant to an exited-but-unreaped process succeeds :: handle leaked into a dead process
[gui_authority] CHECK-OK   A3 grant to reaped pid is refused
[gui_authority] INCONCLUSIVE A5 PID reuse :: no reuse of the reaped PID in 400 forks
=== [gui_authority] A6: SYS_HANDLE_WAIT_MANY on empty sources ===
[gui_authority] info pipe_probe=EAGAIN revents=0 t_ns=20420000000
[gui_authority] info wait_many_err=ETIMEDOUT
[gui_authority] info wait_many timeout_ms=100
[gui_authority] CHECK-OK   A6 empty port + empty pipe time out after ~100 ms
[gui_authority] GAP-ABSENT  A6 SYS_POLL reports POLLIN on an empty pipe (no real readiness) :: SYS_HANDLE_WAIT_MANY times out on empty sources
[gui_authority] info wait_many wake=1 elapsed_ms=80
[gui_authority] CHECK-OK   A6 wait wakes on the first event (pipe readable) under 1 s
=== [gui_authority] A7: non-blocking ipc_send on a full port ===
[gui_authority] CHECK-OK   A7 the 16-slot queue accepts 16 non-blocking sends
[gui_authority] GAP-ABSENT  A7 non-blocking send returns EAGAIN when the queue is full :: SYS_IPC_TRY_SEND returns -EAGAIN on a full queue
[gui_authority] CHECK-OK   A7 the queue held exactly 16 messages
[gui_authority] CHECK-OK   A7 try_send succeeds once the queue is drained
=== [gui_authority] A8: /dev/input single reader ===
[gui_authority] CHECK-OK   A8 a second open of /dev/input/kbd fails with EBUSY :: EBUSY
[gui_authority] CHECK-OK   A8 closing the reader releases the claim
[gui_authority] SUMMARY check_ok=10 check_fail=0 gap_present=2 gap_absent=2 inconclusive=1
```

### 9.3 `test_gui_display` — sortie brute

Commande shell : `test_gui_display`. Run après K5. Précondition `owner=kernel` satisfaite ; aucun `INCONCLUSIVE`.

```text
=== [gui_display] D5: /dev/vasistas/snapshot access ===
[gui_display] GAP-ABSENT  D5 an arbitrary process can open the full-screen snapshot :: non-owner snapshot open refused
=== [gui_display] D4: framebuffer mapping after the handle is closed ===
[gui_display] GAP-ABSENT  D4 an old writable mapping can write the live screen after handle close :: fresh zeroed screen; stale mapping did not reach it
=== [gui_display] D1-D3: exclusivity and presentation rights ===
[gui_display] CHECK-OK   owner can present (DMG2, 0 rects)
[gui_display] GAP-ABSENT  D1 a second process can open the screen writable while an owner exists :: second writable open refused with EBUSY
[gui_display] CHECK-OK   D2 non-owner DMG2 is refused
[gui_display] GAP-ABSENT  D3 ownership is released on close and the next process can present :: OWNER_PID cleared; new owner presents
[gui_display] SUMMARY check_ok=2 check_fail=0 gap_present=0 gap_absent=4 inconclusive=0
```

### 9.4 Run SMP — bloqué par le shootdown TLB

Avec `SMP_ENABLED=true` (`debug_cfg.rs`) et QEMU `-smp 2`, le noyau met bien 2 cœurs en ligne, puis panique avant le shell lorsqu'un shootdown TLB est demandé :

```text
[   1.509300] [INFO] SMP: 2 cores online (expected 2)
[panic] TLB shootdown timeout: cpu=0 seq=3 done=2 retried=true
[panic] at workspace/kernel/src/arch/x86_64/tlb.rs:641
[panic] TLB shootdown timeout: cpu=1 seq=4 done=3 retried=true
```

C'était la limitation notée dans `debug_cfg.rs` (« APs never acknowledge TLB shootdown IPIs »). **Corrigé depuis (§9.22)** : la cause était une échéance fixe de 10 ms, pas l'IPI ; `SMP_ENABLED` est à `true` et 10/10 boots `-smp 2` sont complets. Le run SMP de `test_gui_mem` reste non concluant (sa sortie n'est pas capturée par le harnais), M5/M6 ne sont pas rejoués en SMP.

### 9.5 Note sur les configurations qui ne démarrent pas

La configuration de référence (`cargo make run-gui-smp-release`, kernel release, `silo.toml` standard) **démarre** : shell `>>>` à 3,45 s, et les trois binaires d'audit s'exécutent depuis le shell. Les échecs observés précédemment venaient de mes montages de test, pas du dépôt :

- kernel **debug** `--features selftest`, 1 Gio, sans `virtio-gpu`/`intel-iommu`/NICs, et `silo.toml` modifié à la main (suppression de `console-admin`/`strate-graphical`) → défauts de boot (`vmalloc` avant `paging`, corruption de statiques de compteurs, tempête de `GPF`) ;
- ces runs debug ne doivent pas être utilisés comme preuve. Seul le run release/shell ci-dessus fait foi.

### 9.6 Lecture `ipc_connect` (répond au « Non vérifié » §1)

`sys_ipc_connect` crée une capability `IpcPort` (`read+write`, sans `grant`/`revoke`) et son `badge` vaut l'ID de capability (`create_capability` → `CapId::new()`, `capability.rs:50`, `ipc_port.rs:216`). L'ID est un compteur global monotone, non réutilisé (sauf wrap u64) : le badge distingue bien deux connexions, mais identifie une capability, pas un processus.

### 9.7 Compteurs mémoire (répond au « Non vérifié » §1)

`/proc/meminfo` renvoie des constantes codées en dur (`workspace/kernel/src/vfs/procfs.rs:186-195`) : aucun compteur séparant heap, régions et mappings n'est exposé. Ce point reste non vérifié.

### 9.8 Correctifs noyau nécessaires au jalon 0

- **Régions exportées et `fork`** (`address_space.rs::clone_cow`, `ownership.rs`, `region_cap.rs`) : `clone_cow` write-protégeait toutes les pages de l'exporteur, y compris la région exportée ; l'écriture suivante de l'exporteur partait en CoW privé et l'importeur ne la voyait pas (mesuré : readback parent `0x6A`, enfant `0x17`). Correctif : flag `shared` sur les blocs, posé à l'export, et exclusion de la write-protection/COW dans `clone_cow`. Limite connue : pas de `clear_shared` à la destruction/revocation de la région ; un bloc réutilisé plus tard resterait partagé au fork.
- **Écran : propriété exclusive** (`vasistas_state.rs`, `vasistas_scheme.rs`) : `try_acquire_vasistas` (CAS 0→1) refuse un second open écriture en `EBUSY` ; le snapshot exige la propriété ; la fermeture libère `OWNER_PID` et retire l'écran du cache, si bien que le prochain propriétaire obtient des frames neuves (mapping ancien inoffensif).
- **`/dev/input` multi-lecteurs** (`vfs/input_scheme.rs` + errno `EBUSY`) : plusieurs processus pouvaient lire le même flux. Correctif : claim atomique par flux (clavier `kbd`/`text`, souris), `EBUSY` au second open, libération au `close`. Limite : les opérations de métadonnées (`stat`) ouvrent/ferment le device transitoirement et peuvent voler/relâcher le claim.
- **Signaux ignorés et `EINTR`** (`process/signal.rs::has_pending_signals`) : tout signal en attente, y compris `SIGCHLD` en action par défaut « ignore », faisait échouer les attentes en `EINTR` (A6 mesurait 0 ms). Correctif : ignorer les signaux dont la disposition est `SIG_IGN` ou l'action par défaut `Ign`/`Cont` ; ils sont consommés au retour userspace.
- **Fermeture des descripteurs à la sortie** (`process/scheduler/task_ops.rs::exit_current_task`) : les fds n'étaient libérés qu'au reap, donc un lecteur de pipe n'obtenait jamais EOF tant que le zombie n'était pas reapé (scénario B de `test_gui_mem` bloqué). Correctif : si c'est le dernier thread du groupe, `close_all()` à la sortie.

### 9.9 Non-régression du jalon 1

`test_mem_region_proc` (suite existante) relancé depuis le shell après K1/K2/K5/K7 : `[test_mem_region_proc] Summary` puis `[summary] pass=21 fail=0`. Aucune régression constatée.

### 9.10 Jalon 2 — première tranche `vasistas-protocol`

Crate `workspace/components/vasistas-protocol` (`#![no_std]`, sans dépendance) créée pour la partie **entièrement spécifiée** de l'annexe A :

- en-tête 32 octets, magic `S9DP`, version 1.0, `message_bytes`, `object_id`, `request_id` ;
- opcodes/événements A.3 et bits de fonctionnalités A.3 ;
- corps `COMMIT` (buffer, `ack_serial`, `commit_id`, flags, `rect_count` ≤ 32, réservé nul, rectangles demi-ouverts) avec bornes de coordonnées vérifiées.

Corps A.3.1 : **les 30 messages** sont implémentés (`message.rs`, `constants.rs`) avec décodage/encodage stricts, `object_id` primaire, longueurs exactes, réservés/flags, limites et bornes de coordonnées. `cargo test -p vasistas-protocol --target x86_64-unknown-linux-gnu` → **20 passed, 0 failed** (roundtrips min/max, troncatures à chaque préfixe, violations flags/réservés/limites, UTF-8 TEXT, coordonnées i16, fuzz déterministe 0..=1008 sur chaque opcode). `cargo check --target x86_64-unknown-none` : OK.

`vasistas-core` (sessions, surfaces, buffers, crédit, configuration, damage, quotas) peut maintenant être écrit contre cette spécification.

### 9.11 Jalon 2 — `vasistas-core` première tranche

Crate `workspace/components/vasistas-core` (`no_std`, sans `alloc`, dépend de `vasistas-protocol`) : sessions (8), surfaces (4/session), buffers (4/surface, 16/session), quota 8 Mio/session, IDs index+génération, états `Allocating → ImportPending → Available → Ready → Current → Available|Retired`, acceptation atomique du COMMIT, crédit 0/1, `configure_serial`/`ack_serial`, `FRAME_DONE` ≠ `BUFFER_RELEASE`, damage full/rects, backend factice.

Revue sécurité appliquée : rects de damage bornés à la surface (rejet, revalidation au present), Full présenté avec les dimensions du buffer courant, libération de région différée (`Retired` + `take_retired`, `Drop` libère le reste), ancien buffer `Ready` jusqu'à `BUFFER_RELEASE`, purge des releases, `stride % 4`, `checked_sub`, flags stricts, damage cumulée jusqu'au present, Drop, overflow de l'anneau, précédence des erreurs, `take_release` faillible.

Tests hôte : `cargo test -p vasistas-core --target x86_64-unknown-linux-gnu` → **26 passed, 0 failed** :
limites et IDs périmés ; cycle crédit/FRAME_DONE ; atomicité de chaque rejet ; séries 1→2 et régressives ; quota et remboursements ; règles de destruction ; damage Full/rects/configure ; **rendu avec damage identique au rendu complet pixel à pixel** (backend pixel factice) ; fuzz déterministe de 4 000 opérations maintenant quota/crédit/état du buffer courant.

Limites connues : la libération d'une région est différée et bornée à 128 régions ; le serveur doit appeler `take_retired` après révocation/démontage du mapping client, puis `Backend::free`. Pas encore de transport réel, de `HELLO`/sessions wire, ni de `shared_pixels`.

### 9.12 Jalon 4 — contrat backend `vasistas-backend`

Crate `workspace/components/vasistas-backend` (`no_std`, sans `alloc`, sans `unsafe`, dépend de `vasistas-protocol`/`vasistas-core` pour les types) :

- `SharedPixels` : vue de pixels bornée, **sans accesseur sur les octets**. `copy_rect`/`copy_damage` valident source et destination en u64, valident **tous** les rects avant la première écriture (atomique), copient ligne par ligne. Une damage vide est un no-op.
- `DMG2` : encodeur exact du parseur noyau (`"DMG2"`, `count u16le`, `display u16le`, records u16le), `count ≤ 32`, aucun rect vide/hors `u16`, écriture complète validée avant la première écriture.
- Contrat documenté dans `lib.rs` (repris en §7.1) : un seul writer, pas de slice longue sur la mémoire client, `free` après `take_retired`, `Ready` avant `BUFFER_RELEASE`, erreurs par appel, champs client revalidés.

Tests : `cargo test -p vasistas-backend --target x86_64-unknown-linux-gnu` → **26 passed, 0 failed** (copies avec strides paddés, atomicité, cas d'erreur, fuzz déterministe ; golden DMG2 0/1/2 rects, roundtrip parseur noyau, 33 rects et coordonnées > u16 refusées). `cargo check --target x86_64-unknown-none` : OK. `vasistas-core` 26 et `vasistas-protocol` 21 restent verts.

Décision de destination : le buffer de destination est le **backbuffer plein écran** (coordonnées absolues) ; `dst_stride` doit couvrir `x+w` et la longueur `(y+h)` lignes. Un staging rect-local n'est pas le cas d'usage.

### 9.13 Jalon 2 — transport, `HELLO`/`WELCOME`, dispatch

`vasistas-core::server` : `Server<B>`, `PeerId`, `Transport`, `ServerError`. Une trame complète par appel, zéro allocation, capacités fixes (8 peers). `HELLO` négocie `PRESENT_FEEDBACK` (seule fonctionnalité annoncée), crée une session et renvoie `WELCOME` avec les limites A.6 ; `PING`/`PONG`, `GOODBYE`, puis dispatch `CREATE_SURFACE`, `ALLOC_BUFFER`, `IMPORT_RESULT`, `COMMIT`, `DESTROY_*`, `UNMAP`, `SET_*` vers le core.

Durcissements : `request_id = 0` refusé pour une requête ; `major` de `HELLO` doit valoir 1 ; `object_id = 0` exigé pour `HELLO`/`PING`/`GOODBYE`/`CREATE_SURFACE`/`SET_CURSOR_SHAPE` ; `SET_TITLE`/`REQUEST_WINDOW_ACTION`/`UNMAP_SURFACE` vérifient l'appartenance de la surface ; opcodes d'événement envoyés par un client refusés ; toute entrée aléatoire répond sans panic.

Échec de présentation après un `COMMIT` accepté : le commit n'est **pas** annulé ; le serveur renvoie `FRAME_DONE` **sans** `PRESENT_SUBMITTED` (crédit rendu), puis un `ERROR INTERNAL` spontané (`request_id = 0`), puis l'`ACK` de la requête. Le client peut recommit.

Tests : `cargo test -p vasistas-core --target x86_64-unknown-linux-gnu` → **36 passed, 0 failed** (9 tests serveur + durcissements, flux complet, cross-session, fuzz 2 k trames). `cargo check --target x86_64-unknown-none` : OK.

### 9.14 Revue de jalon 2 (sécurité)

Revue complète de `vasistas-protocol`, `vasistas-core` (+ `server`), `vasistas-backend` après passage du jalon 2. Corrigé pendant la revue :

- **Fuite de données par `Debug`** : `Body` (titres, noms, détails d'erreur, pixels), `InputRecord` (texte) et `SharedPixels` (octets) exposaient leur contenu. `Debug` est désormais **rédigé** (variantes + scalaires + longueurs uniquement) ; test dédié.
- **`SharedPixels::copy_damage` non borné** : acceptait jusqu'à 65 535 rects. Plafonné à `display_protocol::MAX_RECTS` (32) ; test.
- **Serveur sans évacuation des régions retirées** : ajout de `Server::take_retired` / `free_retired` (le serveur libère après révocation) ; test `GOODBYE` → 2 régions retirées → free → compteur.
- **Validations serveur** : `request_id ≠ 0`, `HELLO.major = 1`, `object_id = 0` pour les messages de connexion, appartenance des surfaces pour `SET_TITLE`/`REQUEST_WINDOW_ACTION`/`UNMAP`, événements client refusés.
- **Échec de présentation** : commit accepté non annulé ; `FRAME_DONE` sans `PRESENT_SUBMITTED` + `ERROR INTERNAL` spontané + `ACK` (crédit rendu).

Verdict : codec/core/backend/server **memory-safe** (`forbid(unsafe_code)`, sans `alloc`), entrées client bornées et revalidées, pas de panic sur entrée aléatoire (fuzz décodeur + serveur). Risques résiduels : transport IPC réel absent (`PeerId` doit être le badge noyau, `try_send`/backpressure à câbler), `SURFACE_CREATED`/`BUFFER_CREATED` ne portent pas de `request_id` (corrélation par objet seulement), `SET_TITLE` non stocké, sémantique de destination absolue de `SharedPixels` (documentée). Aucun test noyau/QEMU pour ces couches.

Tests : `vasistas-protocol` **22**, `vasistas-core` **37**, `vasistas-backend` **28** ; `cargo check --target x86_64-unknown-none` OK pour les trois.

### 9.15 Jalon 3 — entrée unique (résultats)

- `input-protocol` : 21 tests hôte (événement 32 o, record 48 o, batch ≤16, abonnements).
- `input-client` : 6 tests ; `strate-input` (inputd) : 7 tests de normalisation ; builds `x86_64-unknown-none` release OK pour `input-server`, `console`, `console-admin`, `s9vm-console`, `vasistas`.
- QEMU (KVM, 1 vCPU, 2 Gio, image release standard) : `input-server` démarre et écoute `/srv/input` ; `console-admin` s'abonne et affiche `admin>` ; `help` exécuté ; `pid` → `PID: 10` ; Shift+AZERTY `q` → `AA` ; répétition `e` → `eee` ; AltGr+e produit les octets UTF-8 de `€`.
- K7 en conditions réelles (image custom 21 modules avec seulement `test_gui_authority`) : `A8 /dev/input/kbd already has an exclusive reader :: first open returned EBUSY` → `CHECK-OK`, `SUMMARY check_ok=9`.
- Observation : l'image complète avec les 46 modules de test a hangé dans l'init E1000 de cette VM ; l'image standard et l'image custom réduite démarrent. À reproduire/investiguer hors Jalon 3.

### 9.16 Revue du jalon 3

Corrigé pendant la revue :
- **Fuite de confidentialité `Debug`** : `NormalizedEvent`/`InputRecord` imprimaient keycode, valeur, timestamp et séquence. `Debug` est désormais rédigé (device/event/flags/longueur de texte uniquement) ; test dédié.
- **Console-admin** : l'éditeur de ligne n'acceptait que l'ASCII (AltGr/touches mortes perdus) ; il accepte l'UTF-8 et `as_str` n'utilise plus `from_utf8_unchecked` (ligne invalide ignorée sûrement).
- **Abonnement console-admin** : le client était fermé/rouvert à chaque ligne, ce qui cassait la re-souscription ; il reste ouvert et ne se réouvre qu'après `Poll::Error`.
- **Focus** : le premier abonné (console de secours) garde le focus ; un client ultérieur reçoit `FOCUS_LOST` ; bascule au suivant si le focus meurt.

Limites acceptées / à suivre :
- Pas de requête de focus : le graphique et `s9vm-console` ne reçoivent rien tant que la console vit (focus premier). À traiter avec un protocole de focus.
- Chemin d'abonnement choisi par le client (`/srv/input/c/<pid>`) sans preuve de propriété : un client peut nommer le port d'un autre service et y injecter des événements. Coopératif seulement ; K3/endpoint capability requis pour un client hostile.
- File d'événements pleine : le batch est perdu, sans `INPUT_RESET` (le drapeau overflow n'est que journalisé).
- Le shell noyau (`Chevron`) consomme aussi le clavier : K7 ne garantit qu'un seul lecteur **userspace** `/dev/input`, pas un seul consommateur clavier du système.
- Touches mortes : composition présente dans `keymap`, mais non observée avec les noms de touches QEMU essayés ; non concluant. Graphique/s9vm : build seulement, focus non exercé.
- `inputd` ne réouvre pas les devices après l'échec initial borné ; un redémarrage du service est nécessaire.

Verdict : Jalon 3 **partiellement validé** — K7, console de secours via inputd, lettres/Shift/AltGr/répétition vérifiés ; touches mortes, focus graphique et s9vm non validés en runtime.

### 9.17 Jalon 3 — focus et touches mortes (final)

- Focus explicite : `INPUTD_MSG_FOCUS` (path+epoch), `input-client::request_focus`, inputd matches the path to the subscriber, sends `FOCUS_GAINED/LOST`; console-admin/console/graphical request focus, s9vm-console deliberately does not (documented). Tests : input-protocol 23, input-client 6.
- Touches mortes : tests hôte `KbdNormalizer` PASS — `0x1A`+`e` → `ê`, `¨`+`e` → `ë`, la pression de touche morte n'émet que KEY et sa release ne l'efface pas. Aucun correctif keymap nécessaire. L'échec QEMU précédent venait du nom de touche HMP, pas du code.

### 9.18 Jalon 4 — première exécution réelle (partielle)

Chaîne complète testée en QEMU/KVM, image release 21 modules, `virtio-gpu-pci` 1600x1200 : `inputd` + `console-admin` + `vasistas` + `vasistas-demo`.
- `vasistas` prend l'écran (K5), mappe le framebuffer et un backbuffer privé anonyme (7,68 Mo), écoute `/srv/vasistas`.
- Le client se connecte (HELLO pid/path), crée une surface 320x200, alloue un buffer (mmap anonyme → **touch/zero** → `mem_region_export` → `handle_grant(pid)`), le mappe, importe, commit FULL.
- Preuve visuelle : `screendump` HMP → carré blanc 16x16 en (8,8), dégradé aux pixels (100,50), (0,0), (319,199) conformes. `vasistas-demo: first frame presented`.

Défauts/limites observés :
- **Démo mono-buffer** : le frame suivant est rejeté `BAD_STATE` (le buffer courant ne peut pas être re-commité). Il faut 2 buffers en ping-pong et consommer `BUFFER_RELEASE` ; le serveur, lui, est correct.
- **`USER_STACK_PAGES` 16→32 (128 Kio)** : nécessaire car `Server`/`DisplayCore` (~54 Kio) était construit sur une pile de 64 Kio (débordement fatal). Correctif noyau local.
- `mem_region_export` exige des pages effectives : mmap anonyme paresseux doit être touché/zero avant l'export.
- Les clients attendaient `WRITABLE` via `SYS_HANDLE_WAIT` (un port vide est toujours « writable ») : bascule sur `SYS_HANDLE_WAIT_MANY` READABLE (vasistas-client + input-client).
- **`[HEAP] USE-AFTER-FREE`** signalé par le noyau pendant l'init de l'écran : à investiguer (risque noyau, hors composants).
- Pas de CONFIGURE émis au redimensionnement, pas de watchdog de mort client testé, pas de test de crash serveur → console de secours.

### 9.19 Jalon 4 — compléments et revue

- Démo **double buffer** : 120 frames ping-pong, **122 commits acceptés** (ids alternés, `ack_serial` croissants), `animation done`.
- **Redimensionnement** : nouvelle surface 400×240, buffer importé, frame pleine présentée, ancienne surface détruite (`resized frame presented`, `resized surface closed`).
- **Fermeture** : `GOODBYE` + fermeture des buffers ; le serveur sait détecter un pair mort (`handle_wait_timeout(port,0)` toutes les 128 itérations → `disconnect`).
- Preuve visuelle : `screendump` du premier frame (carré blanc 16×16 en (8,8), dégradé conforme).

Restes / alertes :
- Deux `ERROR INTERNAL` spontanés observés (premier frame et frame de resize) sans échec du frame ni log backend : à instrumenter (probablement un `present_current` rejeté ponctuellement).
- `vasistas` émet encore `BAD_STATE` quand le client détruit un buffer déjà libéré par `destroy_surface` (ordre du démonstrateur) : sans effet.
- **`[HEAP] USE-AFTER-FREE`** noyau non résolu ; `USER_STACK_PAGES` 16→32 reste un contournement de pile.
- Crash serveur → console de secours et mort brutale du client non testés en QEMU ; pas de CONFIGURE émis par le serveur (resize client-initiated seulement).

Verdict : Jalon 4 **fonctionnellement complet** pour le démonstrateur (affichage, animation multi-buffer, resize, fermeture, composition réelle), avec deux alertes à traiter avant tout usage non coopératif : `HEAP USE-AFTER-FREE` et les `ERROR INTERNAL` sporadiques.

> Corrections ultérieures (pile, `ERROR INTERNAL`, liveness, ordre de destruction, artefact `vasistas`) et revue de conformité : voir §9.20. Les lignes de §9.18/§9.19 qu'elle contredit sont périmées.

### 9.20 Revue de conformité au document (prérequis des jalons 0–4)

Relecture du document contre le code livré, puis correctifs des écarts.

| Prérequis du document | État | Preuve / écart |
| --- | --- | --- |
| Jalon 0 : trois tests branchés et exécutés, §9 remplie | **Conforme** | §9.1–§9.9 ; A1/A3/A6/A7/A8, D1–D5, M1/M2/M5/M6. |
| K1 `SYS_IPC_TRY_SEND` = 209, `EAGAIN` file pleine | **Conforme** | `abi/src/syscall.rs:275` ; A7 `GAP-ABSENT` (§9.2) ; file de 16 inchangée. |
| K2 `SYS_HANDLE_WAIT_MANY` = 7, handles+fds+échéance | **Conforme** | `abi/src/syscall.rs:91` ; A6 `GAP-ABSENT` (§9.2). Utilisé par `vasistas-client`/`input-client` en attente READABLE. |
| K5 écran exclusif, propriétaire libéré, snapshot réservé | **Conforme** | `vasistas_scheme.rs` (`try_acquire_vasistas`, `Busy`, contrôle propriétaire) ; D1/D3/D4/D5 `GAP-ABSENT` (§9.3). |
| K7 `/dev/input` un seul lecteur | **Conforme** | `vfs/input_scheme.rs` claim atomique ; A8 `EBUSY` (§9.2). |
| K3/K4 conditionnels (clients non approuvés, mode durci) | **Hors MVP, assumé** | A4/A5, M3/M4 restent `GAP-PRESENT` ; bootstrap `HELLO.pid` explicitement non identitaire. |
| Jalon 2 : protocole A.2/A.3/A.3.1 complet, zéro panic | **Conforme** | 23 tests protocole, 40 cœur, 28 backend (§9.20.1). |
| Jalon 3 : entrée unique, focus, touches mortes | **Conforme (hôte) + runtime partiel** | §9.15–§9.17 ; focus runtime graphique/s9vm non exercé (pas de silo). |
| Jalon 4 : `fbsurface` hors `kernel/libs/` | **Corrigé** | déplacé vers `workspace/libs/fbsurface` ; membre et dépendance `workspace` mis à jour ; le noyau n'a pas changé de code. |
| Jalon 4 : serveur réel, SHM coopératif, client distinct | **Conforme** | §9.18/§9.19 + QEMU/KVM ci-dessous. |
| Jalon 4 : pas de slice longue sur la mémoire client | **Conforme** | `vasistas-backend::SharedPixels` (copie bornée dans le backbuffer privé) ; `present` ne retient rien. |
| Jalon 4 : un seul writer, `free` après `take_retired` | **Conforme** | `vasistas` boucle `take_retired`/`free_retired` après chaque trame ; propriété K5 exclusive. |
| Jalon 4 : aucun client ne reçoit compteurs/PID/titres d'autrui | **Conforme** | événements A.3.1 seulement ; journaux serveur côté série, sans pixels ni titres. |
| A.6 budget global d'admission | **Écart documenté** | non calculé au démarrage : seul le quota par session (8 Mio) est appliqué. `/proc/meminfo` est constant (§9.7), aucun compteur noyau exploitable ; ne pas inventer de primitive. Limite : 8 sessions × 8 Mio = 64 Mio théoriques, sous réserve d'admission par session. |
| A.3.1 `CONFIGURE` | **Écart documenté** | le protocole v1 n'a **aucune** requête de resize ; le serveur n'émet donc jamais `CONFIGURE`. Le redimensionnement est initié par le client via une nouvelle surface. |
| §7 adaptateurs étroits nommés (`transport_strat9`, `memory_strat9`, `vasistas_scheme_backend`) et RAII | **Écart de forme** | les frontières existent (`PeerTransport`, `DisplayBackend`, table de régions), mais dans `vasistas/src/main.rs` et sans types RAII dédiés. Comportement couvert par les tests ; renommage/extraction non bloquant. |
| A.1 / §2 décision 4 : port de requêtes privé par session | **Écart assumé, équivalent en substance** | un seul port lié `/srv/vasistas` ; chaque client détient sa propre capability de connexion, donc `IpcMessage.sender` (badge unique, §9.6) distingue les sessions sans port par client. L'identité reste la capability, jamais `HELLO.pid`. |

#### 9.20.1 Correctifs de cette passe

- **Artefact `vasistas` ambigu** : `strate-graphical` produisait aussi `vasistas`, et l'image copie par nom depuis `target/x86_64-unknown-none/release/`. Un binaire obsolète pouvait être embarqué selon l'ordre des builds. Le binaire de `strate-graphical` est renommé `graphical-server` et retiré des listes de dépendances des images ; seul `vasistas` produit `vasistas`.
- **`fbsurface` extrait** vers `workspace/libs/fbsurface` (Jalon 4) ; l'ancien chemin `workspace/kernel/libs/fbsurface` n'existe plus.
- **Pile utilisateur** : `USER_STACK_PAGES` revenu à **16** ; `Server`/`DisplayCore` sont construits **en place** (`Server::init_at` → `DisplayCore::write_in`), sans temporaire de ~54 Kio. Test `init_at_matches_new`.
- **`ERROR INTERNAL` (code 9)** : la cause n'était pas `SharedPixels` mais `mem_region_export` → `EINVAL` après `mmap` anonyme : `map_region` fusionne la VMA avec la précédente et `region_by_start(addr)` ne retrouve plus le début. Contournement déterministe : page de garde `PROT_NONE` avant chaque région (VMAs séparées). `PixelError` et la géométrie sont désormais journalisés. **Correctif racine noyau (export d'un sous-intervalle d'une VMA fusionnée) non fait.**
- **Détection de pair mort** : le compteur était incrémenté deux fois par itération ; LLVM éliminait la branche `% 128` en release (aucune chaîne `peer gone` dans les binaires antérieurs). Une seule incrémentation ; `peer gone` et les compteurs de session sont présents en release.
- **Ordre de destruction** : la démo détruit les surfaces (qui retirent leurs buffers) au lieu de détruire un buffer `Current`.
- **Fuite côté client** : `vasistas-client` suit désormais jusqu'à 16 mappings (A.6) et, sur `DESTROY_BUFFER`/`DESTROY_SURFACE`/`close`, fait `funmap` puis `handle_close` de la région importée. Avant, chaque import restait mappé jusqu'à la mort du processus. Tests 15 (§9.20.1).
- **Régions retirées** : `vasistas` draine `take_retired`/`free_retired` **une fois par itération** (et non plus seulement à la réception d'une trame), donc une déconnexion détectée au repos est libérée sans attendre un message.
- **`HELLO` quand les 8 sessions sont prises** : le serveur répond `ERROR QUOTA` sur le port d'événements au lieu de fermer silencieusement.
- **Journalisation** : compteurs d'inactivité toutes les ~60 s (au lieu de ~1 s), pour ne pas saturer la série.
- **Cœur** : le tableau de 32 rectangles n'est construit que pour un commit à damage partielle (pas pour `FULL_DAMAGE`).
- **Test d'empaquetage obsolète** : `tools/scripts/tests/test_uefi_modules.py` attendait 14/22 modules ; il attend 21/32 (compte réel du manifeste). 35 tests d'outillage verts.

#### 9.20.2 Preuves QEMU/KVM (image release)

- Boot normal (KVM, 1 vCPU, image release 21 modules, après le correctif UAF) : `screen owned (K5)`, backbuffer mappé, `first frame presented`, `animation done`, `resized frame presented`, `resized surface closed`, puis `drop peer ... sessions=0 surfaces=0 buffers=0 used_bytes=0`. `screendump` : carré blanc 16×16 trouvé en (74,41)-(89,56) pendant l'animation, dégradé conforme. Compteurs d'erreurs : 0 `USE-AFTER-FREE`, 0 `UAF-BT`, 0 panic, 0 `wire ERROR`, 0 `commit timeout`, 0 `ERROR code`.
- Mort du client (`kill <pid>` depuis le shell noyau) : `vasistas: peer gone`, puis `peer gone disconnect: sessions=0 surfaces=0 buffers=0 used_bytes=0` ; aucun panic.
- Mort du serveur (`kill <pid>`) : `console-admin` continue ; `/dev/vasistas/info` rapporte `owner=kernel`.

#### 9.20.3 Restes avant qualification « intégrale »

1. **UAF noyau — RÉSOLU.** Cause racine : `process/elf.rs` (`read_user_mapped_bytes`/`write_user_mapped_bytes`) ajoutait `page_off` **deux fois** au résultat de `PageTable::translate_addr`, qui contient déjà l'offset. Toute copie avec `page_off >= 0x800` écrivait dans la page physique suivante, souvent un bloc slab libre : d'où `[HEAP] USE-AFTER-FREE slab[1024] off=640 bytes=[01 00 00 00]` pendant le chargement ELF (argv/auxv). Correctif : garder la base de page (`paddr & !0xFFF`) et n'ajouter `page_off` qu'une fois ; assertion release dans les deux helpers. Le poison heap reste actif, le détecteur UAF (tâche + backtrace) reste en place. Vérifié : 4 boots (3× SMP=2, 1× SMP=1) sans UAF, puis boot KVM 1 vCPU ci-dessous sans UAF. Les échecs `first commit failed` observés entre-temps étaient un symptôme de cette corruption, pas du transport.
2. Page de garde = contournement **conforme au contrat actuel** : `SYS_MEM_REGION_EXPORT` ne prend que l'adresse de départ et exporte toute la VMA (E5). Comme deux `mmap` anonymes adjacents fusionnent, la seule alternative correcte serait un export avec longueur (nouveau syscall/ABI), que le document interdit d'inventer. La page de garde (4 Kio, non mappée ensuite) garde les VMAs séparées ; elle n'est donc pas un bug à supprimer sans changement d'ABI.
3. **Budget global A.6 — RÉSOLU.** `/proc/meminfo` lit désormais les compteurs réels du buddy allocator ; `vasistas` calcule `MemAvailable − 64 Mio − backbuffer − 32 Mio` (plancher 8 Mio) et le cœur refuse toute allocation qui dépasse le budget global (en plus du quota par session). Preuve : budget 1 946 882 048 o sur un invité 2 Gio. `CONFIGURE` reste non déclenchable (aucune requête de resize en v1).
4. **SMP — RÉSOLU.** Trois causes distinctes : (a) le shootdown TLB paniquait sur une échéance fixe de 10 ms alors que la cible était légitimement en section IRQ-off — il renvoie l'IPI toutes les 2 ms, draine sa boîte et avertit au lieu de paniquer ; (b) `check_wake_deadlines` effaçait l'échéance avant réinsertion, bloquant définitivement les `nanosleep` ; (c) le chemin de commutation prenait un spinlock `HOST_CPU` via `host_uses_xsave()` IF=0, affamant le timer du CPU0. `host_uses_xsave()` lit maintenant un cache atomique. Vérifié : **10/10 boots `-smp 2`** complets, 1/1 `-smp 1` (§9.22).

**Restant hors périmètre (assumé, non bloquant pour le MVP) :**

- `CONFIGURE` non déclenchable : v1 n'a aucune requête de resize ; le serveur n'émet jamais l'événement.
- `CLOSE_REQUEST` sans arrêt serveur : aucun chemin de shutdown, donc l'événement n'est jamais produit (le client le décode s'il en reçoit un).
- Multi-output et alpha hors MVP : un seul output (`object_id = 1`, A.3.1 interdit 0) et `XRGB8888` opaque seulement.
- K3/K4 conditionnels (clients non approuvés, mode durci) : hors MVP, `HELLO.pid` non identitaire.


#### 9.20.4 Noyau — corrections liées au jalon 4

- **UAF** : correctif `elf.rs` (§9.20.3), assertion release, poison heap conservé.
- **Traces E9 chaudes** : `[tss-set]` (un accès port 0xe9 par changement de contexte) et le traçage des spinlocks enregistrés sont désormais conditionnés par `debug_cfg::E9_TRACE_TSS` / `E9_TRACE_LOCKS`, tous deux `false` par défaut. Sans cela, chaque commutation sortait vers QEMU et ralentissait tout le invité, en particulier en mono-CPU.
- `USER_STACK_PAGES` reste à **16** (64 Kio) : aucune augmentation défensive n'est conservée ; le serveur est construit en place.

### 9.21 Revue senior Rust — correction et optimisation (composants)

Périmètre : `vasistas-protocol`, `vasistas-core`, `vasistas-backend`, `vasistas-client`, `vasistas`, `input-protocol`, `input-client`, `strate-input`, `vasistas-demo`. Critères : sûreté (`unsafe`, bornes, panic), coût par trame, fuites de ressources, clarté des invariants.

#### Corrigé pendant la revue

| Constat | Effet | Correctif |
| --- | --- | --- |
| `vasistas-client` ne libérait jamais la région importée | fuite VM + frames épinglées pour un client longue durée | table bornée de 16 mappings ; `funmap` puis `handle_close` sur `DESTROY_BUFFER`/`DESTROY_SURFACE`/`close` ; tests 15. |
| `take_retired` n'était drainé qu'à la réception d'une trame | régions retirées après une mort client au repos jamais libérées | drainage une fois par itération, y compris branche de liveness. |
| compteur d'itérations incrémenté deux fois | branche `% 128` éliminée par LLVM en release (`peer gone` absent) | une incrémentation, commentaire explicite, vérifié dans le binaire. |
| `commit` initialisait 32 `Rect` (512 o) même pour `FULL_DAMAGE` | travail inutile sur le premier frame | tableau construit seulement pour `Damage::Rects`. |
| `HELLO` sur table pleine fermé sans réponse | écart A.3.1 (`ERROR QUOTA` attendu) | le cœur répond `ERROR QUOTA` sur le port d'événements. |
| compteurs serveur toutes les 512 itérations (~1 s) | I/O série inutile au repos | ~60 s (`LOG_EVERY = 30_000`). |
| `inputd` : `subscribers[focused].unwrap()` | panic possible = perte du seul service d'entrée | vérification `is_some_and` + refocus sans panic. |
| artefact `vasistas` produit par deux crates | binaire embarqué dépendant de l'ordre des builds | binaire de `strate-graphical` renommé `graphical-server`. |
| test d'outillage attendait 14/22 modules | échec permanent du test d'empaquetage | 21/32 (compte réel) ; 35 tests d'outillage verts. |

#### Différé, avec justification

| Point | Raison de ne pas changer maintenant |
| --- | --- |
| Double copie `client → backbuffer → framebuffer` par trame pleine | imposée par le backbuffer privé (§2 décision 5). Coût ≈ 2× l'écran par frame pleine ; à 1600×1200 c'est de la bande mémoire, pas du CPU. Optimisation possible plus tard (stores WC, composition directe) mais changerait le contrat. |
| Double validation des rects dans `SharedPixels::copy_damage` | exigence d'atomicité (aucune écriture avant validation complète) ; ≤ 32 rects, coût négligeable. |
| `Body` décodé par valeur (~544 o pour `COMMIT`) | plafond de 60 trames/s ; la copie est marginale. Une vue empruntée complexifierait le décodeur sans gain mesurable. |
| Événements spontanés perdus pendant une attente de requête (`vasistas-client`) | le serveur n'émet jamais `CONFIGURE` (aucune requête de resize en v1) ; `INPUT_BATCH`/`INPUT_RESET`/`OUTPUT_INFO` sont décodés. Une file d'événements côté client reste utile si `CONFIGURE` arrive un jour. |
| `ipc_try_send` : 2 essais puis abandon de la réponse | **corrigé** : file bornée de 8 trames par pair, flush non bloquant à chaque itération, compteur de pertes. |
| Page de garde avant chaque région | `SYS_MEM_REGION_EXPORT` n'accepte pas de longueur (E5) ; un export de sous-région exposerait des pages non demandées. La page de garde est la solution correcte sans changer l'ABI. |
| `static mut SERVER` | invariant mono-thread documenté et aucune aliasing ; un `&'static mut` via `MaybeUninit` serait plus idiomatique mais sans gain runtime. |
| `cargo fmt` du dépôt | nombreuses divergences préexistantes hors périmètre ; ne pas reformater des fichiers non liés (règle « préserver les changements »). |

#### Restant hors périmètre

- `CONFIGURE` non déclenchable (aucune requête de resize en v1) et `CLOSE_REQUEST` sans arrêt serveur : voir §9.20.3.
- Multi-output et alpha hors MVP : un seul output, `XRGB8888` opaque.
- K3/K4 conditionnels (clients non approuvés, mode durci) : hors MVP.

#### Sûreté

- `vasistas-protocol`, `vasistas-backend`, `input-protocol` : `#![forbid(unsafe_code)]`.
- `vasistas-core` : `#![deny(unsafe_code)]` avec une seule exception localisée (`DisplayCore::write_in`, construction en place) et un test d'équivalence avec `new`.
- `vasistas` : `unsafe` limité aux mmap/funmap, à la vue `SharedPixels` bornée et à la copie framebuffer, chacun avec un commentaire `// SAFETY:` ; aucune allocation globale, aucun panic sur entrée réseau (décodeurs stricts).
- `vasistas-client` : `unsafe` limité aux slices de pixels, documentés comme invalides après destruction/fermeture.


### 9.22 Clôture du core Vasistas v1 (2026-11-18)

**Périmètre livré (core, pas le bureau Lucarne) :**

- Composition multi-sessions : 8 sessions max, grille 4×2 de tuiles 400×300 ; chaque session a une origine écran, les dégâts sont traduits et rognés à l'écran et au framebuffer ; `surface_at(x,y)` pour le hit-test.
- Entrée : abonnement `/srv/input`, focus explicite de Vasistas, `INPUT_BATCH` par surface (coordonnées locales, `FOCUS_GAINED/LOST`, clavier/texte vers la surface focalisée), `INPUT_RESET` sur perte/reset du service.
- Curseur logiciel 16×16 (formes default/text/pointer), restauré depuis le backbuffer, jamais lu depuis le framebuffer ; DMG2 inclut le rectangle du curseur.
- Protocole : `OUTPUT_INFO` (output 1), `INPUT_BATCH`/`INPUT_RESET`, `SET_CURSOR_SHAPE` réel (backend), en plus de tout A.3.1 déjà couvert.
- Contre-pression : file bornée de 8 trames par pair, flush non bloquant, pertes comptées ; un client mort est retiré sur échec d'envoi.
- Budget global A.6 : `MemTotal/MemFree/MemAvailable/MemUsed` réels depuis le buddy allocator ; budget = disponible − 64 Mio − backbuffer − 32 Mio (plancher 8 Mio), appliqué à chaque allocation.
- SMP : 10/10 boots `-smp 2` avec deux clients simultanés.

**Correctifs noyau associés :**

| Correctif | Cause | Preuve |
| --- | --- | --- |
| UAF slab | `elf.rs` ajoutait `page_off` deux fois (`translate_addr` l'inclut déjà) | 0 UAF sur les boots SMP et 1 vCPU |
| Shootdown TLB | échéance fixe de 10 ms alors que la cible était en section IRQ-off ; renvoi IPI toutes les 2 ms + drain + avertissement | 0 `TLB shootdown timeout` sur 10 boots SMP2 |
| Réveil d'échéance | `check_wake_deadlines` remettait `deadline=0` sur réinsertion contendue | plus de `nanosleep` bloqué |
| Verrou XSAVE | `host_uses_xsave()` prenait `HOST_CPU` IF=0 dans chaque commutation → timer CPU0 affamé | tick global continu, 10/10 boots complets |
| Binding IPC | `ipc_unbind_port` exigeait admin ; le chemin d'un client restait monté, retry en `EEXIST` | 0 `bind event path failed`; propriétaire enregistré, nettoyage à la sortie, reprise d'un owner mort |

**Preuves finales :**

```text
cargo test -p vasistas-protocol -p vasistas-core -p vasistas-backend -p vasistas-client            -p input-protocol -p input-client -p strate-input
→ 167 passed, 0 failed (23/48/35/22/23/6/10)

python3 -m unittest discover -s tools/scripts/tests
→ 35 OK

cargo make uefi-image-release → image 21 modules, initfs vasistas + vasistas-demo
10 × QEMU KVM -smp 2, 2 clients : first=2 anim=2 closed=2, 0 commit/bind/TLB/panic, sessions=0
1 × QEMU KVM -smp 1 : idem
```

QEMU final (`-smp 2`, `virtio-gpu`, screendump 1600×1200) :

```text
[vasistas] Scheme at /dev/vasistas/ (1 display(s))
vasistas: bound /srv/vasistas
[vasistas-demo] first frame presented ×2
[vasistas-demo] input batch ×7 (sendkey a/b)
[vasistas-demo] animation done ×2
[vasistas-demo] resized surface closed ×2
vasistas: drop peer ... sessions=0 surfaces=0 buffers=0 used_bytes=0
```

Pixels : dégradés identiques en tuile 0 `(100,50)=(127,53,0)` et tuile 1 `(500,50)=(127,53,0)` ; deux carrés blancs 16×16 (512 px) ; curseur noir/blanc en `(800,600)/(801,605)`. Tick `[status-line]` toujours croissant.

**Hors périmètre v1 (assumé) :** `CONFIGURE` (aucune requête de resize), `CLOSE_REQUEST` (aucun arrêt serveur), multi-output/alpha, K3/K4 (clients hostiles), déplacement/redimensionnement/z-order par protocole (la politique v1 est le tuilage), et le bureau **Lucarne** (Jalon 5, non implémenté ; le nom est réservé).

**Verdict : core Vasistas v1 terminé** pour un usage coopératif multi-clients et SMP. La prochaine étape est Lucarne (bureau) et, si nécessaire, l'extension de protocole pour le placement/z-order.

---

## 9.23 Passe durcissement P0–P2 de l'audit (2026-11-19)

Réponse au plan de priorités de la revue externe du core v1. Chaque point du plan est traité ci-dessous ; **aucun run QEMU/KVM n'a été exécuté pendant cette passe**, donc chaque élément noyau est **écrit et compilé, non mesuré** au sens de la section 0. Les tests hôte et les vérifications de compilation font foi ; les preuves d'exécution restent à produire par la campagne QEMU habituelle.

### P0 — Isolation mémoire

1. **`clear_shared` (§9.8 « limite connue »)** : le drapeau `shared` des blocs devient un compteur `shared_refs` (`ownership.rs`). `mark_shared` incrémente à l'export de chaque page ; `clear_shared` décrémente (saturant) au rollback d'export et à la destruction de la **dernière** capability de région (`release_handle` → `Destroyed`). Vérification structurelle du scénario de la revue : un bloc libéré perd son entrée d'ownership (`remove_ref`/`unpin` → `Freed` retire l'entrée), et toute réinsertion (`claim`, `ensure_ref`) repart à `shared_refs = 0`, donc un bloc réalloué au heap d'un autre processus ne peut plus être exclu du CoW au fork. Le compteur règle aussi le cas « l'exporteur garde le mapping après destruction de la région » : les pages redeviennent CoW-cloneables dès que la dernière région qui les couvrait disparaît. Deux exports chevauchants du même bloc restent corrects (un mark chacun).
2. **Grant par endpoint** : nouveau syscall `SYS_HANDLE_GRANT_TO` (212) + masque de droits `CAP_RIGHT_*` (`abi/src/syscall.rs`, `dispatcher.rs`, wrapper `strat9_syscall`). La cible est **l'owner du port IPC** désigné par une capability, jamais un PID du message : `get_port(...).owner` → table de capabilities du processus. Les droits accordés sont l'intersection du masque demandé et des droits de la source (rétrécissement seulement) ; bits inconnus → `EINVAL` ; l'endpoint mort (port détruit) → erreur. `Transport::transfer_region(server_region)` perd son paramètre `client_pid` : `vasistas` accorde sur **le port d'événements du pair** avec `CAP_RIGHT_READ|CAP_RIGHT_WRITE` — plus de `HELLO.pid` dans le chemin de livraison, plus de course A5 sur ce chemin. `handle_grant` par PID reste disponible pour le bootstrap coopératif documenté.
3. **Test A9** (`test_gui_authority`) : mapping+export d'une vraie région, fork d'un enfant propriétaire d'un port endpoint, grant à l'owner → l'enfant rapporte les permissions via `handle_info` (vérifie la livraison au owner et le rétrécissement), bits inconnus refusés, masque vide refusé, endpoint mort (enfant reapé) refusé. **Écrit, compile pour `x86_64-unknown-none` ; non exécuté en QEMU.**

### P1 — Fiabilité SMP/nettoyage

1. **Borne dure du shootdown TLB** : `wait_for_acks` panique après 1 s sans acquittement (`HANG_MS`/`FALLBACK_HANG_SPINS`), avec le diagnostic `cpu/seq/done`, au lieu de continuer indéfiniment sur un CPU perdu. L'avertissement à 250 ms est conservé.
2. **HUP au lieu du polling `% 128`** : `WAIT_EVENT_HANGUP` (bit 2) ajouté à l'ABI. `SYS_HANDLE_WAIT_MANY` traduit `BadHandle`/`Pipe` sur une source qui a demandé HUP en `revents = HANGUP` au lieu d'échouer tout l'appel. La boucle de `vasistas` attend désormais **toutes** ses sources en un seul `handle_wait_many` (port serveur, ports d'événements des pairs, port inputd) ; un pair mort apparaît comme HUP et est déconnecté immédiatement — le compteur d'itérations et son polling disparaissent (`handle_wait_timeout` n'est plus appelé). `input-client` expose `port_handle()` pour la même intégration.
3. **Stress SMP (P1 de la revue)** : binaire `vasistas-stress` (crate `vasistas-client`, `src/bin/stress.rs`) : 200 cycles create/alloc/commit/destroy, `MemAvailable` de `/proc/meminfo` rapporté tous les 40 cycles, code de sortie non nul si un cycle échoue. Hors image par défaut (comme les binaires de test) : à empaqueter pour la campagne SMP avec deux instances sous `-smp 2`. **Écrit, compile ; non exécuté.**

### P2 — Prérequis du bureau

1. **`REQUEST_RESIZE` (0x0015)** : requête v1 pour déplacer une surface à une nouvelle taille. Corps 16 o (`width u32`, `height u32`, `format u32`, réservé u32), `object_id` = surface. Le serveur répond `ACK` puis l'événement `CONFIGURE` (serial croissant par surface) ; le commit suivant doit porter ce serial (`COMMIT.ack_serial`). Les buffers de l'ancienne taille restent valides mais sont rejetés `BAD_LENGTH` au commit (testé). La démo redimensionne désormais par `REQUEST_RESIZE` au lieu de recréer une surface ; le SDK expose `Client::request_resize` qui attend ACK **puis** CONFIGURE.
2. **Quota par session dérivé de l'output** : `DisplayCore::pixel_quota()`/`set_pixel_quota` (plancher `PIXEL_QUOTA_BYTES`) ; `vasistas` le fixe à `stride × hauteur × 2` (une paire ping-pong plein écran), et `WELCOME` porte la valeur effective. Un client maximisé peut donc doubler ses buffers (1600×1200 ×2 ≈ 15,4 Mio > 8 Mio fixes). Testé : la paire plein écran passe avec le quota dérivé, échoue avec le plancher seul.
3. **Input** : `stat_by_path` ajouté au trait `Scheme` (défaut = open/stat/close inchangé) ; `input_scheme` l'implémente sans toucher au claim exclusif — `stat`/`ls` ne volent plus le lecteur (le défautVFS `stat_path` route par `stat_by_path`). Une file d'abonné pleine déclenche désormais un `INPUTD_MSG_RESET` (`RESET_REASON_RESYNC`) vers l'abonné, en plus du log de perte : l'état d'entrée n'est plus silencieusement périmé.
4. **Hygiène** : `static mut SERVER`/`PEERS` remplacés par `StaticCell<T>` (UnsafeCell + `unsafe impl Sync` documenté mono-thread) — plus aucune référence à un `static mut` dans `vasistas`.

### Preuves de la passe (hôte/compilation uniquement)

```text
cargo test -p vasistas-protocol -p vasistas-core -p vasistas-backend -p vasistas-client
            -p input-protocol -p input-client -p strate-input
→ 171 passed, 0 failed (24/51/35/22/23/6/10)
  dont nouveaux : protocol request_resize_body_is_exact_and_validated ;
  core pixel_quota_derives_from_output_and_keeps_its_floor ;
  server request_resize_acks_then_configures_and_gates_commits,
          request_resize_foreign_surface_is_rejected
  (+ samples/fuzz étendus à l'opcode 0x0015)

cargo check (kernel, x86_64-unknown-none, -Z build-std=core,alloc) → 0 errors
cargo check -p vasistas -p vasistas-client -p strate-input (x86_64-unknown-none) → 0 errors
cargo build -p strate-mem-test (x86_64-unknown-none, release) → 0 errors (A9 inclus)
cargo check -p vasistas-client --bins → vasistas-demo + vasistas-stress OK
```

### Non exécuté (à produire par la campagne QEMU habituelle)

- A9 (`SYS_HANDLE_GRANT_TO`) : runtime non mesuré ; le chemin grant→port-owner→perms n'est prouvé que par compilation.
- HUP : la déconnexion par `WAIT_EVENT_HANGUP` (mort du client au repos) n'est pas observée en QEMU.
- `REQUEST_RESIZE` : la chaîne ACK→CONFIGURE→commit(serial) est prouvée en tests hôte, pas en QEMU.
- `vasistas-stress` : campagne SMP 2 instances `-smp 2` non lancée ; `MemAvailable` non observé.
- `clear_shared` : la régression fork-après-réutilisation demandée par la revue reste à écrire comme test noyau dédié si le compteur structurel ne suffit pas comme preuve.
- Miri/cargo-fuzz (P2 hygiène de la revue) : non ajoutés à cette passe (nightly absent de l'environnement de travail actuel).

### Décisions et invariants nouveaux

- `Transport::transfer_region` ne connaît plus de PID : la cible est le port d'événements du pair. `HELLO.pid` reste un champ décoratif non fiable (A.3.1 inchangé).
- `WELCOME.pixel_quota_bytes` est désormais la valeur effective (dérivée de l'output), pas la constante A.6.
- `sys_handle_grant` par PID est conservé (bootstrap coopératif, tests A3–A5), mais n'est plus sur le chemin de livraison du serveur.
- Cette section rend périmées, pour le chemin de livraison : §9.18 (grant par `HELLO.pid`), §9.19/§9.20.1 (détection de pair mort par polling `% 128`), §9.20.3 point 3 (quota fixe par session), §9.20.3 « CONFIGURE non déclenchable » (désormais déclenchable par `REQUEST_RESIZE`).

---

## 9.24 Jalon 5 — Lucarne : bureau minimal et terminal (2026-11-19)

Le bureau **Lucarne** est le consommateur du compositeur Vasistas : politique de fenêtres (géométrie, z-order, actions), terminal sur surface GUI, empaquetage. Même convention qu'en §9.23 : **aucun run QEMU/KVM pendant cette passe** ; tests hôte, vérifications no_std et build d'image font foi, les preuves runtime restent à la campagne QEMU.

### egui : verdict (demande explicite)

**Écarté pour ce jalon.** egui (0.37) est std-bound sans porte de sortie officielle (`epaint` = `skrifa`+`vello_cpu`+`harfrust`+`parking_lot`, tous std-forcés ; `egui` propre : HashMap/Instant/accesskit non optionnels) ; il n'existe aucun chemin embarqué officiel, seulement des forks « surface-level » (Tobi29, no_std) et l'issue #5735 en cours. Surtout, egui ne fournit **aucune** primitive de gestion de fenêtres : `egui::Window` est un widget dans un contexte unique, et le terminal deviendrait un upload de texture par frame contre le modèle d'entrée d'egui. Licences MIT/Apache compatibles GPL, arbre de dépendances pur Rust (précédent `vte` applicable). **Plan d'insertion différée** quand les widgets du shell le justifieront : vendor egui+epaint `default-features = false` + `default_fonts`, no_std-ification type fork Tobi29 (hashbrown, libm, shim parking_lot, horloge syscall), rasterizer logiciel calqué sur `egui_software_backend` (≈500 lignes : triangles indexés + atlas alpha-8, source-over vers XRGB8888), entrées depuis `INPUT_BATCH`. Sources : README/Cargo.toml/CHANGELOG egui, issue #5735, PR #8394, crates `egui_software_backend`/`hdrshot-egui-backend`.

### Protocole v1.1 (extensions)

| Élément | Valeur | Corps |
| --- | --- | --- |
| `SET_GEOMETRY` 0x0016 | requête, `object` = surface | `x i32, y i32, w u32, h u32, format u32, réservé u32` (24 o) ; w/h ∈ 1..=4096, format XRGB8888, x/y i32 libres (le serveur clampe) |
| `GEOMETRY` 0x8014 | événement, `object` = surface | `serial u64, x i32, y i32, w u32, h u32, format u32, flags u32` (32 o, flags=0) ; émis après l'`ACK` de `SET_GEOMETRY` et après un `MAXIMIZE` ; acquitté par `COMMIT.ack_serial` (même compteur que `CONFIGURE`) |
| `WINDOW_ACTION_RAISE` 4 / `LOWER` 5 | constantes | `REQUEST_WINDOW_ACTION` accepte désormais 1..=5 |

### Noyau de fenêtrage (`vasistas-core`)

- `Surface` : `x, y` écran (créées au tuilage 4×2 inchangé, **initialisation** seulement) + `hidden`. Z-list top-first globale `zlist` (32 entrées), `surface_at` = premier non-caché contenant le point.
- `set_geometry` : clampe le coin haut-gauche dans l'écran (`0..=output-1`), bumps le serial, dirty écran = ancien ∪ nouveau rectangle, remonte au z-top ; renvoie la géométrie **finale** (`GeometryOutcome`) pour l'événement.
- `window_action` : MINIMIZE (caché + dirty), RESTORE (révélé + remonté + dirty), MAXIMIZE (géométrie = output, `Some(GeometryOutcome)`), RAISE/LOWER (ordre z + dirty).
- Présentation unifiée : `Backend::present` **remplacé** par `Backend::composite(bottom_to_top: &[Layer], rects: &[Rect])`, `Layer { region, x, y }`. Recopier une couche inchangée étant idempotent, un seul primitive couvre commit et changement de géométrie : pas de liste d'occluders séparée. Dirty écran borné (16 rects, repli plein écran), drainé par le serveur une fois par tour.
- SDK : `set_geometry` (double attente ACK puis GEOMETRY), `window_action` (ACK, avec GEOMETRY optionnelle), `Event::Geometry`.

### Compositeur (`vasistas`)

- `composite` : par rect (garde : non vide, dans l'écran — skip silencieux), par couche bas→haut : intersection rect∩couche, copie ligne par ligne depuis le mapping de la couche vers **backbuffer privé + framebuffer**, offsets tous vérifiés en u64 avant tout pointeur, bornes `source_len`/`back_len`, curseur repeint et re-signé en DMG2 si le rect le recouvrait. Handle absent de la table : skip silencieux.
- Boucle : `set_output_size` à l'initialisation ; drain `take_screen_dirty` → `composite` après le flush des pairs ; focus libéré si la surface focalisée devient cachée (`FOCUS_LOST`).
- `present_current` (commit) produit des rects écran translatés + rognés, puis appelle le même `composite`.

### Terminal

- **`terminal-core`** (nouveau crate, hôte-testable) : extraction byte-identique de `terminal.rs`/`ansi.rs`/`scrollback.rs`/`font_data.rs` de `strate-console` (moteur ANSI sur `vte`, `no_std`+alloc, zéro syscall) ; strate-console consomme le crate, comportement inchangé. 6 tests hôte : frappe, scroll+scrollback, SGR, CR, UTF-8 scindé, backspace. Découvertes : `process_bytes` marque « changé » même pour BEL/NUL ; backspace en colonne 0 sans retour ligne ; SGR 31 non-gras = 0xAA0000.
- **`lucarne`** (nouveau binaire) : terminal 80×25 sur surface Vasistas 640×400, cellules 8×16 depuis `FONT_8X16`, ping-pong double buffer (un buffer commité ne redevient `Available` qu'après déplacement — l'agent a corrigé la spec à ce sujet), curseur vidéo inverse, blink par rect de cellule unique, TEXT depuis `INPUT_BATCH`, focus tracé, serial de CONFIGURE suivi (sinon `BadSerial` permanent). Écho local : **pas de PTY** — aucun shell userland n'existe à ce jour pour y attacher, et K6 (taille de fenêtre PTY) reste non fait ; limitation assumée conforme au §6.
- Empaquetage : `lucarne` en module base (`tools/uefi-modules.manifest` 22 base / 33 avec tests, test d'outillage mis à jour), tâche `lucarne-release` + listes de dépendances des images (`Makefile.toml`), silo `lucarne` (`requires = ["/srv/vasistas"]`, `workspace/assets/boot/silo.toml`).

### Preuves de la passe (hôte/compilation/build d'image)

```text
cargo test -p vasistas-protocol -p vasistas-core -p vasistas-backend -p vasistas-client
            -p input-protocol -p input-client -p strate-input -p terminal-core
→ 191 passed, 0 failed
  nouveaux depuis §9.23 : protocol +2 (SET_GEOMETRY/GEOMETRY validés, RAISE/LOWER
  round-trip), core+server+client +12 (clamp+serial, minimize/restore/maximize,
  raise/lower, layers, dirty, dispatch ACK→GEOMETRY, mapping Event), terminal-core 6

cargo check -p vasistas -p vasistas-client -p lucarne -p strate-console
            -p terminal-core -p strate-input (x86_64-unknown-none) → 0 errors
python3 -m unittest discover -s tools/scripts/tests → 35 OK (22/33)
```

```text
cargo make uefi-image-release → exit 0, image UEFI créée et validée (512 Mo),
  ESP modules: 22 — incl. vasistas, vasistas-demo, lucarne
  [OK] Module: vasistas (target/x86_64-unknown-none/release)
  [OK] Module: vasistas-demo (target/x86_64-unknown-none/release)
  [OK] Module: lucarne (target/x86_64-unknown-none/release)
  [OK] disk geometry validated: build/strat9-os-uefi.img
```

### Non exécuté (campagne QEMU/KVM à lancer)

- Chaîne complète en vivo : tuiles initiales, `SET_GEOMETRY`/`MAXIMIZE`/`RAISE` observés au screendump, occlusion réelle entre surfaces superposées.
- Terminal : frappe au clavier QEMU → cellules, curseur clignotant, focus.
- Z-order sous `-smp 2` (le stress `vasistas-stress` de §9.23 reste aussi non rejoué).
- K6/PTY : documenté ci-dessus, aucun test à rejouer tant qu'aucun shell userland n'existe.

---

## Annexe A — Protocole natif v1 (spécification pour le jalon 2)

Inchangé par rapport au plan source sauf mention. Tout est encodé et décodé champ par champ (`encode_le`/`decode_le`), little-endian, sans pointeur, sans `usize`, sans transmutation d'enum.

### A.1 Transport

- Un message par datagramme IPC ; maximum **1008 octets** (capacité utile de `IpcMessage`, `abi/src/data.rs:429-440`), en-tête protocole inclus.
- Requêtes sur le port privé de la session ; événements sur le canal d'événements fourni par le bootstrap. L'émetteur est identifié par `IpcMessage.sender` (badge), jamais par un champ du message.
- Un seul `request_id` non nul par requête ; `0` pour un événement spontané.

### A.2 En-tête (32 octets)

| Offset | Champ | Type |
| --- | --- | --- |
| 0 | `magic` = `S9DP` | u32 |
| 4 | `major` | u16 |
| 6 | `minor` | u16 |
| 8 | `opcode` | u16 |
| 10 | `flags` | u16 |
| 12 | `message_bytes` (en-tête inclus) | u32 |
| 16 | `object_id` (0 = connexion) | u64 |
| 24 | `request_id` | u64 |

Champs réservés = 0 sinon `BAD_FLAGS`. Longueurs vérifiées avant toute allocation ; toutes les multiplications vérifiées.

### A.3 Requêtes et événements

Requêtes : `HELLO 0x0001`, `PING 0x0002`, `GOODBYE 0x0003`, `CREATE_SURFACE 0x0010`, `DESTROY_SURFACE 0x0011`, `SET_TITLE 0x0012`, `REQUEST_WINDOW_ACTION 0x0013`, `SET_CURSOR_SHAPE 0x0014`, `ALLOC_BUFFER 0x0020`, `IMPORT_RESULT 0x0021`, `DESTROY_BUFFER 0x0022`, `WRITE_TILE 0x0023` (tests hôte), `COMMIT 0x0030`, `UNMAP_SURFACE 0x0031`.

Événements : `WELCOME 0x8001`, `PONG 0x8002`, `ERROR 0x8003`, `ACK 0x8004`, `SURFACE_CREATED 0x8010`, `CONFIGURE 0x8011`, `SURFACE_DESTROYED 0x8012`, `CLOSE_REQUEST 0x8013`, `BUFFER_CREATED 0x8020`, `BUFFER_RELEASE 0x8021`, `BUFFER_DESTROYED 0x8022`, `FRAME_DONE 0x8030`, `INPUT_BATCH 0x8040`, `INPUT_RESET 0x8041`, `OUTPUT_INFO 0x8050`, `OUTPUT_REMOVED 0x8051`.

Fonctionnalités négociables : bit 0 `COPY_TILES`, 1 `SHM_CPU`, 2 `MULTI_OUTPUT`, 3 `TEXT_INPUT`, 4 `ARGB_PREMULTIPLIED`, 5 `PRESENT_FEEDBACK`. Une fonctionnalité non implémentée n'est jamais annoncée. Corps des messages : voir **A.3.1** (rédigé ici ; ceci remplace le renvoi au plan source). Le nom client est décoratif et non fiable.

### A.3.1 Corps des messages (v1)

Conventions valables pour tous les corps :

- Le corps commence à l'offset 32 et sa taille est `message_bytes - 32`.
- **`object_id` porte l'objet primaire** du message (`0` = connexion). Le corps ne répète donc jamais `surface`, `buffer` ou `output`.
- **Champs réservés = 0** ; un flag inconnu ou un réservé non nul ⇒ `ERROR BAD_FLAGS`.
- Longueur exacte : aucun octet de queue ; toute longueur déclarée est vérifiée avant lecture, toutes les multiplications sont vérifiées.
- Chaînes = `len u16` + octets, sans NUL ; limites : nom client ≤ 64, titre ≤ 128, détail d'erreur ≤ 128. Le contenu est opaque (non fiable) ; il ne doit jamais être interprété comme une identité.
- `request_id` ≠ 0 sur une requête, `0` sur un événement. `ACK`/`ERROR` recopient le `request_id` de la requête dans l'en-tête.
- Un événement dont l'objet n'existe plus / n'appartient pas à la session ⇒ ne pas émettre ; côté client, ignorer un `object_id` inconnu.
- Formats : `0` = `XRGB8888` (valeur logique `0x00RRGGBB`, octets LE `B,G,R,X`). Un autre format ⇒ `ERROR BAD_FORMAT`.
- Bornes v1 : 8 sessions, 4 surfaces/session, 4 buffers/surface, 16 buffers/session, 32 rectangles/commit, quota pixel 8 Mio/session (A.6).

Constantes :

```text
WINDOW_ACTION_MINIMIZE 1   WINDOW_ACTION_RESTORE 2   WINDOW_ACTION_MAXIMIZE 3
CURSOR_SHAPE_DEFAULT 0     CURSOR_SHAPE_TEXT 1       CURSOR_SHAPE_POINTER 2
IMPORT_OK 0                IMPORT_FAILED 1
CLOSE_REASON_REQUESTED 1   CLOSE_REASON_DESTROYED 2  CLOSE_REASON_SHUTDOWN 3
INPUT_RESET_RESYNC 1       INPUT_RESET_SERVICE_CHANGED 2
ERROR_BAD_FLAGS 1  BAD_LENGTH 2  BAD_OBJECT 3  BAD_STATE 4  NO_CREDIT 5
ERROR_QUOTA 6  UNSUPPORTED 7  BAD_FORMAT 8  INTERNAL 9
FRAME_DONE_PRESENT_SUBMITTED 1
```

Requêtes :

| Opcode | `object_id` | Corps (offset relatif au corps) | Taille | Validation |
| --- | --- | --- | --- | --- |
| `HELLO` 0x0001 | 0 | `major u16`(+0), `minor u16`(+2), `features u32`(+4), `pid u32`(+8), `name_len u16`(+12), `path_len u16`(+14), `name[name_len]`(+16), `path[path_len]`(+16+`name_len`) | 16+`name_len`+`path_len` | `major` accepté ; `features` ⊆ bits connus ; `name_len ≤ 64`, `path_len ≤ 64` ; `pid` non fiable (bootstrap coopératif `handle_grant` seulement, jamais l'identité de session) |
| `PING` 0x0002 | 0 | `cookie u64` | 8 | — |
| `GOODBYE` 0x0003 | 0 | *(vide)* | 0 | — |
| `CREATE_SURFACE` 0x0010 | 0 | `width u32`(+0), `height u32`(+4), `format u32`(+8), `flags u32`(+12), `title_len u16`(+16), `reserved u16`(+18), `title[]`(+20) | 20+len | `1 ≤ width,height ≤ 4096` ; `format=0` ; `flags=0` ; `title_len ≤ 128` |
| `DESTROY_SURFACE` 0x0011 | surface | *(vide)* | 0 | surface de la session |
| `SET_TITLE` 0x0012 | surface | `title_len u16`(+0), `reserved u16`(+2), `title[]`(+4) | 4+len | `title_len ≤ 128` |
| `REQUEST_WINDOW_ACTION` 0x0013 | surface | `action u32`(+0), `reserved u32`(+4) | 8 | `1..=3` |
| `SET_CURSOR_SHAPE` 0x0014 | 0 | `shape u32`(+0), `reserved u32`(+4) | 8 | `0..=2` |
| `ALLOC_BUFFER` 0x0020 | surface | `width u32`(+0), `height u32`(+4), `format u32`(+8), `flags u32`(+12), `stride u32`(+16), `reserved u32`(+20) | 24 | `width,height ≥ 1` ; `format=0` ; `flags=0` ; `stride ≥ width*4` (vérifié) ; quota |
| `IMPORT_RESULT` 0x0021 | buffer | `status u32`(+0), `reserved u32`(+4) | 8 | `0` ou `1` |
| `DESTROY_BUFFER` 0x0022 | buffer | *(vide)* | 0 | buffer de la session |
| `WRITE_TILE` 0x0023 | buffer | `x u16`(+0), `y u16`(+2), `w u16`(+4), `h u16`(+6), `stride u32`(+8), `flags u32`(+12), `pixels[]`(+16) | 16 + `stride*h` | `flags=0` ; `w,h ≥ 1` ; `stride ≥ w*4` ; `x+w ≤ width`, `y+h ≤ height` ; `len = stride*h` ; **tests hôte uniquement** |
| `COMMIT` 0x0030 | surface | `buffer u64`(+0), `ack_serial u64`(+8), `commit_id u64`(+16), `flags u32`(+24), `rect_count u16`(+28), `reserved u16`(+30), `rects[]`(+32) | 32 + 16*count | `flags=0` ou `FULL_DAMAGE=1` ; `FULL_DAMAGE ⇒ rect_count=0` ; `count ≤ 32` ; rect `{x i32,y i32,w u32,h u32}` demi-ouvert, `w,h ≥ 1`, `x+w`/`y+h` dans les bornes i32 |
| `UNMAP_SURFACE` 0x0031 | surface | *(vide)* | 0 | — |

Événements :

| Opcode | `object_id` | Corps | Taille | Validation / sens |
| --- | --- | --- | --- | --- |
| `WELCOME` 0x8001 | 0 | `major u16`(+0), `minor u16`(+2), `features u32`(+4), `max_message_bytes u32`(+8), `max_surfaces u16`(+12), `max_buffers_per_surface u16`(+14), `max_buffers_per_session u16`(+16), `reserved u16`(+18), `pixel_quota_bytes u64`(+20), `session u64`(+28) | 36 | `max_message_bytes=1008` ; `session` opaque (jamais un PID) |
| `PONG` 0x8002 | 0 | `cookie u64` | 8 | écho de `PING` |
| `ERROR` 0x8003 | objet fautif ou 0 | `code u32`(+0), `reserved u32`(+4), `detail_len u16`(+8), `reserved u16`(+10), `detail[]`(+12) | 12+len | `code` ci-dessus ; `detail_len ≤ 128` |
| `ACK` 0x8004 | objet concerné | `status u32`(+0), `reserved u32`(+4) | 8 | `status=0` = accepté ; recopie `request_id` |
| `SURFACE_CREATED` 0x8010 | surface | `width u32`(+0), `height u32`(+4), `format u32`(+8), `reserved u32`(+12) | 16 | dimensions réelles |
| `CONFIGURE` 0x8011 | surface | `serial u64`(+0), `width u32`(+8), `height u32`(+12), `format u32`(+16), `flags u32`(+20) | 24 | `serial` strictement croissant par surface ; acquitté par `COMMIT.ack_serial` |
| `SURFACE_DESTROYED` 0x8012 | surface | *(vide)* | 0 | après destruction |
| `CLOSE_REQUEST` 0x8013 | surface | `reason u32`(+0), `reserved u32`(+4) | 8 | `1..=3` |
| `BUFFER_CREATED` 0x8020 | buffer | `surface u64`(+0), `width u32`(+8), `height u32`(+12), `format u32`(+16), `stride u32`(+20), `region_len u64`(+24), `region_handle u64`(+32) | 40 | `region_handle` = capability de région accordée au client ; `region_len ≥ stride*height` |
| `BUFFER_RELEASE` 0x8021 | buffer | `commit_id u64`(+0), `serial u64`(+8) | 16 | le client peut réutiliser le buffer ; **≠ `FRAME_DONE`** |
| `BUFFER_DESTROYED` 0x8022 | buffer | *(vide)* | 0 | — |
| `FRAME_DONE` 0x8030 | surface | `buffer u64`(+0), `commit_id u64`(+8), `serial u64`(+16), `flags u32`(+24), `reserved u32`(+28) | 32 | `flags` bit0 = `PRESENT_SUBMITTED` (seulement si `PRESENT_FEEDBACK` négocié), autres bits 0 ; restitue **le crédit de commit** ; ne signifie pas « visible » |
| `INPUT_BATCH` 0x8040 | surface | `count u16`(+0), `reserved u16`(+2), `focus_epoch u32`(+4), `records[count]`(+8) | 8 + 48*count | `count ≤ 16` |
| `INPUT_RESET` 0x8041 | surface | `focus_epoch u32`(+0), `reason u32`(+4) | 8 | `1..=2` |
| `OUTPUT_INFO` 0x8050 | output | `width u32`(+0), `height u32`(+4), `stride u32`(+8), `format u32`(+12), `scale u32`(+16), `reserved u32`(+20) | 24 | `format=0` |
| `OUTPUT_REMOVED` 0x8051 | output | *(vide)* | 0 | — |

Enregistrement d'entrée de 48 octets (`INPUT_BATCH`) :

```text
+0  timestamp_ns u64
+8  sequence u64
+16 device_id u32
+20 event_type u16
+22 code u16
+24 value i32
+28 flags u32        bit0 = ABSOLUTE (mouvement) ; autres = 0
+32 text[16]         TEXT uniquement (1..16 octets UTF-8, jamais coupé) ; zéro sinon
```

Types d'événement : `1 POINTER_ENTER`, `2 POINTER_LEAVE`, `3 POINTER_MOTION`, `4 POINTER_BUTTON`, `5 POINTER_AXIS`, `6 KEY`, `7 TEXT`, `8 FOCUS_GAINED`, `9 FOCUS_LOST`.

- `POINTER_MOTION` : `value = dx` (ou `x` si ABSOLUTE), `code = dy` (ou `y`), encodés en complément à deux 16 bits ; coordonnées de **contenu**, jamais globales. Une coordonnée hors `i16` est refusée.
- `POINTER_BUTTON` : `code` = bouton, `value` = 1/0.
- `POINTER_AXIS` : `code` = axe (0 horizontal, 1 vertical), `value` = delta.
- `KEY` : `code` = touche physique, `value` = 1/0 ; le symbole/texte composé passe par `TEXT` ou le module clavier, pas ici.
- `TEXT` : `value` = longueur 1..16, octets dans `text`, jamais au milieu d'un point de code.
- `FOCUS_*` : `code`/`value` à 0.

### A.4 Règles de commit, crédit, buffers

- `COMMIT` : `buffer u64`, `ack_serial u64`, `commit_id u64`, `flags u32` (`FULL_DAMAGE = 1`), `rect_count u16`, réservé `u16`, puis ≤ 32 rectangles `{x i32, y i32, w u32, h u32}` en intervalles demi-ouverts. `FULL_DAMAGE` ⇒ `rect_count = 0`. Premier commit et premier commit après changement de taille : damage complet.
- Acceptation atomique : session ouverte, surface et buffer de la session (génération valide), buffer `AVAILABLE`, dimensions compatibles, serial acquitté appartenant à la surface et non futur ni régressif, crédit disponible, rectangles valides, `commit_id` strictement croissant, ressources de traitement disponibles. Un contrôle qui échoue ne modifie rien.
- Crédit initial 1 par surface ; un commit prêt au plus ; `FRAME_DONE` restitue le crédit ; un rejet ne consomme pas de crédit. `FRAME_DONE` n'est **pas** `BUFFER_RELEASE` ; `PRESENT_SUBMITTED` ne signifie pas « visible ».
- États d'un buffer : `ALLOCATING → IMPORT_PENDING → AVAILABLE → READY → CURRENT → AVAILABLE | RETIRED`. Le serveur garde le buffer courant comme dernière image de la surface et ne le libère que lorsqu'un autre le remplace.
- Chaque buffer soumis est une image complète. Le damage décrit la différence avec l'état précédent de la **surface**, pas du slot réutilisé : le SDK redessine tout le slot acquis avant d'optimiser.
- Format initial `XRGB8888` (valeur logique `0x00RRGGBB`) ; le stride vient du backend, jamais de `largeur × 4`.

### A.5 Entrée

- `inputd` produit des événements normalisés de 32 octets `{timestamp_ns u64, sequence u64, device_id u32, event_type u16, code u16, value i32, flags u32}` (touche physique, mouvement relatif/absolu, bouton, molette, ajout/retrait de périphérique, perte de synchronisation).
- `INPUT_BATCH` : `count u16`, réservé `u16`, `focus_epoch u32`, ≤ 16 enregistrements de 48 octets ; l'en-tête désigne la surface destinataire. Types : `POINTER_ENTER/LEAVE/MOTION/BUTTON/AXIS`, `KEY`, `TEXT` (1 à 16 octets UTF-8, jamais coupés au milieu d'un point de code), `FOCUS_GAINED/LOST`. Coordonnées de contenu en pixels entiers signés, jamais globales.
- Clavier : touche physique, symbole, modificateurs et texte composé sont distincts ; module `keyboard` indépendant du serveur. `INPUT_RESET` après perte de synchronisation ou changement de service.

### A.6 Limites initiales (configurables)

8 sessions ordinaires ; 4 surfaces par session ; 4 buffers par surface, 16 par session ; 32 rectangles par commit ; titre ≤ 128 octets, nom ≤ 64 octets ; quota pixel 8 Mio par session, hors réserve de contrôle ; budget global calculé au démarrage (mémoire utilisable − réserve système − serveur − backbuffer − réserve de secours) et jamais dépassé par la somme des quotas sans stratégie d'admission.

### A.7 Boucle et cadence

Attendre (K2) : requêtes clients, entrée normalisée, départs, échéance de composition. Budgets bornés par tour et par session, rotation équitable, aucune attente de réponse client dans le chemin de composition, aucune composition périodique sans changement. Profil TCG : 30 images/s au plus ; KVM/matériel : objectif 60 si mesuré. Ce sont des objectifs, pas des performances observées.

## 9.25 Thèmes du bureau : couche `lucarne-theme` (2026-11-29)

**Constat.** Aucun thème n'existait. Le portage SerenityOS *Default* (Classic) avait d'abord été placé dans `vasistas-backend`, contraire au contrat de ce crate (§2.1) : le backend reste « lectures bornées de pixels partagés + encodage DMG2 », il ne porte aucune politique visuelle.

**Décision.** Un nouveau crate `workspace/components/lucarne-theme` (`lucarne_theme`) porte les thèmes. Il est sans dépendance, `no_std`, sans allocateur. `vasistas` et `vasistas-backend` ne le lient jamais ; `lucarne` et ses applications le lient. Un thème est une politique de bureau : le compositeur ne connaît que des pixels et le protocole.

**Contenu livré.**
- Thème `Serenity` : portage *Default*/*Classic* de SerenityOS (`Base/res/themes/Default.ini`, `ClassicWindowTheme`, `ClassicStylePainter`) ; métriques bordure 4 / barre de titre 19 / bouton 15 ; cadre biseauté (`paint_window_frame`), barre de titre en dégradé horizontal actif/inactif, rayures `CenterLeft`, 3 boutons 15×15 (minimiser, maximiser, fermer) avec icônes 16×16, texte de titre en `FONT_8X16`.
- API `Theme` (`metrics`, `palette`, `paint_desktop`, `paint_window_frame`, `paint_title_button`) ; implémentation statique `Serenity` (pas de `dyn`).
- Module `serenity` autonome, self-contained : `Rect`, `Target` clippé, `Metrics`, `Palette`, primitives de dessin et tests.

**Licences.** SerenityOS BSD-2-Clause : attribution conservée dans l'en-tête du fichier `src/serenity.rs` et dans `THIRD_PARTY_LICENCES.txt`.

**Thème CDE.** Le rendu CDE/Motif auparavant dans `strate-graphical` (E10, binaire hérité) vit désormais dans `lucarne-theme` comme second `Theme` (`Cde`), assets inclus (icônes, fond `CobbleRound`, curseur `left_ptr`). `cde.rs` et `cde_assets.rs` ne dépendent plus que de `serenity::Target`/`put_rgba` et de `text::draw_text` ; `strate-graphical` est planifié pour suppression.

**Suppression de `strate-graphical`.** Le crate hérité `strate-graphical` (E10) est retiré le 2026-11-29 : ses assets et son thème CDE survivent dans `lucarne-theme`, tandis que la composition et le bureau sont assurés par `vasistas` et `lucarne`. Le binaire `graphical-server`, sa tâche `strate-graphical-release` et le mode de test AIX/CDE de `silo.toml` sont supprimés ; `docs/GUI_AUDIT_2026-11.md` conserve les traces historiques E10 ci-dessus.

**Limites.** Police 8×16 au lieu de la police de titre Serenity ; pas d'ombre de fenêtre ; le portage CDE rend ses glyphes avec la police partagée 8×16 (la table 8×8 privée de l'ancien binaire n'est pas reprise), donc les titres/labels CDE changent légèrement de dessin.

**Preuves** (compilation/tests hôte, **aucun run QEMU**) :

```text
cargo test -p lucarne-theme
→ 7 passed, 0 failed (frame_and_content_rect_round_trip, titlebar_is_inside_frame,
  buttons_are_right_aligned_and_ordered, frame_bevel_and_gradient,
  title_button_pressed_vs_unpressed, hit_button_matches_layout, desktop_fills_solid)

cargo test -p vasistas-backend
→ 46 passed, 0 failed (aucun test de thème restant)

cargo check -p vasistas -p vasistas-backend -p lucarne -p lucarne-theme
→ exit 0

cargo fmt -p lucarne-theme && cargo fmt -p lucarne-theme --check
→ exit 0 (formatage limité au crate ; `terminal-core/font_data.rs` et
  `vasistas-backend/src/layout.rs` inchangés)
```

**Prochaine étape.** `lucarne` consomme `lucarne-theme` (barre de panneau, fond de bureau, cadres CSD) ; le thème `cde` rejoint le crate si le CDE est conservé.

## 9.26 Lucarne : cadres CSD et thème (2026-11-29)

**Constat.** `lucarne` (§9.24) dessinait une grille 80×25 nue : aucune décoration, le terminal occupait toute la surface 640×400. Les thèmes existaient (§9.25) mais n'étaient consommés par personne.

**Décision de couches.** Le thème reste dans `lucarne-theme` (le *look* : cadre, barre de titre, boutons) ; la politique de fenêtre reste dans `lucarne` (taille, position, glisser, bouton fermer). `vasistas` ne gagne rien : c'est toujours un compositeur borné, sans politique visuelle. `lucarne-theme` n'est pas modifié.

**Câblage livré.**
- **Géométrie dépendante du thème** : `CONTENT_W = 80*8`, `CONTENT_H = 25*16` ; la taille de surface vaut `CONTENT_W + 2*border` par `CONTENT_H + 2*border + title_h` (+1 px pour Serenity, dont `content_rect` réserve une ligne sous la barre de titre). Métriques lues via `metrics(THEME)`, plus de constantes `WIDTH`/`HEIGHT`/`STRIDE` figées.
- **Cadre CSD** : `Serenity`/`Cde` peignent `paint_window_frame` dans un `Canvas` (implémentation clippée de `Target` sur le buffer ping-pong, écriture XRGB8888 LE) avant la grille ; les boutons de titre Serenity (que `paint_window_frame` ne trace pas) sont ajoutés via `paint_title_button` ; CDE les trace déjà dans `draw_window`.
- **Inset et dommages** : `renderer::render_screen`/`render_cell` prennent désormais une origine `(u32, u32)` et translatent chaque pixel ; le rect de dommage du curseur est translaté de la même origine, tout le reste en coordonnées surface. Les repeints complets (texte, focus, resync) restent `full = true`.
- **Placement** : après le premier commit, `SET_GEOMETRY(48, 48, W, H)` clampe localement à la taille d'`output()`, puis le serial renvoyé est acquitté (`stage.serial`, `stale = true`) et le cadre est repeint au tick suivant. `Event::Geometry` fait de même, idempotent.
- **Glisser la barre de titre** : pression bouton 0 dans `titlebar_rect` hors boutons → `drag` mémorise l'offset ; motion absolue → nouvel origine clampé, `SET_GEOMETRY` sans redimensionnement et acquittement du serial ; relâchement → fin du glisser. Clic sur le bouton Fermer → `client.close()` + `exit(0)`. Le focus (`FOCUS_GAINED`/`LOST`) change l'état actif du cadre et déclenche un repeint complet.

**Choix `Theme` non object-safe.** Les méthodes de `Theme` sont génériques sur `Target`, donc le trait n'est pas object-safe (`dyn` impossible). `lucarne` sélectionne par un petit `enum ThemeKind { Serenity, Cde }` et un `match` dans `metrics`/`paint_chrome`/`button_at` ; `THEME` reste un commutateur de compilation.

**Limite de protocole.** Le serveur ne livre les enregistrements pointeur que tant que le curseur survole la surface : un glisser qui sort de la fenêtre cesse de recevoir des motions (pas de *pointer grab* en v1). La fenêtre peut donc « décrocher » le pointeur en bord d'écran.

**Preuves** (compilation/tests hôte, **aucun run QEMU**) :

```text
cargo check -p lucarne                                  → exit 0, 0 warning (THEME = Serenity)
# commutateur basculé sur CDE puis remis à Serenity :
cargo check -p lucarne                                  → exit 0, 0 warning (THEME = Cde)
cargo test -p lucarne-theme                             → 12 passed, 0 failed
cargo check -p lucarne -p vasistas -p lucarne-theme -p vasistas-client → exit 0
cargo fmt -p lucarne && cargo fmt --check -p lucarne    → exit 0
```

**Non vérifié.** Aucun run QEMU/KVM : rendu pixel réel du cadre et des boutons, sensation du glisser (et sa limite sans *grab*), bascule visuelle du focus actif/inactif, position effective après clamp serveur.

## 9.27 Lucarne : bureau CDE plein écran (2026-11-29)

**Constat.** `lucarne` (§9.26) n'était qu'une fenêtre-terminal unique : toute la surface était un seul cadre, sans fond de bureau, sans panneau, sans secondes fenêtres. Le thème CDE existait (§9.25) mais seules ses primitives de cadre étaient consommées.

**Contrainte mesurée : une seule surface.** Le quota pixel par session est `PIXEL_QUOTA_BYTES = 8 MiB` (`workspace/components/vasistas-core/src/lib.rs:92`), et le core est hors périmètre. Une surface plein écran 1600×600 en XRGB8888 pèse `1600*600*4 = 3 840 000` octets ; les deux tampons ping-pong pèsent `2 * 3 840 000 = 7 680 000` octets, soit `7 680 000 < 8 388 608` (8 MiB). Une seconde surface (ou un troisième tampon) ne tient pas. Toutes les fenêtres sont donc dessinées **dans le processus**, dans l'unique surface de bureau ; aucun surface supplémentaire n'est créée.

**Conception livrée.**
- **`desktop.rs`** (nouveau) porte l'état des fenêtres (`Win` : origine, taille, titre, `WinKind::Terminal | Demo(label)`, `minimized`, `maximized`, rect de restauration), l'ordre Z (l'ordre du `Vec`, le dernier au-dessus), le focus, et le glisser/redimensionner. `main.rs` reste la boucle d'événements.
- **Fenêtres en processus** : le rectangle de contenu d'une fenêtre est `content_rect(frame, metrics(THEME))` pour Serenity ; pour CDE il est calculé directement depuis `cde::BORDER` / `cde::TITLE_H` (le contenu commence sous la barre de titre, sans la ligne supplémentaire de Serenity). La fenêtre terminal ouvre `CONTENT_W×CONTENT_H = 640×400` + décorations ; les démos ouvrent `360×240` de contenu. Origine en cascade `48 + 24*n`, bornée à l'écran moins la hauteur du panneau (`y + h <= screen_h - panel_h`).
- **Répartition des thèmes** : `ThemeKind { Serenity, Cde }` + `const THEME`, commutateur de compilation conservé ; le trait `Theme` restant non object-safe, chaque primitive est dispatchée par `match`. CDE est la valeur par défaut.
- **Rendu** (`paint_frame`) : `paint_desktop` sur tout l'écran (CDE : pavage `CobbleRound` ; Serenity : `#505050` plat) ; icônes de bureau CDE ; fenêtres de bas en haut, `paint_window_frame` puis contenu (grille terminal via `renderer::render_screen` à l'origine du contenu, ou remplissage du fond pour les démos) ; enfin panneau avant CDE (`draw_front_panel`) ou barre des tâches Serenity (22 px, `palette.button` + 1 px `palette.threed_highlight` en haut). Aucun curseur n'est dessiné : Vasistas peint lui-même le `left_ptr` X11.
- **Renderer** : `renderer.rs` ne prend plus un `Buffer` mais n'importe quel `serenity::Target` clippé (`Canvas`), donc une grille peut être encastrée n'importe où sans déborder de son cadre ; même modèle de glyphes 8×16 et curseur en vidéo inverse.
- **Entrée** : clic gauche sur le panneau d'abord (`front_panel_icon_at` → ouverture/focus de la fenêtre correspondante ; Serenity : aucun bouton) ; puis la fenêtre la plus haute sous le pointeur, qui est levée et focalisée ; boutons système (fermer / minimiser / maximiser), barre de titre (glisser), zone de contenu (focus), poignée 12×12 en bas à droite (redimensionner, minimum 320×200 de contenu, et jamais sous la grille 640×400 pour le terminal). Icône de bureau CDE → ouverture de la démo. Ailleurs → focus effacé. `TEXT` n'est traité que si la fenêtre terminal existe et a le focus ; les enregistrements `FOCUS_*` ne servent qu'à autoriser le clignotement du curseur.
- **Fermer** un cadre ne termine plus le processus : la fenêtre disparaît (la grille du terminal est conservée) ; seul `Event::CloseRequest` appelle `client.close()` et `exit(0)`.
- **Dommages** : changement structurel (ouverture/fermeture/lève/déplacement/redimensionnement/maximiser/focus/clic panneau) → repeint du tampon complet puis commit de l'union en ≤ 2 rectangles (ancien et nouveau rect, élargis de l'ombre de 4 px), ou `full = true` quand le panneau/fond doit changer (fenêtre minimisée/restaurée, nouvelle fenêtre). Texte → `full = true` : `process_bytes` peut défiler ou effacer n'importe quelle cellule et ne renvoie pas de diff par cellule ; le tampon arrière contient déjà une image complète. Clignotement → un unique rect de cellule translaté. Aucun changement → aucun commit. Un glisser ne fait jamais de commit plein écran par mouvement.
- **Démarrage** : `client.output()` obligatoire, surface à la taille de la sortie, exactement deux tampons, `set_geometry(surface, 0, 0, out_w, out_h)` et acquittement du serial ; ouverture de `Files`, `Mail` puis `Terminal` (focus sur le terminal), peinture des deux tampons, premier commit plein.

**Écarts Serenity (documentés, non comblés).** Pas de panneau avant ni d'icônes de bureau ; la barre des tâches est un simple aplat sans bouton ; minimiser n'a aucun chemin de restauration (l'icône de panneau n'existe pas) ; seuls les trois boutons de titre, le glisser et le redimensionner fonctionnent.

**Preuves** (compilation/tests hôte, **aucun run QEMU**) :

```text
cargo check -p lucarne                                  → exit 0, 0 warning (THEME = Cde)
# commutateur basculé sur ThemeKind::Serenity puis remis à Cde :
cargo check -p lucarne                                  → exit 0, 0 warning (THEME = Serenity)
cargo test -p lucarne-theme                             → 12 passed, 0 failed
cargo check -p lucarne -p vasistas -p lucarne-theme -p vasistas-client → exit 0
cargo fmt -p lucarne && cargo fmt --check -p lucarne    → exit 0
```

**Non vérifié.** Aucun run QEMU/KVM : pixels réels du fond, des cadres et du panneau CDE, sensation du glisser/redimensionner, clics sur le panneau et les icônes, comportement réel du focus, et consommation mémoire effective au runtime (seul le calcul du quota, 7 680 000 < 8 388 608, est vérifié).

## 9.28 Lucarne : diagnostic de démarrage et repli de taille (2026-11-29)

**Constat.** Sur écran réel, seuls les deux rectangles `vasistas-demo` et un curseur mobile apparaissaient : soit `lucarne` n'était pas lancé, soit il mourait avant son premier commit, et rien sur la console ne permettait de distinguer les deux. Les silos de démonstration venant d'être retirés de `workspace/assets/boot/silo.toml`, ce diagnostic devient la seule trace disponible.

**Repli de taille.** Avant toute création de surface, `choose_scale` retient la plus grande réduction par pas de 1/8 (plein, 7/8 … 1/2) dont un tampon XRGB tient dans un budget local `MAX_BUFFER_BYTES = 4 * 1024 * 1024`, sans descendre sous 640×360 ni dépasser `MAX_SURFACE_DIM = 4096`, en conservant le rapport d'aspect. Pour **1280×720** (QEMU actuel), le pas plein est déjà retenu : `1280*720*4 = 3 686 400 ≤ 4 194 304`, donc `n = 8` (aucune réduction). Pour **1920×1080**, `8/8` donne `8 294 400`, `7/8` (1680×945) donne `6 350 400`, `6/8` (1440×810) donne `4 665 600`, tous au-dessus du budget ; `5/8` (1200×675) donne `810 000*4 = 3 240 000 ≤ 4 194 304` et est donc choisi. Si `alloc_buffer` refuse encore une fois à cette taille, la surface est détruite (`destroy_surface`) et recréée une seule fois à la moitié de la sortie (si plus petite) ; au-delà, `[lucarne] no buffer at any size, giving up` et sortie 1.

**Journal de démarrage.** Chaque étape écrit une ligne ASCII sur `stderr` via `logf`, préfixée `[lucarne] `, taille comprise : `output 1280x720 stride 5120`, `surface 1280x720 (scale 8/8 of output 1280x720)`, `surface id <id> created`, `buffer <id> <octets> bytes` (deux fois), `total pixels 7372800 bytes (quota 8388608)`, puis après le premier commit accepté `desktop up`. Un échec nomme l'appel puis la suite : `create_surface failed, no surface, giving up` ; `alloc_buffer failed at WxH, retrying at half output`, suivi de `surface id <id> recreated at WxH` et, si besoin, `no buffer at any size, giving up` ; `set_geometry failed, first commit will retry` ; `first commit rejected` puis, après une unique réémission du même commit plein avec le même serial, `commit refused twice, giving up`.

**Preuves** (compilation/tests hôte, **aucun run QEMU**) :

```text
cargo check -p lucarne                                  → exit 0, 0 warning (THEME = Cde)
cargo fmt -p lucarne && cargo fmt --check -p lucarne    → exit 0
cargo test -p lucarne-theme                             → 12 passed, 0 failed
cargo check -p lucarne -p vasistas -p lucarne-theme -p vasistas-client → exit 0
```

**Non vérifié.** Aucun run QEMU/KVM : la valeur réelle des huit lignes de journal sur la console série, l'effet du repli de taille sur le rendu (une surface réduite n'est pas agrandie par le serveur), et la cause effective d'un refus `alloc_buffer`/`commit` par le serveur (quota de session ou budget global issu de `/proc/meminfo`).

## 9.29 Vasistas client : course `OUTPUT_INFO` / `WELCOME` (2026-11-29)

**Constat.** Le journal série montrait `[lucarne] no output` puis une sortie immédiate. Le serveur envoie `WELCOME`, puis, pour chaque `HELLO` accepté, un `OUTPUT_INFO` (`workspace/components/vasistas/src/main.rs`, bloc `new_peer`). Mais `Client::connect` rendait la main dès le `WELCOME` décodé : un client qui appelait `output()` juste après `connect` courait contre le datagramme `OUTPUT_INFO` et lisait `None`. Ce n'était pas un bug de `lucarne` seul, mais une course dans l'API du SDK.

**Correctif SDK (compatible ascendante).** `connect` continue de lire après `WELCOME`, dans la même échéance totale `timeout_ns`, jusqu'à ce que `client.output` soit renseigné ou qu'une fenêtre de grâce `OUTPUT_INFO_GRACE_NS = 20 ms` (prise en `min(deadline, now + 20 ms)` par itération) expire. Tout autre événement de la fenêtre est consommé comme avant : `recv` enregistre `output` et matérialise les mappings, donc rien n'est perdu. Un serveur qui n'annonce que `WELCOME` rend la main après 20 ms avec `output() == None`, comportement identique à avant. Coût : au pire 20 ms de plus sur `connect` ; impossible de bloquer, la boucle est bornée par la grâce, par `timeout_ns` et par `MATCH_TRIES = 64` (un réveil spurieux ne raccourcit pas la fenêtre).

**Côté `lucarne`.** `output()` n'est plus obligatoire au premier appel : si `None`, on appelle `recv(20 ms)` jusqu'à 100 fois (2 s au total), en journalisant une seule fois `[lucarne] waiting for output` ; un `CloseRequest` vu pendant l'attente ferme et sort en 0. Si l'attente expire : `[lucarne] no output after 2s, giving up` et sortie 1. Les autres événements consommés pendant l'attente gardent leurs effets (mappings, `output` enregistré), seul le variant est ignoré.

**Lignes série attendues.** `[lucarne] connected`, éventuellement `[lucarne] waiting for output`, puis `[lucarne] output 1280x720 stride 5120`, la suite de création de surface/tampons, et enfin `[lucarne] desktop up`. L'absence de `output ...` avant `desktop up` n'est plus possible dans la fenêtre nominale.

**Preuves** (compilation/tests hôte, **aucun run QEMU**) :

```text
cargo test -p vasistas-client                          → 23 passed, 0 failed (avant et après)
cargo check -p lucarne -p vasistas-client -p vasistas -p strate-console → exit 0
cargo check -p lucarne                                 → exit 0, 0 warning
cargo fmt -p vasistas-client -p lucarne && cargo fmt --check -p vasistas-client -p lucarne → exit 0
```

**Non vérifié.** Aucun run QEMU/KVM : la latence réelle du `connect` (les 20 ms de grâce ne sont pas mesurées sur matériel), l'ordre effectif des datagrammes `WELCOME`/`OUTPUT_INFO`, et le chemin `waiting for output` puis reprise (le cas nominal les rend invisibles).

## 9.30 Bureau plein écran et curseur (2026-11-29)

**Constat (journal série).** `vasistas: screen 1600x1200 bpp=32 stride=6400`, `framebuffer mapped (7680000 bytes)`, `global budget 1952645120 bytes`. À l'écran : le bureau CDE n'occupait qu'une petite zone, la console de démarrage restait visible tout autour et le pointeur disparaissait.

**Géométrie réelle.** 1600×1200, `stride = 6400` octets, donc une image fait `6400 * 1200 = 7 680 000` octets. La surface plein écran correspondante pèse `1600*1200*4 = 7 680 000` octets.

**Erreur de budget local (cause (a)).** `lucarne` choisissait sa surface avec `choose_scale` et un plafond local `MAX_BUFFER_BYTES = 4 * 1024 * 1024` (4 194 304), en réduisant par pas de 1/8 jusqu'à ce qu'un tampon tienne. À 1600×1200 : `8/8` (1600×1200) = 7 680 000 > 4 194 304 ; `7/8` (1400×1050) = 5 880 000 ; `6/8` (1200×900) = 4 320 000, encore au-dessus ; `5/8` (1000×750) = 3 000 000 ≤ 4 194 304, donc `5/8` était retenu — exactement la zone observée. Or ce plafond local est faux et inutile : le serveur accorde déjà par session `stride * height * 2` (deux images de sortie, `vasistas/src/main.rs`, `main_loop`, `set_pixel_quota(output_pixels * 2)`), soit 15 360 000 octets ici, donc une paire plein écran tient toujours. `choose_scale` et `MAX_BUFFER_BYTES` sont supprimés ; `surface_size(out_w, out_h)` retourne la sortie entière, bornée seulement par `MAX_SURFACE_DIM = 4096`. Le repli à la moitié de la sortie (destruction de surface + recréation, borne `MIN_W`/`MIN_H`), les deux commits de la première image et toutes les lignes de journal restent ; la ligne de surface lit désormais `[lucarne] surface 1600x1200 (full output 1600x1200)` (ou `(clamped to 4096x…)` au-delà de 4096).

**Trou du nettoyage (cause (b)).** `/dev/vasistas/clear` vide la surface noyau mais ne touche pas le plan de scanout : tout pixel hors d'un rectangle endommagé conserve l'image de la console de démarrage. `DisplayBackend::clear_screen` remplit donc **tout** le mapping avec `BACKGROUND_COLOR` (même discipline de bornes que `fill_screen_rect`), peint le curseur une première fois (`paint_cursor_now`), et envoie un unique `DMG2` plein écran qui inclut le rectangle du curseur. Appelé dans `main_loop` juste après `set_output_size`, avant la boucle : la trame 0 est déjà propre (fond plein écran + flèche au centre).

**Règle de damage du curseur (cause (c)).** `composite` repeint le curseur dans le framebuffer à chaque appel (`paint_cursor_now`) mais ne déclarait son rectangle que si un rectangle composé le recouvrait (`cursor_hit`). Un composite qui ne touche pas le curseur laissait donc ses pixels repeints hors de tout `DMG2`, et le pointeur disparaissait. Désormais, dès que `cursor_was_drawn`, le rectangle du curseur est **toujours** inclus dans le jeu de damage. `move_cursor` (restauration de l'ancien rectangle + damage ancien/nouveau) était déjà correct et est inchangé ; `paint_cursor_now` n'est jamais appelé alors que `cursor_saved` est déjà vrai (chaque appel est précédé d'un `restore_cursor` dans `composite`, `move_cursor` et `set_cursor_shape`).

**Preuves** (compilation/tests hôte, **aucun run QEMU de mon côté** ; le run série a été fait par l'utilisateur) :

```text
cargo clean -p lucarne && cargo check -p lucarne            → exit 0, 0 warning
cargo fmt --check -p lucarne                               → exit 0
cargo check -p vasistas                                    → exit 0, 0 warning
cargo fmt --check -p vasistas                              → exit 0
cargo test -p lucarne-theme                                → 12 passed, 0 failed
cargo check -p lucarne -p vasistas -p vasistas-client -p strate-console → exit 0
```

**Première trame attendue.** Fond plein écran sur 1600×1200, panneau CDE en bas, trois fenêtres (Files, Mail, Terminal) et la flèche au centre de l'écran.

**Non vérifié.** Aucun run QEMU/KVM : le rendu réel de la première trame, la disparition effective de la console de démarrage autour du bureau, la persistance du pointeur entre deux composites, et le chemin de repli à la moitié de la sortie (non déclenché par la preuve hôte).

## 9.31 Console noyau passive quand un serveur d'affichage possède l'écran (2026-11-29)

**Constat (journal série + observation utilisateur).** Avec `vasistas` propriétaire de l'écran (K5, `/dev/vasistas/0.0` ouvert en écriture) et le bureau CDE Lucarne affiché plein écran : (1) la moindre frappe fait réapparaître le fond noir de la console Chevron par-dessus le bureau ; (2) le pointeur qui se déplace est celui de la console noyau (et il disparaît), le pointeur utilisateur ne s'affiche jamais et les frappes n'atteignent pas le bureau.

**Quatre chemins inconditionnels.** Le schéma console (`vfs/console_scheme.rs`) et les macros `vga::*` consultaient déjà `vasistas_state::kernel_fb_allowed()`, mais quatre tâches noyau s'en passaient :

- `shell/output.rs` : `shell_print!`, `shell_println!` et `clear_screen()` verrouillaient `VGA_WRITER` dès que `arch::vga::is_available()`, donc écrasaient le bureau au moindre `shell_println!` (écho de frappe, exécution de commande) ;
- `shell/mod.rs`, `shell_main` : la boucle faisait clignoter le curseur texte et appelait toujours `arch::keyboard::read_char()`. Ce buffer est la source même que `inputd` sert via `/dev/input/kbd` : le shell volait les frappes au bureau ;
- `shell/mouse.rs`, `mouse_task_main` : la boucle vidait la file souris noyau et poussait des commandes `vga_input`, donc la console dessinait son propre pointeur — second propriétaire du curseur ;
- `arch/x86_64/vgabuf.rs`, `console_task_main` : le rendu console/panneau/bandeau était exécuté sans condition.

**Correctif : dormant, pas mort.** Un seul prédicat sert de porte, `crate::vasistas_state::kernel_fb_allowed()` (déjà `!vasistas_owned()`, sémantique inchangée). Chaque chemin le **re-vérifie à chaque itération** :

- `shell_print!` / `shell_println!` / `clear_screen()` : le chemin série reste inconditionnel (debug/secours), seul le verrou `VGA_WRITER` est conditionné, en conservant `is_available()` ;
- `shell_main` : si `!kernel_fb_allowed()`, le curseur ne clignote plus, `read_char()` n'est plus appelé, `input_buf`/`input_len` sont conservés tels quels (ligne à moitié tapée intacte), puis `process::yield_task()` et `continue` ; la tâche ne rend pas la main et ne bloque sur aucun verrou ;
- `mouse_task_main` : même porte en tête de boucle, ni lecture de la file souris ni poussée `vga_input`, `sleep_current_task_ticks(1)` et `continue` (pas de boucle à 100 %) ;
- `console_task_main` : même porte, aucun rendu (ni effacement, ni panneau, ni bandeau, ni curseur), `sleep_current_task_ticks(1)` et `continue`.

Comme la condition est relue à chaque tour, les quatre tâches reprennent automatiquement dès que `vasistas` se termine et que le noyau récupère l'écran. Aucun changement de `kernel_fb_allowed()`/`vasistas_owned()`, du schéma console ni d'un chemin syscall.

**Limite restante.** Tant qu'un serveur d'affichage tourne, la console noyau est indisponible à l'écran (journal série seulement) ; `console-admin` reste le chemin de secours.

**Preuves** (compilation seule, **aucun run QEMU de mon côté** ; le journal série et l'observation viennent de l'utilisateur) :

```text
cargo check -p strat9-kernel --target x86_64-unknown-none   → exit 0, 0 warning (avant et après)
rustfmt --check --edition 2021 --config-path rustfmt.toml workspace/kernel/src/shell/output.rs → exit 0
rustfmt --check ... workspace/kernel/src/shell/mouse.rs           → exit 0
rustfmt --check ... workspace/kernel/src/arch/x86_64/vgabuf.rs    → exit 0
rustfmt --check ... --config skip_children=true workspace/kernel/src/shell/mod.rs → exit 0
```

`rustfmt --check` sur `shell/mod.rs` sans `skip_children` récurse vers `shell/commands/vm.rs`, déjà non formaté à HEAD (hors périmètre de ce correctif).

**Non vérifié.** Aucun run QEMU/KVM : la disparition effective du fond noir à la frappe, le fait que les frappes atteignent le bureau Lucarne, l'unicité du pointeur utilisateur, et la reprise à l'identique de la console noyau après sortie de `vasistas`.

## 9.32 Panneau thématisé : entrées de fenêtres et lanceur (2026-11-29)

**Constat.** Sous `THEME = Serenity`, `paint_serenity_taskbar` ne peignait qu'une bande de 22 px (`palette.button` + 1 px `threed_highlight` en haut) : aucune entrée de fenêtre, aucun lanceur, et une fenêtre minimisée (`minimize()` met `focus = None` et ne laisse aucun point d'entrée) ne pouvait plus jamais être restaurée.

**Politique déplacée dans le thème.** `lucarne-theme` expose désormais `PanelEntry { title, active, minimized }` et quatre méthodes de `Theme` (sans allocation, `no_std`) :

```rust
fn panel_height(&self) -> u32;
fn panel_launcher_rect(&self, screen: Rect) -> Option<Rect>;
fn panel_entry_rect(&self, screen: Rect, count: usize, index: usize) -> Option<Rect>;
fn paint_panel<T: Target>(&self, t: &mut T, screen: Rect, entries: &[PanelEntry<'_>]);
```

**Serenity.** `panel_height() = TASKBAR_H = 22`. Le panneau garde le rendu existant (bande `palette.button`, 1 px `threed_highlight` sur la ligne du haut). Lanceur de 68×18 px inset de 2 px à gauche, bevel relevé (`threed_highlight` en haut/gauche, `threed_shadow2` en bas/droite), libellé `Terminal` centré. Les entrées commencent après le lanceur + 4 px, chacune 160×18 px au maximum, écart de 2 px, bord droit à 2 px de l'écran ; une entrée qui ne tiendrait pas renvoie `None` (règle testée : sur 1600 px, les 5 entrées tiennent). Entrée inactive : bevel relevé (`paint_bevel`), titre noir tronqué à `(w - 8) / 8` glyphes ; entrée active : bevel enfoncé, intérieur `active_border1` et titre `active_title` (le contraste de la barre de titre) ; entrée minimisée : titre en `threed_shadow1`.

**CDE.** `panel_height() = cde::PANEL_H = 64`, `panel_launcher_rect()` et `panel_entry_rect()` renvoient `None`, `paint_panel()` appelle seulement `cde::draw_front_panel(t)`. Sortie pixel-identique à l'ancien `cde::draw_front_panel` ; le test d'icônes du panneau (`front_panel_icon_at`) reste le seul comportement de clic pour CDE.

**Lucarne.** `panel_h()` dispatche sur `theme.panel_height()`. `paint_frame` construit un tableau fixe de 5 `PanelEntry` dans l'ordre des `wins` (minimisées comprises, titre brut ; le thème tronque) et appelle le `paint_panel` du thème sélectionné. `pointer_press`, branche panneau : lanceur → `open(WinKind::Terminal, "Terminal")` (qui restaure/relève) ; puis, pour chaque fenêtre, l'entrée cliquée restaure si minimisée, minimise si déjà focalisée, sinon focalise et relève. Le damage inclut la bande du panneau (entrée active déplacée) et les rectangles de fenêtres affectés ; une restauration ou une minimisation déclenche un plein écran.

**Preuves** (compilation/tests hôte, **aucun run QEMU de mon côté**) :

```text
cargo test -p lucarne-theme                    → 15 passed, 0 failed (12 avant, 3 nouveaux)
cargo clean -p lucarne && cargo check -p lucarne → exit 0, 0 warning
cargo fmt --check -p lucarne -p lucarne-theme  → exit 0
cargo check -p vasistas -p vasistas-client -p strate-console → exit 0 (x3)
```

**Attendu avec `THEME = Serenity`.** Barre de 22 px en bas, bouton `Terminal` à gauche, un segment par fenêtre avec son titre, segment actif enfoncé et surligné, clic sur un segment = focaliser / minimiser / restaurer.

**Non vérifié.** Aucun run QEMU/KVM : le rendu réel des segments et du lanceur, la lisibilité des titres tronqués, et le clic effectif sur les entrées. Risque CDE limité : `paint_panel` CDE est un simple relais vers `draw_front_panel`, et les deux nouveaux rects y sont `None`.

## 9.33 SerenityOS : menubar, icône de titre, horloge et widgets (2026-11-29)

**Portage `ClassicStylePainter`.** `serenity.rs` expose maintenant les primitives restantes en fonctions libres, génériques sur `Target + ?Sized`, sans allocation et clippées :

- `paint_button` : sémantique `paint_button_new` (`ClassicStylePainter.cpp:123-192`), style `Normal` — base `button`/`hover_highlight`, highlight haut/gauche, ombres externe (`threed_shadow2`) et interne (`threed_shadow1`), variante enfoncée, contour 1 px `threed_shadow2` puis bevel inset de 2 px quand `focused` ;
- `paint_frame` avec `FrameStyle { RaisedBox, SunkenBox, RaisedContainer, SunkenContainer, RaisedPanel, SunkenPanel, Plain }` : deux bevels de 1 px, les conteneurs ajoutent le cadre interne de 2 px (`paint_frame`, même fichier, lignes 244-334) ;
- `paint_progressbar` horizontal : gradient `active_border1 -> active_border2`, trou rempli en `base`, texte centre trois fois comme l'original (ombre +1/+1, premier plan, troisième passe clippée au trou) ;
- `paint_check_box` : remplissage `base`/`window`, `SunkenContainer`, bitmap coche 9x9 de `s_checked_bitmap` reproduit en `[u16; 9]` ;
- `paint_radio_button` : les quatre arcs de 12x12 et le cercle coché sont recopiés pixel par pixel depuis `paint_radio_button` (aucune approximation) ;
- `paint_text_field` : boîte `Base` + `SunkenBox`, texte 8x16, caret 1 px à `cursor * 8` ;
- `paint_window_icon(WindowIcon::{Terminal,FileManager,Generic})` : décode les RGBA 16x16 via `put_rgba` (source-over, alpha respectée) ;
- `menubar_height() = 22` (`max(20, 16 + 6)`) et `paint_menubar` : bande `button` sous la barre de titre, libellés alignés à gauche avec 16 px de marge, couleur `base_text`.

`Palette` gagne `base_text` (`#000000` dans `Default.ini`, `cde::BLACK` pour CDE) ; `Theme` expose `menubar_height`, `paint_menubar`, `paint_window_icon` et `paint_panel(.., clock)`. CDE renvoie 0 / no-op et ignore l'horloge : son rendu est inchange.

**Geometrie.** La rangee de menu s'insere entre la barre de titre et le contenu : `frame_size` ajoute `menubar_height()` et `Win::content()` decale `y` de 22 px puis retranche cette hauteur. La grille terminal reste 80x25 ; seul le cadre grandit. `paint_window_frame` reserve desormais l'icone dans `titlebar_text_rect` (x + 3 + 16 + 2), conforme a `ClassicWindowTheme::titlebar_text_rect`.

**Fenetre galerie.** `WinKind::Widgets` (titre `Widgets`) est ouverte au demarrage. Son contenu, calcule depuis `content`, peint un `SunkenBox`, cinq boutons (normal, survole, enfonce, focalise, desactive), une barre a 40 %, une case cochee et une decochee, un radio selectionne et un non selectionne, et un champ texte `lucarne` avec caret. Aucune allocation.

**Horloge.** `desktop::paint_frame` recoit `clock: Option<&str>`. `main.rs` lit `call::clock_gettime(0, &mut ts)`, formate `HH:MM` dans un buffer pile `[u8; 5]`, ne recalcule qu'une fois par seconde et force un plein repaint quand le texte change ; en erreur, `None` et le panneau n'affiche rien. Serenity dessine l'horloge alignee a droite (`screen.right - 8 - 5*8`), couleur `base_text`.

**Provenance des assets.** `assets/serenity/icons/{terminal,file-manager,window}.rgba` : RGBA8888 16x16 (1024 octets) decodes des PNG `Base/res/icons/16x16/` de SerenityOS (`app-terminal.png`, `app-file-manager.png`, `window.png`), stockes bruts pour eviter tout decodeur PNG ; licence BSD-2-Clause, notice dans `THIRD_PARTY_LICENCES.txt`.

**Ecarts visuels restants.** Police bitmap 8x16 au lieu de la police de titre Serenity ; aucun menu deroulant ni interaction avec la barre de menu (libelles decoratifs) ; pas d'ombres de fenetre ; les boutons de la galerie n'ont pas de libelle ; l'icone de barre de titre n'est pas cliquable.

**Preuves** (compilation/tests hote, **aucun run QEMU de mon cote**) :

```text
cargo test -p lucarne-theme                     -> 23 passed, 0 failed (15 avant, 8 nouveaux)
cargo clean -p lucarne && cargo check -p lucarne -> exit 0, 0 warning
cargo fmt --check -p lucarne -p lucarne-theme   -> exit 0
cargo check -p vasistas -p vasistas-client -p strate-console -> exit 0
```

**Attendu avec `THEME = Serenity`.** Barre de titre avec l'icone 16x16 a gauche du titre, rangee `File Edit View Help` sous la barre, fenetre `Widgets` montrant les primitives, et horloge `HH:MM` a droite du panneau, rafraichie a la minute.

**Non verifie.** Aucun run QEMU/KVM : le rendu reel de la rangee de menu, des icones RGBA, de la galerie et de l'horloge, ainsi que le cout du plein repaint a chaque changement de minute.

## 9.34 P0-4 — coalescence de damage par ensemble disjoint borné (2026-11-29)

**Problème.** `DamageSet<N>` (`vasistas-backend/src/damage.rs`) fusionnait les rects de damage qui se chevauchent *ou qui sont adjacents par une arête*, et, une fois plein, fusionnait l'entrée dont l'union grandissait le moins, avec un repli possible en rectangle plein écran. Deux conséquences : un damage de 17 rects qui se touchent s'effondrait en une boîte englobante (pixels propres recopiés), et aucune garantie que l'ensemble reste exact. L'encodeur `dmg2.rs` et `vasistas` consomment pourtant une simple liste de rects.

**Port.** Nouveau `workspace/components/vasistas-backend/src/disjoint.rs` : `DisjointRects<const N: usize>`, porté de SerenityOS `Userland/Libraries/LibGfx/DisjointRectSet.h` (**BSD-2-Clause**, Copyright 2018-2020 Andreas Kling, 2022 Sam Atkins). Le header Serenity utilise un `Vector` tas ; ce port remplace le vecteur par un tableau fixe `[Rect; N]`, donc `no_std`, zéro allocation, zéro `unsafe`, aucun chemin de panique. `add` suit l'algorithme de Serenity (`shatter`) : on soustrait chaque rect stocké du rect entrant et on n'insère que les fragments découverts, jusqu'à 4 par recouvrement (bande haute, bande basse, bande gauche, bande droite), les fragments vides étant jetés. Les rects stockés restent deux à deux disjoints tant que la capacité suffit.

**Invariant.** *L'union des rectangles stockés couvre toujours tous les rectangles ajoutés*, pendant toute la vie de l'ensemble. Toute l'arithmétique de coordonnées passe par `i64` (surfaces en `i128`) avant d'être ramenée par clamp dans `Rect` (`i32` origine, `u32` taille) : `i32::MIN`/`u32::MAX` ne débordent ni ne paniquent.

**Règle de dégradation.** Quand `len() == N` et qu'un fragment doit être inséré, on ne jette rien et on ne bascule pas en plein écran : on fusionne les **deux rects stockés dont la boîte englobante croît le moins** (`rect_area(union) - area_i - area_j`), puis on ajoute le fragment dans le slot libéré. L'union reste un sur-ensemble (overdraw possible, les rects fusionnés peuvent même recouvrir un troisième) mais aucun pixel sale n'est perdu. `DamageSet<N>` (`damage.rs`) n'est plus qu'un wrapper : même nom public, même API (`empty`, `is_empty`, `len`, `iter`, `include`, `include_set`, `bounds`, `total_area`, `IntoIterator`), stockage interne `DisjointRects<N>`. Le repli plein écran de `DamageSet` est supprimé ; le plein écran ne reste possible que si l'appelant ajoute explicitement le rect de l'écran (comme `clear_screen`).

**Coût mesuré (raisonnement).** Un damage de 17 rects adjacents produit désormais 17 rects disjoints au lieu d'une boîte englobante : l'encodage `DMG2` fait `8 + 17*8 = 144` octets, contre une présentation de la surface entière (1200x800) auparavant. Pour `N = 32` (`MAX_RECTS`), un damage de 17 pièces n'atteint jamais le seuil de dégradation : aucune fusion, aucun overdraw. Chaque `add` coûte au pire `O(len * 4)` découpages (`len <= N`), sans allocation.

**Pire cas de comptage (estimation, pas une mesure runtime).** Écran 1200x800, curseur 16x16 qui se déplace + drag d'une fenêtre de 200 px : au plus 2 rects « ancien/nouveau curseur » + 2 rects « ancienne/nouvelle fenêtre », que les chevauchements peuvent fragmenter en quelques pièces. **Estimation : ≤ 8 à 12 rects disjoints**, très en dessous de la capacité 32 ; aucun plein écran.

**Preuves** (hôte, **aucun run QEMU** de mon côté) :

```text
cargo test -p vasistas-backend        → 53 passed, 0 failed (46 avant, +7 tests disjoint)
cargo check -p vasistas-backend       → exit 0 (1 warning `is_adjacent` désormais inutilisé)
rustfmt --check (disjoint.rs, damage.rs) → exit 0
cargo test -p vasistas-core -p vasistas-protocol → 26 + 62 passed, 0 failed (inchangés)
cargo check -p vasistas               → bloqué par une erreur préexistante hors périmètre :
                                        main.rs:922 `monotonic_ns` introuvable (modif. non commitée
                                        d'un autre worker), indépendante de ce port.
```

**Non vérifié.** Aucun run QEMU/KVM : le rendu réel et le coût de présentation par pièces. Le warning `is_adjacent` vient de `region.rs` (hors périmètre autorisé) : la fonction n'a plus d'appelant puisque `DamageSet` ne fusionne plus les rects adjacents.

## 9.35 P0-1/P0-2 — politique de faute par pair et arithmétique vérifiée (2026-11-29)

**P0-1 — fautes de protocole par pair.** `vasistas/src/main.rs` compte désormais les fautes *par slot* dans `PeerTransport` (`faults`, `window_faults`, `window_start_ns`), sans nouveau syscall ni changement de protocole. Une faute est : (a) une frame indécodable/sur-dimensionnée détectée par `frame_shape`, (b) une réponse `ERROR` de la core parmi `BAD_FLAGS`, `BAD_LENGTH`, `BAD_OBJECT`, `BAD_STATE`, `BAD_FORMAT`, `QUOTA` (`CoreError::Limit` inclus) et `UNSUPPORTED` ; `NO_CREDIT` (flux normal) et `INTERNAL` (bug serveur) ne comptent pas. Chaque message reçu est un « turn » : `begin_turn` remet le drapeau à zéro, `send` le lève sur une `ERROR` comptable, `end_turn` met à jour les compteurs. Un message propre remet `faults` à zéro (fautes *consécutives*) ; la fenêtre `window_faults` expire après 1 s via `call::clock_gettime(0, …)` (`monotonic_ns`, 0 en cas d'échec, ce qui ne fait que durcir la politique). Au 8e défaut consécutif, ou au 4e défaut dans la seconde, le serveur logue `vasistas: peer fault limit, disconnecting` puis appelle `drop_peer(server, peers, &mut focused, slot, false)` : session fermée, surfaces et régions retirées comme une déconnexion normale.

**P0-2 — arithmétique au bord du message.** Audit dans `vasistas-core/src/core.rs` ; chaque site porte un `// CHECKED:`. Déjà corrects : `rect_in_bounds` (sommes `i64`), `clip_rect` (sommes `i64` puis clamp), `surface_at` (soustractions gardées par `>=`), `push_screen_dirty`, `set_configure` (`check_dimensions` + `checked_add` du serial), `commit` (`check_extent` + `rect_in_bounds` + compte borné), et les remboursements `used_bytes` (`checked_sub`). Corrigés : `set_geometry` rejette désormais une origine telle que `x + width` (ou `y + height`) sort de l'intervalle `i32` en `i64`, au lieu de clamper silencieusement ; le budget global d'`allocate_buffer` passe de `saturating_add` à `checked_add` (débordement ⇒ `Quota`, plus d'acceptation saturée). Le calcul `stride * height` reste en `u64` + `usize::try_from`.

**Tests hôte ajoutés** (`core.rs`) : `hostile_damage_rects_are_rejected_without_panicking` (`x = i32::MIN`, `w = u32::MAX`, `y + h` hors `i32`, `set_geometry(i32::MAX, 4096)`) et `quota_accounting_rejects_overflow_instead_of_saturating` (`used = usize::MAX/2` et `usize::MAX - 1`). Chacun retourne une erreur, sans panique.

**Preuves** (hôte, aucun run QEMU) :

```text
cargo test -p vasistas-core        -> 64 passed, 0 failed (62 avant, +2)
cargo check -p vasistas -p vasistas-core -> exit 0, 0 warning
cargo fmt --check -p vasistas-core -p vasistas -> exit 0
cargo test -p vasistas-protocol -p vasistas-client -> 23 + 26 passed, inchangés
```

**Non vérifié.** Aucun run QEMU/KVM : la déconnexion effective d'un client hostile et le rendu.

## 9.36 P0-3 — hotspot du curseur logiciel (2026-11-29)

**Modèle.** `vasistas/src/main.rs` reçoit `CURSOR_HOTSPOTS: [(i32, i32); 3]` = `[(1,1), (7,1), (6,0)]`, le point de clic de chaque table `CURSOR_SHAPES` (pointe de la flèche AIX `left_ptr` à `(1,1)` car la glyphe a une marge d'un pixel ; barre du caret en colonne 7, première ligne peinte 1 ; bout du doigt de la main rangée 0/1, colonne 6). La position logique du pointeur reste `(cursor_x, cursor_y)` — donc `handle_input` et les `pointer` transmis aux clients ne changent pas. Le rendu passe par `fn cursor_origin(&self) -> (u32, u32)` : `cursor_x - hotspot_x`, `cursor_y - hotspot_y` calculés en `i32` (pas de underflow au bord haut/gauche), `max(0)`, puis clamp à `0..=width-1` / `0..=height-1` avant le cast `u32`.

**Rectangle unique.** `cursor_rect()` ne prend plus de coordonnées : il dérive l'origine de `cursor_origin()` et renvoie l'intersection de `[origin, origin+16)` avec l'écran. `save_cursor`, `restore_cursor`, `paint_cursor` et les `DMG2` (`move_cursor`, `clear_screen`, `composite`, `set_cursor_shape`) consomment tous ce même `Rect` : les pixels peints, la sauvegarde sous le curseur et le rect endommagé coïncident par construction.

**Invariants** (commentés aux fonctions) : (a) `cursor_rect` = partie visible exacte de la forme ; (b) `save_cursor` sauvegarde exactement ce rect ; (c) `restore_cursor` restaure exactement ce rect et seulement si `cursor_saved` ; (d) `paint_cursor` n'écrit que ce rect, avec `debug_assert_eq!(self.cursor_rect(), Some(rect))` (coût nul en release).

**Exemples calculés** (forme 0, hotspot `(1,1)`, écran 1600×1200) :

| position logique | origine | rect visible |
|---|---|---|
| `(0, 0)` | `(0, 0)` | `(0, 0, 16, 16)` |
| `(1599, 1199)` | `(1598, 1198)` | `(1598, 1198, 2, 2)` |
| `(552, 856)` | `(551, 855)` | `(551, 855, 16, 16)` |

**Preuves** (hôte, aucun run QEMU) :

```text
cargo check -p vasistas              -> exit 0, 0 warning
cargo fmt --check -p vasistas        -> exit 0
cargo check -p vasistas-backend -p vasistas-core -> exit 0
cargo test  -p vasistas-backend -p vasistas-core -> 53 + 64 passed, inchangés
```

**Vérification par inspection uniquement.** `vasistas` est un binaire `no_std` sans harnais de test hôte ; l'arithmétique du hotspot n'est donc pas couverte par un test automatique (pas de fonction pure exportée dans `vasistas-backend`). À l'écran, on doit observer que la pointe de la flèche est désormais exactement sous la position rapportée (`vasistas: motion #N (x,y)`, `cursor rect ...`) au centre et dans l'intérieur de l'écran, et qu'aucune ligne/colonne parasite ne subsiste après un déplacement aux bords : le save-under et le rect de damage valent le rect visible clippé. Au bord haut/gauche extrême, la forme est décalée d'au plus un pixel vers l'intérieur (l'origine est saturée à 0), la pointe restant à `(1,1)` pour la forme 0.

**Non vérifié.** Aucun run QEMU/KVM : rendu réel de la pointe sous le pointeur et absence de résidu aux bords.

## 9.37 P1-7 — capture implicite du pointeur côté serveur (2026-11-29)

**Problème.** `handle_input` ne transmettait `INPUT_EVENT_POINTER_MOTION` que si `core().surface_at(x, y)` trouvait une surface **sous le pointeur**. Dès qu'un glissement sortait de la fenêtre (ou de la surface), le client ne recevait plus rien : le déplacement de fenêtre s'arrêtait et le glissement de barre de titre de Lucarne gelait au premier pixel hors surface. SerenityOS résout cela par un *grab* explicite dans le protocole ; nous prenons l'équivalent minimal **entièrement côté serveur** : aucun opcode, aucune modification de `vasistas-core`, aucun changement client.

**État ajouté.** `main_loop` tient `let mut capture: Option<(SessionId, SurfaceId)> = None;` à côté de `focused`, avec la même forme de tuple et la même règle d'invalidation. Il est passé à `handle_input(..., &mut capture, ...)` et à `drop_peer(..., &mut capture, ...)`.

**Machine à états exacte.**

| Événement | Condition | Effet |
| --- | --- | --- |
| `POINTER_BUTTON` primaire (`code == 0`), appui (`value != 0`) | `surface_at(x, y) == Some(target)` | après le mouvement synthétique, le changement de focus et l'envoi du record, `capture = Some(target)` |
| `POINTER_BUTTON` primaire, relâchement (`value == 0`) | `capture.take() == Some((s, f))` | le record de relâchement part **à la surface capturée** (`send_input`), même si le pointeur est sur une autre surface ou sur le bureau ; retour immédiat, pas de synthèse ni de changement de focus |
| `POINTER_BUTTON` primaire, relâchement | `capture == None` | chemin inchangé |
| `POINTER_BUTTON` non primaire (`code != 0`) | — | inchangé, aucun effet sur `capture` |
| `POINTER_MOTION` | `capture == Some((s, f))` et `core().surface(s, f)` = `Ok` avec `!hidden && !destroyed` | le pointeur se déplace, puis le mouvement part **à la surface capturée**, en coordonnées locales à la surface, `INPUT_FLAG_ABSOLUTE` conservé ; l'encodage `value`/`code` reste identique |
| `POINTER_MOTION` | capture absente ou cible morte/invalide | capture vidée si présente, puis `surface_at` normal |
| `KEY` / `TEXT` / `POINTER_AXIS` | — | totalement inchangés (focus, surface sous le pointeur) |

**Règle de saturation.** Pour une cible capturée d'origine `(ox, oy)` et de taille `(w, h)` :

```text
local_x = clamp(x - ox, 0, w - 1)
local_y = clamp(y - oy, 0, h - 1)
```

Le calcul se fait en `i64` pour que `x - ox` ne déborde jamais avant le clamp. Conséquence assumée : la position **sature au bord** de la surface ; un glissement de 300 px hors de la fenêtre rapporte toujours le dernier pixel du bord, jamais une coordonnée négative ou supérieure à la surface. Un client ne peut donc pas distinguer « 1 px dehors » de « 300 px dehors » : c'est la limitation documentée du grab implicite (SerenityOS transmet, lui, la position écran). Les valeurs restent bornées, donc aucun dépassement d'index côté client.

**Points d'invalidation.** Une cible `(session, surface)` obsolète ne doit jamais paniquer ; `send_input` revalide `core().surface(session, surface)` avant tout envoi, et la capture est vidée :

1. `drop_peer` (et le chemin *hangup* direct) : `forget_focus(&mut capture, peer_session)`, car la surface appartient à ce pair ;
2. `MINIMIZE` : la vérification périodique de la surface focalisée est doublée d'une vérification de la capture (`!hidden && !destroyed`), exécutée une fois par tour **après** le traitement des messages des pairs ;
3. `DESTROY` ou toute erreur de core qui libère la surface : détectée par la même revalidation périodique (le serveur n'expose pas `CoreError` dans sa boucle : les erreurs partent dans les réponses `ERROR` du transport), et par la revalidation par événement dans la branche `MOTION` ;
4. perte du port d'entrée (`Poll::Error`) : `capture = None`, puisqu'aucun relâchement ne peut plus arriver. Un `INPUT_RESET` (`Poll::Reset`) conserve la capture : le bouton peut être encore physiquement enfoncé.

**Séquence de records reçue par un client.** Appui dans la fenêtre, mouvement de 300 px hors surface, relâchement dehors :

```text
(1) FOCUS_LOST   sur l'ancienne surface focalisée, si elle différait
(2) FOCUS_GAINED sur la surface pressée
(3) MOTION absolu  (position d'appui, local)   <- synthétisé avant le bouton
(4) BUTTON code=0 value=1                       <- appui
(5..) MOTION absolu, x/y saturés au bord         <- un record par mouvement,
                                                   y compris hors de la surface
(n) BUTTON code=0 value=0                        <- relâchement, toujours à la
                                                   surface capturée
```

Si la surface est détruite pendant le glissement : la capture est vidée au tour suivant (revalidation), le relâchement qui arrive ensuite suit le chemin normal (`surface_at`) et peut donc aller à une autre surface ou à personne ; le client détruit, lui, ne reçoit plus rien. Aucune panique : la cible n'est utilisée qu'après `core().surface(...) == Ok`.

**Preuves** (hôte, aucun run QEMU) :

```text
cargo check -p vasistas                         -> exit 0, 0 warning
cargo fmt --check -p vasistas                   -> exit 0
cargo check -p vasistas-core -p vasistas-client -p lucarne -> exit 0
cargo test  -p vasistas-core -p vasistas-client -> 64 + 23 passed, inchangés
```

`vasistas` reste un binaire `no_std` sans harnais de test hôte : la machine à états ci-dessus est vérifiée par lecture, pas par test automatique.

**Non vérifié.** Aucun boot : le ressenti du glissement (fenêtre déplacée par la barre de titre de Lucarne qui suit le pointeur hors de sa surface), la traversée d'une frontière de fenêtre (la capture reste au premier propriétaire, y compris au-dessus d'une autre fenêtre), et l'absence de résidu de curseur après un glissement aux bords. À observer au clavier/souris réel une fois QEMU disponible.

## 9.38 P1-5 / P1-6 / P2 : conception avant code (2026-11-29)

Statut : **conception seulement, aucun code, aucune mesure.** Cette section existe pour
que les éléments non triviaux du plan d'import SerenityOS ne soient pas implémentés « à
l'aveugle » : chacun ci-dessous touche soit le noyau, soit le format de fil, et **aucun ne
peut être validé sans un boot** (le serveur est un binaire `no_std` sans harnais d'exécution).

### P1-5 — double buffer + page flip

**Modèle SerenityOS** (`WindowServer/Compositor.cpp:882` `flip_buffers`, `ScreenBackend.h:22`) :
deux buffers par écran, `set_head_buffer(index)` si le device l'expose, `m_buffers_are_flipped`,
front/back échangés après composition ; le curseur vit dans le back buffer.

**Chez nous, l'obstacle réel** : il n'y a pas de second buffer côté noyau. La framebuffer
mappée par `vasistas` est la surface scannée par VirtIO (`HeapScreen` → `update_plane` →
`present_scanout_rect`). Ajouter un flip exige :

1. noyau : deux ressources VirtIO (ou une ressource à deux offsets), un équivalent de
   `set_head_buffer` dans `hardware/virtio/gpu.rs`, et un `update_plane` qui n'écrit plus
   dans la surface scannée ;
2. protocole : rien à changer (le serveur reste seul écrivain), mais `mmap_frames` doit exposer
   le buffer arrière courant et le serveur doit demander le flip **après** le dernier `DMG2` ;
3. coût mémoire : +1 frame plein écran côté noyau (7,68 Mo à 1600×1200) — à imputer au budget
   noyau, pas au quota client.

**Décision** : à faire dans un jalon noyau dédié, avec un test `test_gui_display` étendu
(vérifier que deux `DMG2` successifs ne laissent pas de tearing au scanout). **Ne pas** tenter
une version « soft » (double buffer userspace) : elle coûte 7,7 Mo dans le serveur et ne
supprime pas le tearing, qui vient du scanout.

### P1-6 — buffer dédié au curseur (au lieu du save-under)

Le curseur est aujourd'hui sauvegardé/restauré dans une zone de 16×16 de la framebuffer
scannée (`cursor_save`). Les invariants ont été resserrés (§9.36) mais le principe reste
fragile : toute écriture concurrente dans ce rectangle invalide le save-under.

Deux options, à trancher avec P1-5 :
- **A (recommandé, si P1-5 fait)** : le curseur est peint dans le **back buffer** juste avant
  le flip, plus jamais dans la surface scannée → plus de save-under du tout ;
- **B (sans P1-5)** : allouer un buffer temporaire plein écran dans le serveur, composer
  dedans, et n'envoyer au scanout que les rects de damage ; le curseur est ajouté à la fin.
  Coût : +7,68 Mo côté serveur ; gain : le save-under disparaît, les races de composition
  aussi.

**Décision** : A si P1-5 est planifié, sinon B avec le budget mémoire validé d'abord. Dans les
deux cas, supprimer `cursor_save`, `save_cursor` et `restore_cursor` (un seul chemin de peinture).

### P2 — éléments à ne pas improviser

| item | faisabilité ici | prérequis |
| --- | --- | --- |
| **P2-8 alpha par pixel** (BGRA) | code faisable (core : flag de format ; composite : source-over ; thème : coins arrondis + ombre) | validation visuelle impossible sans boot ; ajouter un test hôte de blending dans `vasistas-backend` (déjà la brique `put_rgba`) |
| **P2-9 DPI / scale factor** | **non** : multiplication de tous les rects et des glyphes, protocole à étendre (scale dans `OUTPUT_INFO`/`CONFIGURE`) | jalon dédié, sinon régression généralisée des coordonnées |
| **P2-10 wallpaper modes** | oui, trivial (tile/center/stretch/fill sur une image du thème) | aucune |
| **P2-11 window switcher** | oui, overlay dans Lucarne (Alt+Tab), pas dans le serveur | routage clavier Alt+Tab vers Lucarne (aujourd'hui le clavier va à la surface focalisée, donc à Lucarne : faisable) |
| **P2-12 thème runtime** | **non en l'état** : le modèle SerenityOS parse un buffer client (`set_system_theme_override`) ; chez nous un thème est une table compilée | si un jour : parseur borné + validation + quota, jamais de lecture non bornée |

**Vérification** : aucune pour cette section (conception). Les preuves attendues par item sont
listées dans le tableau ; elles conditionnent le passage au code.

## 9.39 P2-10 — modes de fond d'écran SerenityOS (2026-11-29)

Statut : **implémenté, aucun run QEMU.** Le mode est une primitive de thème
(`lucarne-theme::serenity`) et un choix de construction dans Lucarne ; le
serveur (`vasistas`) reste inchangé.

### Modèle

`WindowServer/Compositor.cpp` définit `WallpaperMode { Tile, Center, Stretch,
Fill }`. Porté tel quel :

- `WallpaperMode` (`Tile` par défaut), `Image { width, height, data: &'static [u8] }`
  en RGBA8888, lignes de haut en bas, `width*height*4` octets.
- `paint_wallpaper(t, rect, image, mode)` peint avec `put_rgba` (source-over) :
  l'alpha éventuel de l'image se compose sur ce qui est déjà là. Tout est
  borné à `rect` **et** à la cible.

Règle d'échantillonnage exacte, pour une destination `d` dans `rect` et une
origine `o` (coin haut-gauche de l'image peinte) :

| mode | règle |
| --- | --- |
| **Tile** | `src = ((d - rect.origin) mod (img.w, img.h))`, origine au coin haut-gauche du rect ; la dernière tuile partielle est rognée. |
| **Center** | une seule image, `o = rect.origin + (rect.size - img.size)/2` (division entière) ; rognée si plus grande que le rect. |
| **Stretch** | `src = ((d - rect.origin) * img.size) / rect.size`, multiplication en `i64` avant division (nearest-neighbour). |
| **Fill** | facteur entier uniforme `s = max(rect.w/img.w, rect.h/img.h)` (au moins 1), image redimensionnée en `img.w*s x img.h*s` puis centrée et rognée ; approximation : les réductions non entières ne sont pas interpolées. |

### Intégration

`Theme::paint_desktop(t, rect, wallpaper: Option<(Image, WallpaperMode)>)` :

- `Serenity` : `Some(..)` → `paint_wallpaper` ; `None` → l'aplat `#505050`
  actuel.
- `Cde` : le paramètre est **ignoré**. Le fond CobbleRound
  (`cde::draw_backdrop`) fait partie de l'identité visuelle CDE, ce n'est pas
  un fond d'écran utilisateur ; l'aplat CDE reste donc exactement le même.

Asset : `assets/serenity/wallpaper/tile.rgba`, RGBA8888 8×4 (128 octets),
décodé de `Base/res/wallpapers/tile.png` de l'arbre SerenityOS, BSD-2-Clause.
Exposé par `serenity::SERENITY_TILE_WALLPAPER` (`include_bytes!`, aucune
dépendance ni allocation). Lucarne choisit la constante de compilation
`WALLPAPER_MODE` (comme `THEME`) et journalise `[lucarne] wallpaper tile 8x4`
au démarrage.

Rendu à 1600×1200 avec la tuile 8×4 :

| mode | rendu attendu |
| --- | --- |
| Tile | 200 × 300 tuiles jointives (motif 8×4 sombre répété), aucun trou. |
| Center | une seule image 8×4 au centre (796, 598) ; le reste garde le contenu précédent du tampon (pas d'aplat implicite). |
| Stretch | chaque pixel source devient un bloc 200×300 ; coins de l'image aux coins de l'écran. |
| Fill | `s = 300`, image 2400×1200 centrée, rognée de 400 px à gauche et à droite ; blocs 300×300, plein écran. |

### Preuves

```
cargo test -p lucarne-theme          # 23 avant, 28 après (5 tests wallpaper)
cargo clean -p lucarne && cargo check -p lucarne   # 0 warning
cargo fmt --check -p lucarne -p lucarne-theme      # exit 0
cargo check -p vasistas-client -p strate-console   # exit 0
```

Tests ajoutés (`serenity::tests`) : tuilage 32×16 avec couture en x=8 et y=4 ;
Center laisse la bordure intacte ; Stretch couvre tout un rect 16×8 et mappe
les quatre coins ; Fill couvre un rect 32×8 et le centre tombe sur le centre
de l'image ; un `Image` tronqué (`data.len() < w*h*4`) ne peint rien et ne
panique pas.

**Aucun run QEMU** : la preuve est hôte (`cargo test`), le rendu écran réel
n'est pas vérifié ici.

## 9.40 P2-11 — sélecteur de fenêtres Lucarne (2026-11-29)

Statut : **implémenté, aucun run QEMU.** Le déclencheur est un clic, pas
`Alt+Tab` : voir ci-dessous. La peinture est une primitive de thème ; l'état et
la politique d'activation restent dans `lucarne::desktop`.

### Pourquoi un clic, pas `Alt+Tab`

`INPUT_EVENT_KEY` ne transporte **aucun état de modificateur** : `code` est un
scancode PS/2, `value` l'état pressé/relâché, et `flags = 0` toujours. Un corde
`Alt+Tab` devrait donc être reconstruite en suivant les touches Alt à la main,
ce qui est fragile : dépend de la disposition clavier (scancode ≠ touche
logique), de l'ordre exact des événements, et du protocole (aucun champ pour
dire qu'Alt est tenu). Un simple clic sur le panneau fournit la même fonction
sans rien supposer du clavier.

### Modèle d'interaction

- **Ouvrir** : clic primaire sur la **zone vide** du panneau (thème Serenity :
  ni le lanceur « Terminal », ni une entrée de fenêtre ; thème CDE : ni une
  icône du panneau avant, les icônes gardant la priorité). L'overlay s'ouvre et
  sélectionne la fenêtre qui a le focus.
- **Activer** : clic sur une ligne de l'overlay → `focus_and_raise` de la
  fenêtre correspondante, `minimized` remis à `false`, overlay fermé, damage
  plein écran.
- **Fermer sans agir** : tout clic hors du rectangle de l'overlay ferme
  l'overlay (damage plein écran). Un clic sur le panneau étant hors de la boîte
  centrée, recliquer sur le panneau revient donc à un basculement.
- Un clic dans la marge intérieure (hors ligne) laisse l'overlay ouvert.

### Géométrie

`overlay_rect()` : largeur `360 px` (bornée à l'écran), hauteur
`overlay_row_height() * n + 12` avec `n = min(wins.len(), 8)`, centrée sur
l'écran et rognée aux dimensions de l'écran. Les lignes commencent à
`rect.y + 6`, hauteur 22 px, largeur `rect.w - 12`, texte à `x + 8`, marqueur
gauche de 2 px.

Les titres sont collectés **dans `paint_frame`** (ordre z, plus haut en
premier, max 8) : `paint_frame` tient déjà `&Desktop` et itère `wins`, alors
que l'état ne stocke que `Option<Overlay { selected: usize }>`, index dans
cette liste z (pas dans `wins`).

### Répartition thème / bureau

- `Theme` gagne deux méthodes : `overlay_row_height()` et
  `paint_overlay(t, rect, items, selected)` (`selected >= items.len()` = aucune
  sélection).
- **Serenity** (`serenity::paint_overlay`) : `paint_frame(RaisedBox)` sur un
  fond `palette.window`, bordure intérieure 1 px (`threed_shadow1`), une ligne
  `palette.base` par titre. La palette n'a pas de champ `selection` ; la couleur
  la plus proche est `active_border1` (fond de barre de titre active, contrasté
  sur `window` et `base`) : elle sert à la fois au marqueur gauche de 2 px et au
  fond de la ligne sélectionnée, dont le texte passe en `active_title` (blanc).
- **Cde** (`cde::paint_overlay`) : les primitives `fill`/`bevel_up` sont
  privées et ne rognent pas à un sous-rect ; la boîte est donc reconstruite avec
  les mêmes couleurs CDE (`BASE`/`LIGHT`/`DARK`, bevel 1 px, bordure intérieure)
  via un `overlay_fill` rogné. La ligne sélectionnée reprend les couleurs de
  barre de titre active (`TITLE_ACTIVE`, texte `WHITE`).

### Séquence concrète (1600×1200, 2 fenêtres, thème Serenity)

1. Clic sur le panneau vide → overlay `360 × 56` à `(620, 572)` : ligne 1 =
   fenêtre du dessus (focus), `y 578..600` ; ligne 2 = fenêtre du dessous,
   `y 600..622`.
2. La ligne sélectionnée est remplie en `#6e2209` avec texte blanc.
3. Clic sur la ligne 2 → cette fenêtre passe au premier plan, est déminimisée,
   l'overlay disparaît, l'écran est repeint en entier.

### Preuves

```
cargo test -p lucarne-theme          # 28 avant, 32 après (4 tests overlay)
cargo clean -p lucarne && cargo check -p lucarne   # 0 warning
cargo fmt --check -p lucarne -p lucarne-theme      # exit 0
cargo check -p vasistas-client -p strate-console   # exit 0
```

Tests ajoutés (`tests`) : `overlay_row_height_is_22_for_both_themes` ;
`paint_overlay_covers_whole_rect` (chaque pixel du rect est peint, les deux
thèmes) ; `paint_overlay_marks_the_selected_row` (un pixel échantillonné diffère
entre ligne sélectionnée et ligne normale) ;
`paint_overlay_clips_offscreen_rects` (rect partiellement hors écran, aucun
panic).

**Aucun run QEMU** : les preuves sont hôtes (`cargo test`/`cargo check`) ; le
rendu réel à l'écran n'est pas vérifié ici.


## 9.41 P1-5 — plan d'implémentation détaillé : double buffer et page flip (2026-11-29)

Statut : **plan.** Aucune ligne de code, aucune mesure. Ce document est l'entrée de jalon :
les étapes S1..S7 sont ordonnées, chacune avec son point d'arrêt, son test et son rollback.

### Objectif

Supprimer le tearing et la course « le client écrit pendant que le scanout lit » en séparant
le buffer composé du buffer scanné, avec bascule atomique côté GPU.

**Non-objectifs** : alpha (P2-8), changement de résolution, multi-écran, accélération 3D.

### État mesuré (code lu)

| fait | ancre |
| --- | --- |
| Une seule ressource VirtIO GPU, id codé en dur | `hardware/virtio/gpu.rs:483` `let resource_id = 1;` |
| `set_scanout(0, 1)` une seule fois à l'initialisation | `gpu.rs:486` |
| Présentation d'un rect = `TRANSFER_TO_HOST_2D(1, …)` + `RESOURCE_FLUSH(1, …)` | `gpu.rs:915-917` |
| Backing externe contigu (`using_external_backing`) alimenté par `Framebuffer` | `gpu.rs:893`, `framebuffer.rs` install |
| Chemin d'écriture actuel : HeapScreen (frames) → copie dans `fb_virt` | `graphics_adapter.rs:404` `copy_rows_to`, `:498` |
| `update_plane` = copie + flush VirtIO du rect | `graphics_adapter.rs:484-530` |
| DMG2 : `"DMG2" \| count u16 \| display u16 \| (x,y,w,h) u16*count` | `vasistas_scheme.rs:470-520` |
| Mapping userspace : `mmap_frames` de la surface de l'écran | `vasistas_scheme.rs` `Handle::Screen` |

### Modèle SerenityOS de référence

`CompositorScreenData` (front/back/temp), `flip_buffers` (`Compositor.cpp:882`) qui échange les
bitmaps **et** appelle `Screen::set_buffer(index)` ; `ScreenBackend::set_head_buffer` et
`flush_framebuffer_rects(buffer_index, rects)` (`ScreenBackend.h:22`) ; le device peut refuser
(`m_can_set_head_buffer = false`) et le compositeur retombe alors en buffer unique.

### Décision d'architecture

**D1 — deux ressources VirtIO plutôt qu'un offset dans une ressource unique.** Deux
`resource_create_2d` (ids 1 et 2), deux `attach_backing`, `set_scanout(0, actif)`. Raison : le
protocole VirtIO GPU bascule au niveau ressource ; un offset interne n'est pas exposé par
`SET_SCANOUT`.

**D2 — attacher les frames de `HeapScreen` comme backing (zéro-copie), avec repli sur la copie.**
Aujourd'hui : HeapScreen → `copy_rows_to` → `fb_virt` → `TRANSFER_TO_HOST_2D`. `attach_backing`
accepte une **liste d'entrées** dispersées (`resource_attach_backing(resource_id, &entries)`,
`gpu.rs:485`), donc les frames de `HeapScreen` peuvent être attachées directement : la copie
disparaît et le buffer composé devient le buffer transféré. Repli obligatoire si le device
refuse (entrées non contiguës, limite de segments) : garder le chemin `copy_rows_to` actuel.

**D3 — le flip est une propriété du *message*, pas du rect.** `DMG2` porte N rects ; le flip doit
suivre **tous** les rects du frame. Nouveau magic `DMG3` (rétrocompatible : `DMG2` reste accepté
sans flip) : `"DMG3" | count u16 | display u16 | flags u16 | rsvd u16 | (x,y,w,h) u16*count`,
`flags` bit 0 = `FLIP_AFTER`. Sans le bit, comportement actuel.

**D4 — le serveur alterne son pointeur d'écriture.** `mmap_frames` doit exposer les deux buffers
(une seule région de 2 × frame_bytes, ou deux régions exportées). `vasistas` garde
`base`, `frame_bytes`, `active ∈ {0,1}` et écrit dans `base + (1 - active) × frame_bytes` ;
après le `DMG3` avec `FLIP_AFTER`, il bascule `active`.

### Étapes (une par commit, chacune testable)

**S1 — noyau : deuxième backing.** `framebuffer.rs` alloue 2 × `stride × height` octets pour la
source VirtIO (ou deux allocations contiguës), expose `buffers[2]`. *Test* : `test_gui_display`
vérifie que les deux bases diffèrent et que chacune fait `stride*height`. *Rollback* : constante
`DOUBLE_BUFFER = false` qui garde une seule allocation.

**S2 — noyau : deux ressources + flip.** `gpu.rs` : `resource_create_2d(1|2)`, `attach_backing`
sur chaque moitié, `set_scanout(0, actif)`, `fn flip(&self)` = `set_scanout(0, autre)` +
`resource_flush(autre, plein)`. `using_external_backing` et `present_scanout_rect` prennent
l'id de ressource actif. *Test* : après deux `flip()`, `active` revient à 0 et le scanout pointe
la ressource attendue (assertion sur l'état interne, pas de preuve visuelle).

**S3 — noyau : `DMG3` avec `FLIP_AFTER`.** `vasistas_scheme.rs` : accepter `DMG3` (16 octets
d'en-tête), traiter les rects comme aujourd'hui contre la ressource active, puis si le bit 0 est
posé, `adapter.flip(local_id)`. Rejeter `flags` inconnus (`InvalidArgument`). *Test* hôte :
l'encodeur `vasistas-backend::encode` produit `DMG3` ; un test noyau/L2 vérifie le parsing des
flags et le rejet d'un bit inconnu.

**S4 — backend : `GraphicsAdapter::flip` + backing zéro-copie.** `graphics_adapter.rs` :
`fn flip(&self, display_id: usize)`, `update_plane` écrit dans la ressource **inactive** (celle
qui n'est pas scannée), et le `copy_rows_to` disparaît quand D2 s'applique (drapeau de capacité).
*Test* : un test hôte de l'adaptateur (si extrait en fonction pure) vérifie l'index inactif ; sinon
inspection + log.

**S5 — serveur : double mapping et alternance.** `vasistas` : `Screen { base, frame_bytes,
buffers: 2, active }`, `fb` recalculé à chaque flip, `send_damage_set` émet `DMG3 |
FLIP_AFTER` une fois par frame composé (pas par rect). `clear_screen` et le curseur écrivent dans
le buffer inactif. *Test* : `cargo check -p vasistas` + log `[flip] n=` toutes les 500 frames
pour vérifier l'alternance en exécution.

**S6 — P1-6 option A : curseur dans le buffer arrière.** Suppression de
`cursor_save`/`save_cursor`/`restore_cursor` : le curseur est peint après les couches, dans le
buffer qui va être présenté, puis le flip l'affiche. Le save-under n'existe plus (invariants de
§9.36 devenus sans objet). *Test* : `grep -c save_cursor` = 0, `check`/`fmt` 0.

**S7 — repli et récupération.** Si `set_scanout`/`resource_flush` échoue, ou si le device rapporte
une seule ressource : revenir au chemin S0 (single buffer + `copy_rows_to`) **sans perdre
l'image** (réémettre `set_scanout(0, 1)` + `resource_flush` plein écran). Si `vasistas` meurt en
cours de frame : le noyau garde la dernière ressource scannée, ce qui est déjà l'image la plus
récente ; l'écran n'est pas éteint.

### Mémoire et budget

- +1 frame pour le noyau : `stride × height` = **7 680 000 octets** à 1600×1200.
- Si D2 (zéro-copie) est retenu, la copie `fb_virt` disparaît : `fb_virt` peut être libéré, donc
  le bilan net peut être **nul** (2 buffers zéro-copie au lieu de 1 buffer + 1 copie).
- Ce coût est **noyau**, pas dans `PIXEL_QUOTA_BYTES` (quota client = `stride*height*2`).
- À comptabiliser dans le budget global (`install_global_budget`) si `fb_virt` reste alloué.

### Risques et parades

| risque | parade |
| --- | --- |
| Le flip n'est pas synchronisé au vblank → tearing résiduel | accepter au premier jalon ; vblank = jalon séparé (IRQ VirtIO). Ne pas prétendre « sans tearing » sans mesure. |
| Stride exigé par `TRANSFER_TO_HOST_2D` ≠ stride HeapScreen | vérifier `resource_attach_backing` avec le stride réel ; sinon repli D2→copie |
| Mapping userspace de 2 buffers : 15,36 Mo virtuels | `mmap_frames` accepte une liste de frames ; valider la taille et le `MAP_SHARED` |
| Un rect arrive dans le mauvais buffer (course serveur/client) | le flip n'est émis qu'après tous les rects du message ; le serveur est mono-thread |
| `DMG3` cassant un ancien serveur | `DMG2` reste accepté ; `DMG3` n'est émis que si le noyau annonce la capacité (nouvel attribut dans `OUTPUT_INFO` ou dans `/dev/vasistas/info`) |

### Preuves attendues (campagne QEMU)

1. `[flip] n=500 buf=1` : alternance effective (compteur dans `vasistas`).
2. Fenêtre déplacée en continu : aucune bande horizontale déchirée sur capture (`snapshot`).
3. `test_gui_display` étendu : deux `DMG3` avec `FLIP_AFTER` → les octets écrits dans le buffer A
   ne sont pas visibles après le flip vers B, et inversement.
4. `vasistas` tué pendant un drag : l'écran conserve la dernière image complète ; la console de
   secours reprend la main (K5 déjà testé).
5. Compteur `fb_virt` libéré / budget noyau inchangé (si D2).

### Critères d'abandon

Si S2 (deux ressources + `SET_SCANOUT`) n'est pas accepté par le device sous QEMU, **arrêter** à
S2 : documenter `m_can_set_head_buffer = false` équivalent, garder le buffer unique, et rouvrir
P1-6 option B (buffer temp plein écran côté serveur) — sans toucher à S3..S7.

## 9.42 P1-5/P1-6 clos par mesure : pas de flip sur GOP (2026-11-30)

**Mesure.** Le build cible boote sur la framebuffer UEFI GOP : `FramebufferSource::Bootloader`,
**1600×1200**, stride **6400**. Le chemin VirtIO GPU existe (`hardware/virtio/gpu.rs`) mais est
plafonné à **1280×720** et **n'est pas celui qui scanne**. Ce n'est donc pas le modèle de §9.41 :
il n'y a pas de `SET_SCANOUT` utilisé, pas de seconde ressource, pas de page flip possible.

**Pourquoi `SET_SCANOUT` est indisponible.** Le flip VirtIO suppose au moins deux ressources
attachées et un `SET_SCANOUT` qui bascule le scanout d'une ressource à l'autre. Sur GOP il n'y a
qu'un framebuffer linéaire mappé (`fb_virt`) : aucun registre ne permet de changer la base
scannée. `SET_SCANOUT`/page flip **n'existe que sur VirtIO** et ce device n'est pas en service.
Conclusion mesurée : **aucun flip n'est réalisable dans cet environnement**, et aucun n'est
nécessaire.

**Ce qui tient déjà le rôle du repli SerenityOS.** `vasistas_scheme::get_or_create_screen`
alloue un `HeapScreen` en **RAM** (hors scanout), dont les frames sont mappées par userspace ;
`SimpleDisplayAdapter::update_plane` copie ensuite les seuls rectangles endommagés dans la
surface scannée `fb_virt`. C'est exactement le chemin
`m_can_set_head_buffer == false` de Serenity : composer hors écran, puis présenter les rects
de damage. Il était déjà implémenté ; il n'y a rien à « flipper ».

**Ajouté (fil + capacité, sans faux flip).**

- `vasistas-backend::dmg2::encode3` : encodeur `DMG3`
  `"DMG3" | count u16 | display u16 | flags u16 | rsvd u16 | (x,y,w,h) u16 * count`.
  Même validation que `encode` (cap `MAX_RECTS`, taille de sortie, rects non vides, `w/h > 0`,
  coordonnées tenant en `u16`), plus le rejet des bits de flags inconnus (`BadFlags`). `encode`
  (v2) reste **octet pour octet identique**.
- `DMG3_FLAG_FLIP_AFTER = 1 << 0` : « présenter les rects puis flipper le scanout ».
- Noyau (`Handle::Damage`) : accepte `DMG2` **et** `DMG3`, en-tête de 12 octets pour v3, via un
  unique parseur privé `fn damage_header(...)` **sans allocation** qui valide
  `count <= 1024`, `buf.len() >= en-tête + count*8` et `flags & !FLIP_AFTER == 0` **avant** de
  toucher un écran ou un adaptateur. `DMG2` garde son comportement exact.
- `/dev/vasistas/info` expose désormais `flip=0` et `dmg3=1` ; `vasistas` les parse et journalise
  une seule ligne au démarrage : `vasistas: dmg2 dmg3=1 flip=0`. Le serveur continue d'émettre
  `DMG2` (le flip est dormant par conception) : la négociation de capacité est prouvée, pas la
  bascule.

**Pourquoi `FLIP_AFTER` renvoie `Unsupported`.** Le noyau répond `SyscallError::NotSupported`
(`ENOTSUP`) **avant d'appliquer le moindre rect** (tout-ou-rien) : aucun adaptateur de ce build
ne sait flipper, et présenter une moitié de message puis échouer laisserait un état incohérent.
Le jour où un flip VirtIO à deux ressources existera, ce bras deviendra le vrai `set_head_buffer`
et `flip=` passera à `1`.

**Ce que devient P1-6.** Le save-under du curseur n'est **plus** dans la surface scannée : il vit
dans le `HeapScreen` hors écran. Il ne peut donc plus y avoir de course avec le scanout (plus
d'écriture concurrente dans le rectangle sauvegardé). Le mécanisme `save_cursor`/`restore_cursor`
est **conservé**, borné par les invariants §9.36 (rect unique = partie visible exacte, sauvegarde
et restauration sur ce même rect). Il n'y a ni back buffer à ajouter ni `+7,68 Mo` noyau : le
repli GOP est déjà la composition hors écran.

**Preuves (hôte, aucun run QEMU).**

```text
cargo test -p vasistas-backend                     -> 60 passed (53 avant + 7 DMG3)
cargo check -p vasistas                            -> exit 0, 0 warning
cargo fmt --check -p vasistas -p vasistas-backend  -> exit 0
rustfmt --check --edition 2021 --config-path rustfmt.toml \
    workspace/kernel/src/hardware/video/vasistas_scheme.rs -> exit 0
cargo check -p strat9-kernel --target x86_64-unknown-none
    -> 4 warnings (identiques à l'avant), 0 diagnostic dans vasistas_scheme.rs
```

Disposition `DMG3` de référence (test `golden_two_rects_v3`, display `0xFFFF`,
`flags = FLIP_AFTER`, 2 rects `(1,2,3,4)` et `(0x100,0x200,0x300,0x400)`) :

```text
44 4D 47 33  'D' 'M' 'G' '3'
02 00        count = 2
FF FF        display = 0xFFFF
01 00        flags = FLIP_AFTER
00 00        reserved = 0
01 00 02 00 03 00 04 00              rect 0 (1,2,3,4)
00 01 00 02 00 03 00 04              rect 1 (256,512,768,1024)
```

`v3_zero_flags_matches_v2_payload` prouve que `flags = 0` reproduit exactement les records de
`encode` (mêmes octets à partir de l'offset des rects), `v3_unknown_flag_rejected`,
`v3_short_buffer_rejected_without_partial_write`, `v3_zero_count_accepted_like_v2` et
`v3_zero_width_rejected` couvrent les refus. Côté noyau, le rejet `FLIP_AFTER` est testé par
`damage_header` (`dmg3_header_parses_flags_and_offset`, `dmg3_rejects_unknown_flag_before_any_rect`)
et par inspection : le `return Err(NotSupported)` précède `get_adapter_for_display`,
`self.screens.read()` et toute boucle de rects, donc l'écran n'est pas muté.

**Non vérifié.** Aucun boot : l'affichage réel, la ligne `vasistas: dmg2 dmg3=1 flip=0` sur le
port série et l'absence de tearing restent à confirmer sur QEMU/GOP. Le harnais de test noyau est
inutilisable dans l'état courant du dépôt (erreurs de compilation préexistantes hors vidéo) ;
`damage_header` est donc couvert par les tests ci-dessus, non exécutés ici.

## 9.43 Thème Win95 et bureaux virtuels (2026-11-30)

**Statut.** Livré. Le thème `Win95` devient le thème de production par défaut de Lucarne
(`const THEME = ThemeKind::Win95`), coexistant avec `Serenity` et `Cde` sans régression : leurs
modules, leur rendu et leurs tests sont inchangés.

### Palette (0x00RRGGBB exacts)

| token | valeur |
| --- | --- |
| fond de bureau | `0x008080` (damier 2px `0x008080` / `0x007878`) |
| face (fenêtre / bouton) | `0xC0C0C0` |
| clair (highlight) | `0xFFFFFF` |
| ombre | `0x808080` |
| ombre noire | `0x000000` |
| dégradé de titre actif | `0x000080` → `0x1084D0` |
| dégradé de titre inactif | `0x808080` → `0xB5B5B5` |
| texte de titre | `0xFFFFFF` |
| texte de fenêtre | `0x000000` |
| sélection | fond `0x000080`, texte `0xFFFFFF` |
| champ | `0xFFFFFF` |
| info-bulle | `0xFFFFE1` |
| désactivé | `0x808080` |

### Métriques

| token | valeur |
| --- | --- |
| bordure de cadre | 3px |
| barre de titre | 18px |
| boutons de titre | 16×14 à droite (minimiser, maximiser, fermer) |
| barre de menu | 20px |
| barre des tâches | 28px |
| bouton Démarrer | 54×22, logo 16×16 |
| zone horloge | ~64px à droite |
| bureaux virtuels | 4 boutons 22×18 |

### Décisions

**Biseau asymétrique.** `paint_bevel(raised)` = haut/gauche `0xFFFFFF`, bas/droite `0x808080`
(1px) plus un pixel noir externe bas/droite ; `sunken` = miroir (noir externe haut/gauche,
`0x808080` un pixel en dedans, `0xFFFFFF` bas/droite). Le cadre de fenêtre est un **double
biseau** de 3px (noir externe + biseau raised + biseau sunken), sans arrondi, sans ombre floue,
sans transparence.

**Touches CDE (≤10 %).** Boutons de bureaux virtuels dans la barre des tâches, cadre 3px, titre
en **CAPITALES**, séparateurs verticaux entre les zones de la barre.

**Barre des tâches.** Démarrer (ouvre le terminal, `panel_launcher_rect` → `start_rect`),
4 boutons de bureaux (`desktop_button_rect`, enfoncés si actifs), une entrée par fenêtre
(`panel_entry_rect`, enfoncée si active, titre tronqué), horloge HH:MM à droite, séparateurs.
`lucarne` repeint les 4 boutons après `paint_panel` avec `win95::paint_desktops(active)` pour
refléter le bureau réellement actif.

**Bureaux virtuels.** `Desktop` porte `workspaces: [Workspace; 4]` (chaque `Workspace` = `Vec<Win>`)
et `active_workspace` ; `switch_workspace(i)` masque les fenêtres des autres bureaux (elles
restent dans leur liste), annule le glisser et l'overlay, et focalise la fenêtre du haut du
bureau choisi. Le modèle **pur** sans allocation `win95::switch_workspace(active, &[u8; N])`
(visible `[bool; N]`) est celui qui est testé. `open(kind)` retrouve la fenêtre sur n'importe
quel bureau et bascule dessus.

**Widgets.** Portage des primitives `serenity` en style Win95 (`paint_button` 3 états,
`paint_frame` raised/sunken, `paint_progressbar` segmentée, `paint_check_box`, `paint_radio_button`,
`paint_text_field` avec caret, plus `paint_scrollbar` verticale et `paint_tooltip`).

**Assets.** Icônes 16×16 et 32×32 RGBA8888 et damier 4×4 dessinés pour ce dépôt par
`tools/gen_win95_assets.py` (aucune ressource Microsoft embarquée) ; curseurs (flèche, ibeam,
sablier, main) en tables Rust `[[u8;16];16]` dans `win95_assets.rs`. Provenance : `assets/win95/README.md`.

### Hypothèses assumées (écarts documentés)

- Police **8×16** partagée : n'imite pas MS Sans Serif (rappel §9.25).
- Aucune animation (pas de fondu, pas de clignotement thémé).
- Texte de titre **blanc dans les deux états** (seule valeur « title text 0xFFFFFF » donnée par la
  spec, appliquée aussi au titre inactif sur dégradé gris).
- 3 boutons de titre seulement (le trait `Theme` n'expose que `Close`/`Maximize`/`Minimize`) ;
  « restore » est le basculement de Maximize, non un 4e bouton.

### Preuves (hôte, aucun run QEMU)

```text
cargo test -p lucarne-theme
→ 43 passed, 0 failed (32 avant + 11 nouveaux : palette/métriques exacts,
  biseaux raised/sunken 4 côtés + noir externe, dégradé de titre actif/inactif,
  3 états de boutons + glyphes non vides, barre des tâches complète,
  switch_workspace pur, progressbar segmentée, case à cocher, molette, overlay)
cargo clean -p lucarne && cargo check -p lucarne          → exit 0, 0 warning
cargo check -p vasistas -p vasistas-client -p strate-console → exit 0, 0 warning
git status --porcelain                                    → 2 modifiés + 4 ajouts (voir ci-dessous)
```

### Fichiers créés / modifiés

- **Créés** : `tools/gen_win95_assets.py`, `workspace/components/lucarne-theme/src/win95.rs`,
  `workspace/components/lucarne-theme/src/win95_assets.rs`,
  `workspace/components/lucarne-theme/assets/win95/` (14 icônes `.rgba` + damier + `README.md`).
- **Modifiés** : `workspace/components/lucarne-theme/src/lib.rs` (`pub mod win95`,
  `pub mod win95_assets`, `struct Win95`, `impl Theme`), `workspace/components/lucarne/src/desktop.rs`
  (`ThemeKind::Win95`, `THEME`, bureaux virtuels, hit-tests Démarrer/bureaux, masquage par bureau),
  `docs/GUI_AUDIT_2026-11.md` (cette section). `main.rs` non modifié (horloge déjà en HH:MM).

**ÉCART — `cargo fmt --check -p lucarne -p lucarne-theme`.** Sur ce poste Windows,
`core.autocrlf=true` (config globale `C:/Program Files/Git/etc/gitconfig`) matérialise les fichiers
en CRLF alors que `rustfmt.toml` impose `newline_style = "Unix"` (LF). Six fichiers **préexistants**
(`main.rs`, `renderer.rs`, `cde.rs`, `cde_assets.rs`, `serenity.rs`, `text.rs`) sont donc signalés
« Incorrect newline style » ; l'index git les stocke déjà en LF, le défaut est un artefact de poste
antérieur à ce travail. Les convertir en LF les marquerait « modifiés » dans `git status` et
toucherait des fichiers hors périmètre (Serenity/CDE) ; je ne l'ai pas fait. Les fichiers livrés par
ce jalon (`win95.rs`, `win95_assets.rs`, `lib.rs`, `desktop.rs`) sont en LF et passent
`cargo fmt --check` sans diff de contenu.

## 9.44 Win95 enrichi — couleurs 24 bits, ombres, police DejaVu, menu Démarrer, icônes cliquables (2026-11-30)

**Statut.** Livré. Les règles « anti-GNOME / sans dégradé / sans ombre » de §9.43 sont
explicitement relâchées : le thème garde son identité Win95 mais devient « modern-rich » en
vraies couleurs 24 bits (16 M). Serenity et Cde restent inchangés (rendu et tests). Le crate
`lucarne-theme` reste `no_std`, sans dépendance, sans allocation, arithmétique `i64` avant les
casts, clipping complet, aucun panic sur rect dégénéré.

### Couleurs et effets (précalcul nul, math par pixel)

| effet | réalisation |
| --- | --- |
| fond de bureau | dégradé vertical `0x008080` (teal) → `0x0A2E52` (bleu profond), remplace le damier |
| barre de titre | dégradé horizontal inchangé + liseré `0x39A0E0` en bas (highlight interne) |
| barre des tâches | dégradé vertical `0xE6E6E6` → `0xB4B4B4` + liseré clair 1 px |
| boutons (titre, widgets, Démarrer) | dégradé vertical `0xECECEC` → `0xC0C0C0`, éclairci au survol (`0xFFFFFF` → `0xD8E6F0`) |
| ombres portées | fenêtres, menu Démarrer, info-bulles : empilement de bandes alpha 1 px (6 px de rayon, décalage 3/4 px), décroissance 64→10, **blend via `Target::get`** |
| reflets internes | liseré de titre, dégradés de face |

L'ombre est peinte **avant** le cadre (le cadre recouvre l'intérieur) ; elle est décroissante
(testée monotone). `paint_drop_shadow` lit le pixel existant via `Target::get` et fusionne en
source-over (`serenity::put_rgba`) — aucun écrasement.

### Police open-source (DejaVu Sans, licence Bitstream Vera / DejaVu)

La police 8x16 partagée est remplacée, **pour le seul thème Win95**, par **DejaVu Sans** 13 px
(régulier + gras pour les titres), anti-aliasée, proportionnelle. `tools/gen_win95_font.py`
(Pillow + FreeType) rastérise ASCII 32..126 en deux atlas **8-bit alpha** (régulier + gras),
avec `advance` proportionnel, `lsb` signé, `top`, `w`, `h` et ligne de base (`ascent` 13,
`descent` 4). Les atlas sont des `.bin` `include_bytes!` ; les métriques sont des tables `const`
(`FONT_GLYPHS` / `FONT_BOLD_GLYPHS`) dans `win95_assets.rs`.

Fichiers vendus dans `assets/win95/fonts/` : `dejavu_sans_13.bin` + `dejavu_sans_13_bold.bin`
(37 905 B chacun), `DejaVuSans.ttf` (757 076 B, sha256
`7da195a74c55bef988d0d48f9508bd5d849425c1770dba5d7bfc6ce9ed848954`), `DejaVuSans-Bold.ttf`
(705 684 B, sha256 `e6476c1b80502924294eed40894c5b18e06c181444ca953e5334262df9c27724`),
`LICENSE.txt` (texte intégral Bitstream Vera + Arev) et `README.md`. URL canonique (DejaVu 2.37) :
`https://github.com/dejavu-fonts/dejavu-fonts/releases/download/version_2_37/dejavu-fonts-ttf-2.37.tar.bz2`.

Le rendu `draw_text_aa` / `draw_text_aa_bold` / `text_width` fusionne la couverture du glyphe
sur le pixel existant (anti-aliasing réel, pixels à alpha partiel — testé). Utilisé pour :
titres (gras, CAPITALES conservées), barre de menu, barre des tâches (entrées + horloge + Démarrer),
menu Démarrer, étiquettes d'icônes, overlay. `text.rs` est **inchangé** (Serenity/Cde et les
widgets internes — progressbar, champ texte — continuent de l'utiliser).

**Impact taille/mémoire.** Les deux atlas compilés dans l'image font **75 810 B** (~74 Ko) ;
les tables de métriques ~950 B. Les `.ttf` vendus ne sont **pas** compilés (sources seulement).
Face au quota de surface de **15,36 Mo**, l'atlas représente **~0,48 %** — négligeable.

### Menu Démarrer (ne fait plus rien → vrai popup)

`START_MENU_ENTRIES` (7 lignes) : Terminal, Demo, Widgets (actifs → `WinKind`) ; File Manager,
Settings, Help (grisés : aucun `WinKind` correspondant) ; séparateur ; « Shut Down... » (grisé).
Bandeau latéral vertical en dégradé `0x1084D0` → `0x000080` avec libellé « Win95 » empilé. Rows
24 px, icônes 16×16, survol en dégradé `0x1E90FF` → `0x000080`, sélection/texte blanc. Helpers
**purs testés** : `start_menu_rect`, `start_menu_item_rect`, `start_menu_item_at`, `start_menu_height`.

Comportement (`desktop.rs`) : clic Démarrer → ouvre/ferme ; clic sur une entrée active → lance la
fenêtre (`self.open`, même chemin que le Terminal) et ferme ; clic ailleurs ou re-clic Démarrer →
ferme ; **Échap** ferme (event `INPUT_EVENT_KEY`, scancode set-1 `0x01`). Le survol est suivi
dans `pointer_motion` et endommage le menu.

### Icônes du bureau (ne sont plus cliquables → le sont)

Colonne en haut à gauche, 32×32 + libellé. Clic simple → sélection (libellé sur fond `0x000080`
texte blanc, icône teintée `0x3080FF`) ; **double clic** (seuil 500 ms sur `record.timestamp_ns`,
`DOUBLE_CLICK_NS`) → lance la fenêtre correspondante ; clic sur le bureau vide → désélection.
Hit-test pur testé : `desktop_icon_rect` / `desktop_icon_at`. Correspondances : Terminal→Terminal,
Files→Demo("Files"), Trash→Demo("Trash"), Settings/Help/Generic→Demo(…).

### Damage

`damage_rect` est agrandi de `shadow_margin()` (Win95 : `SHADOW_MARGIN` = 6+4 = 10 px ; 6 sinon) ;
le menu Démarrer utilise `start_menu_damage_rect` (menu + ombre). Plus de traînée au glisser.

### Preuves (hôte, aucun run QEMU)

```text
cargo test -p lucarne-theme
→ 48 passed, 0 failed (43 avant + 5 nouveaux : dégradé vertical monotone,
  ombre hors fenêtre / intérieur intact / décroissante, text_width>0 + pixels
  à alpha partiel (anti-aliasing), layout/hit-test du menu Démarrer,
  hit-test + sélection des icônes du bureau)
cargo clean -p lucarne && cargo check -p lucarne          → exit 0, 0 warning
cargo check -p vasistas -p vasistas-client -p strate-console → exit 0, 0 warning
git status --porcelain                                    → voir liste ci-dessous
```

### Fichiers créés / modifiés

- **Créés** : `tools/gen_win95_font.py`, `assets/win95/fonts/` (2 `.bin`, 2 `.ttf`,
  `LICENSE.txt`, `README.md`).
- **Modifiés** : `win95_assets.rs` (atlas + tables `FontGlyph`), `win95.rs` (dégradés,
  ombre, texte AA, menu Démarrer, icônes + sélection, tests), `desktop.rs` (état menu/icônes,
  clics, hover, damage, ombre de fenêtre), `main.rs` (timestamp du clic + Échap),
  `assets/win95/README.md`, `docs/GUI_AUDIT_2026-11.md` (cette section).

### Écarts assumés (honnêtes)

- **`cargo fmt --check`** : même artefact de poste CRLF que §9.43 sur les six fichiers
  préexistants (`main.rs`, `renderer.rs`, `cde.rs`, `cde_assets.rs`, `serenity.rs`, `text.rs`) ;
  non convertis (hors périmètre Serenity/CDE). Les fichiers livrés par ce jalon sont en LF.
- **Info-bulle** : `paint_tooltip` ne reçoit que son propre rect, donc son ombre est clippée au
  target entier (par-dessus la fenêtre qui la contient), pas à un clip serré — visuel uniquement.
- **Entrées grisées** du menu (File Manager / Settings / Help / Shut Down…) : le clic est avalé
  (aucune action), faute de `WinKind` correspondant.
- **Échap** dépend du scancode set-1 `0x01` (clavier PS/2 normalisé par `strate-input`) ;
  documenté, pas de table de keycodes abstraite dans `lucarne`.
- Le damier d'origine est remplacé par le dégradé vertical (l'argument « wallpaper » reste
  ignoré, comme avant).

## 9.45 Revue profonde du gestionnaire de fenêtres et corrections (2026-12-18)

**Statut.** Livré. Revue Rust de `lucarne/src/desktop.rs` (+ intégration `main.rs` et hit-tests
`win95.rs`), puis correction de l'ensemble des constats.

### Bugs corrigés (must/should)

- **`open()` changeant de bureau sans damage plein écran** : le nouveau bureau n'était pas
  recommité (voire aucun commit si la fenêtre était déjà au sommet). `dmg.set_full()` est
  maintenant posé après `switch_workspace_inner`.
- **Panneau jamais endommagé quand son contenu change** : `close()` (entrée supprimée, suivantes
  décalées), raise/focus par clic, `open()` retrouvant une fenêtre, clic sur le bureau vide. Le
  damage du panneau est centralisé dans `focus_and_raise`, `close` et les branches de clic.
- **`paint_start_menu`** : plus de soustraction non saturée (`menu.w <= START_MENU_BANNER_W`
  retourne tôt), rows bornées au bas du menu, casts en i64 avant i32, `start_menu_height`
  saturant, `start_menu_rect`/`item_rect` en i64.
- **Troncature UTF-8 des titres** : `Win.title` devient `&'static str` (plus de buffer 32 octets
  ni de découpe au milieu d'un codepoint) ; le buffer majuscule du titre recule sur une frontière
  de caractère.
- **Icônes du bureau** : `desktop_icon_visible(index, screen_h)` partagé par le dessin et le
  hit-test : une icône non dessinée n'est plus cliquable sur un écran court.
- **`Damage::merge`** ne force plus `any = true` quand aucun rect n'a été retenu (plus de commit à
  damage vide).
- **Débordement i32** dans `intersects`/`union`/`point_in` : tout est calculé en i64 puis clampé.
- **Blink du curseur par-dessus les popups** : `Desktop::popup_open()` (menu Démarrer ou overlay)
  supprime le repaint partiel qui écrasait leurs pixels.
- **Bornes d'index** : `maximize`, `focus_and_raise`, `start_drag`, `cde_button` et l'accès au
  cadre dans `pointer_press` utilisent des gardes/`get` au lieu de l'indexation directe.
- **Clic sur une icône du bureau** : défocalise la fenêtre (comme le clic sur le bureau vide) et
  endommage le panneau.
- **Mouvement relatif** : `main.rs` accumule `(value, code as i16)` quand `INPUT_FLAG_ABSOLUTE`
  est absent (Vasistas envoie toujours de l'absolu aujourd'hui, mais plus de pointeur figé).
- **Atlas de police** : lecture via `atlas.get(idx).copied().unwrap_or(0)`.
- **Troncature du titre gras** : `text_width_bold` + `longest_prefix_fit(..., bold)`.
- **Chiffres des bureaux virtuels** : dessinés avec la police anti-aliasée.
- **Galerie de widgets Win95** : largeur des cinq boutons calculée pour tenir dans le contenu.

### Qualité / structure

- `Damage`, `union`, `intersects` et `point_in` extraits dans le crate lib `lucarne_core`
  (`src/lib.rs`, `src/geom.rs`) : `cargo test -p lucarne` teste enfin cette logique sur l'hôte
  (6 tests : clipping, fusion, repli full, merge vide, débordement, point_in).
- Mappings icône/menu unifiés autour de `kind_for(name)` ; champs de `Win`/`Desktop::focus`
  privatisés ; `Debug` ajouté (`Win`, `WinKind`, `PanelEntry`, `Damage`) ; log « gradient
  backdrop » et commentaires du damier mis à jour ; branche menu Démarrer extraite en
  `press_start_menu`.
- `rustfmt.toml` : édition alignée sur `Cargo.toml` (2021).

### Preuves

```text
cargo test -p lucarne-theme  → 48 passed, 0 failed
cargo test -p lucarne        → 6 passed, 0 failed (lucarne_core)
cargo check -p lucarne      → exit 0, 0 warning
cargo check -p vasistas -p vasistas-client -p strate-console → exit 0, 0 warning
cargo clippy -p lucarne -p lucarne-theme → aucune alerte dans lucarne/lucarne-theme
cargo fmt --check -p lucarne -p lucarne-theme → seule reste l'artefact CRLF des 4 fichiers
  préexistants non touchés (cde.rs, cde_assets.rs, serenity.rs, text.rs)
```

### Écarts restants (assumés)

- **Navigation clavier du menu Démarrer** non implémentée (seul Échap est traité) : pas de table
  de keycodes abstraite dans `lucarne`, les flèches exigeraient de décoder les codes `KEY` étendus.
- **Repaint complet par événement** conservé : le damage ne restreint que le commit ; un cache
  par fenêtre serait une optimisation architecturale, hors de cette revue.
- **Clic hors menu Démarrer avalé** : comportement volontaire (capture de menu façon Windows 95),
  documenté sur `pointer_press`.
- L'artefact CRLF des fichiers non touchés demeure (conversion non faite : `git status` les
  marquerait modifiés).

---

## 9.46 Inventaire et plan de portage des applications de bureau façon Windows (2026-12-24)

**Statut.** Document de planification créé avant implémentation, désormais complété en relevé final M0–M5 : [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) (statut M0–M5 livrés, §5.2–§5.5, journal §6). Il inventorie la suite de référence (applications, modules, surfaces visibles, dépendances Windows-only), l'implémentation de `lucarne` et `lucarne-theme`, les capacités VFS/`/proc`/`/sys`/syscall disponibles, les écarts, et le plan par jalons M0–M5 avec commandes de vérification ; baseline M0 : `cargo test -p lucarne -p lucarne-theme` 7 + 51 passés (exit 0) et `cargo check -p lucarne --target x86_64-unknown-none` exit 0 (0 warning). Contraintes §7 rappelées (surface unique, compositeur inchangé, look dans `lucarne-theme`, aucune nouvelle crate/strate, aucun nom du projet de référence dans les sources, aucune API Windows supposée) ; état final et preuves en §9.47.

---

## 9.47 Applications de bureau façon Windows : portage M2–M5, correctifs et vérification (2026-12-24)

- **Document de référence** : [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) complété (statut M0–M5 livrés, §5.2–§5.5, journal §6).
- **Commits** : `953f85ed`, `495d57ea`, `d836fbe2`, `d7ade80a`, `5ae75273`, fusions `cd554904`/`ba9583db`/`0b75abb8`/`f4e6eb73`, `5b6923db` (suppression `Placeholder`), `0c61e812` (correctifs).
- **Applications** : 20 variantes `WinKind` en processus ; 18 modules dans `lucarne/src/apps/` (15 270 l. avec `mod.rs`) + Terminal/Widgets spéciaux dans `desktop.rs` (2 746 l.) ; shell menus contextuels/Start 24 lignes/overlay/toasts/journal/corbeille.
- **Correctifs** : `silo.toml` lucarne `requires = ["/srv/vasistas", "/ram"]` (course au boot avec le ramfs) ; `files.rs` ne `stat` plus les répertoires (taille 0, fichiers stat paresseux), supprimant un blocage au démarrage ; `Placeholder` inutilisé supprimé.
- **Vérification hôte** : `cargo test -p lucarne -p lucarne-theme` exit 0 (52 + 59 passés, 0 échec, dont 12 tests image) ; `cargo check -p lucarne -p lucarne-theme --target x86_64-unknown-none` exit 0 (0 warning) ; `cargo build -p lucarne --target x86_64-unknown-none --release` exit 0 ; `cargo fmt --check -p lucarne -p lucarne-theme` exit 0 ; `python3 -m unittest discover -s tools/scripts/tests` exit 0 (189 tests OK) ; `git grep -i -E 'winrust|win95winrust'` aucune correspondance ; diff 71 fichiers limité à `lucarne`, `lucarne-theme`, `silo.toml`, `docs` (aucun noyau/`vasistas*`).
- **QEMU/KVM** : image UEFI release (`STRAT9_IMAGE_BASENAME=strat9-os`), sortie 1600×1200, série `[lucarne] surface placed` puis `desktop up`, aucun panic/OOM ; smoke temporaire des 20 apps (`smoke all apps opened`, toutes fenêtres peintes) réverté ; HMP/QMP : clavier vers Terminal (`help`+Entrée), menu contextuel bureau, overlay sélecteur, menu Démarrer 24 lignes, lancement Calculator par clic et Entrée (`Error: empty expression` en AZERTY non shifté). Logs/captures locaux `/tmp/opencode/` non commités.
- **Limites assumées** : horloge 12 h non rendue par le panneau ; `statvfs` non supporté ; barre des tâches plafonnée à 8 entrées ; menu Démarrer 516 px tronqué sous ~576 px ; libellés ASCII ; pas de PTY/audio/vidéo/codecs/apps réseau/thème runtime ; images PPM/BMP uniquement ; état de session en mémoire ; terminal en écho local seul ; `/ram` requis pour stockage inscriptible/corbeille ; Files sans copier/coller/renommer/onglets ; Calculator standard seul ; raccourcis non éditables.

---

## 9.48 Écran de connexion, thèmes runtime et déconnexion (2026-12-24)

- **Fichiers** : nouveau `workspace/components/lucarne/src/login.rs` ; modifications `apps/mod.rs` (`WinKind::ALL: [WinKind; 20]`), `desktop.rs` (`ThemeKind` public, `Desktop.theme`, `new_with_theme`, `launch_interface`, `logout_requested`/`take_logout`), `main.rs` (`Screen::Login`/`Screen::Desktop`, bascule et routage d'entrée, double peinture ping-pong aux transitions, logs `login up`/`desktop up`/`logged out`) ; doc [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) §7.
- **Connexion** : écran plein écran sans compte, panneau Win95 centré défilant, liste fixe bornée (`MAX_LOGIN_ENTRIES = 32`, 3 bureaux + 20 applications = 23, assertion compile-time), clic/double-clic 500 ms/molette/clavier/bouton Log In, lancement bureau par thème runtime ou application seule agrandie.
- **Déconnexion** : bouton permanent « Log Off » sur la barre des tâches (3 thèmes), entrée menu Démarrer (26 entrées, 548 px), menu contextuel bureau, menus système de fenêtre (normal/agrandi), Ctrl+Alt+L ; retour à un écran de connexion neuf et terminal réinitialisé.
- **Vérification hôte** : `cargo test -p lucarne -p lucarne-theme` exit 0 (52 + 59 passés, 0 échec) ; `cargo check -p lucarne -p lucarne-theme --target x86_64-unknown-none` exit 0 (0 warning) ; `cargo build -p lucarne --target x86_64-unknown-none --release` exit 0 ; `cargo fmt --check -p lucarne -p lucarne-theme` exit 0 ; `python3 -m unittest discover -s tools/scripts/tests` exit 0 (221 tests OK).
- **QEMU/KVM (orchestrateur, 1600×1200, logs/captures `/tmp/opencode/`)** : image UEFI 22 modules avec le binaire `lucarne` de `feat/login-screen` ; série `[lucarne] login up` ; écran de login affiché avec les 23 interfaces (3 bureaux + 20 apps), sélection Windows 95 par Entrée → `[lucarne] desktop theme win95` / `desktop up`, bouton « Log Off » visible ; Ctrl+Alt+L → `[lucarne] logged out` et retour à l'écran de login neuf ; sélection de Notepad (7×Bas + Entrée) → bureau Win95 avec Notepad agrandi seul ; sélection Serenity puis CDE → `desktop theme serenity` / `desktop theme cde` avec chrome/police/panneau/fond correspondants et bouton « Log Off » ; aucun panic/OOM.
- **Limites** : libellés ASCII ; pas d'authentification ni de persistance de session ; tableaux fixes pour menus/liste ; le bouton « Log Off » de barre des tâches recouvre éventuellement la zone d'entrées près de l'horloge ; l'image complète reconstruite avec le kernel `main` courant (68bc9135) n'a pas dépassé l'init dans le harnais QEMU sans disque utilisé ici, la vérification fonctionnelle du login a donc été faite en injectant le binaire `lucarne` dans l'image UEFI de référence validée.

---

## 9.49 Rendu graphique complet : horloge 12 h/24 h, 20 entrées de barre des tâches, menu Démarrer défilant et thème runtime (2026-12-24)
- **Document lié** : [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) §8.
- **Horloge** : `lucarne_core::time::format_clock` pur et testé (24 h `HH:MM` ; 12 h `H:MM AM`/`H:MM PM`, 12 à minuit/midi) ; cache mode+seconde dans `main.rs` et rafraîchissement immédiat au changement de mode ; API `Theme::clock_zone_width(clock)` (Win95/Serenity/CDE) réservant `12:57 PM` ; `Desktop::logoff_rect` et la zone d'entrées utilisent cette largeur ; CDE affiche l'horloge réelle et le bureau actif.
- **Barre des tâches** : `PANEL_MAX_ENTRIES = 20` ; largeur dynamique bornée des entrées sur Win95/Serenity/CDE avec réservation horloge + Log Off ; entrées CDE rendues et cliquables ; up to 20 entrées sur 1600 px et autant que possible sur 640 px.
- **Menu Démarrer** : `Desktop.start_menu_scroll` borné ; helpers `win95::{start_menu_visible_range,start_menu_max_scroll,start_menu_scroll_for_index,start_menu_scrollbar_rect}` ; hauteur limitée à `screen_h - panel_h - 8`, séparateurs de bord retirés, défilement molette/clavier, barre de défilement, hit-test remappé aux indices globaux.
- **Thème runtime** : `AppEnv.theme` + `ConfigChange::SetTheme(ThemeKind)` ; Settings/Display liste Windows 95 / Serenity Classic / CDE Motif (clic/clavier) ; textes obsolètes retirés ; aide mise à jour.
- **Tests ajoutés** : formateur d'horloge (minuit, midi, 00:05, 11:59, 12:00, 23:05, longueurs) ; largeur zone horloge ; 20 entrées dynamiques 1600/640 px ; menu Démarrer borné 360/576 px et suppression des séparateurs de bord ; CDE horloge réelle + bureau actif ; `PANEL_MAX_ENTRIES` 20.
- **Vérification hôte** : `cargo test -p lucarne -p lucarne-theme` exit 0 (55 + 64 passés, 0 échec) ; `cargo check -p lucarne -p lucarne-theme --target x86_64-unknown-none` exit 0 (0 warning) ; `cargo build -p lucarne --target x86_64-unknown-none --release` exit 0 ; `cargo fmt --check -p lucarne -p lucarne-theme` exit 0 ; `python3 -m unittest discover -s tools/scripts/tests` exit 0 (221 tests OK).
- **QEMU/KVM (orchestrateur, 1600×1200)** : binaire `lucarne` de la branche injecté dans l'image UEFI de référence ; login → `login up` ; lancement de Settings (11×Bas + Entrée) ; page Display → Entrée, puis Bas/Bas changent le thème en direct : Win95 → Serenity Classic → CDE Motif (chrome, panneau, fond mis à jour, entrée Settings rendue dans le panneau CDE, horloge CDE réelle affichée, plus de « 12:34 » figé) ; page Personalization → clic sur « 24-hour clock: Off » → l'horloge du panneau passe de `18:49` à `6:50 PM` sans chevaucher « Log Off » ni les entrées ; aucun panic/OOM. Captures locales `/tmp/opencode/gc*.png` non commitées.
- **Limites restantes** : ASCII seulement (police 8×16 + atlas DejaVu), pas de PTY/audio/vidéo/réseau, images PPM/BMP non compressées seulement, pas de `statvfs`, état en mémoire ; listes fixes bornées (26 entrées menu Démarrer, 32 en connexion).

---

## 9.50 Redimensionnement 8 directions et menus déroulants de barre de menus (2026-12-24)
- **Document lié** : [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) §9.
- **Redimensionnement** : module pur `lucarne_core::resize` (`ResizeEdges`, `hit_edges`, `apply_resize`) avec tests hôte (arêtes/coins, taille minimale de cadre, bornes zone de travail, extension gauche/haut, réduction sous min, deltas `i32` extrêmes, entrées dégénérées) ; `Theme::resize_margin` 6 px et `Theme::resize_grip` 12 px (Win95/Serenity/CDE) ; grip Serenity ajouté ; `Desktop.drag` mémorise arêtes/cadre/pointeur de départ, priorité boutons de titre → arêtes/coins → barre de titre → contenu, désactivé si agrandi, damage ancien/nouveau avec ombres, drag nettoyé aux changements d'état.
- **Menus déroulants** : `MenuItem` partagé (`label`, `shortcut`, `enabled`, `separator`, `checked`) et géométrie commune (`menu_height`, `menu_rect`, `menu_item_rect`, `menu_item_at`, `menu_next_enabled`) ; `win95::MenuItem` ré-exporté ; peinture `paint_menu` et `menu_width` dans les trois thèmes (check, raccourci, désactivé, séparateur, survol, ombre), barre de menus active Win95/Serenity, CDE sans barre ; `Desktop.dropdown` unique, tableaux fixes `apps::menu_items_for` pour tous les libellés d'`AppMeta`, `MenuAction`/`menu_action_for`, hook `App::menu_command` ; interaction pointeur (ouverture/bascule, survol des libellés frères, exécution, capture extérieure) et clavier (Échap, flèches avec saut des éléments inactifs, Entrée, Home/End, Gauche/Droite bornés, F10) ; damage complet sur ouverture/fermeture/survol ; menus contextuels peints dans le thème actif.
- **Aide / limites** : aide mise à jour ; menus fixes, commandes `Edit`/`Format`/transport média désactivées faute de backend, pas de snap pendant le resize, pas de barre de menus CDE, ASCII seulement.
- **Vérification hôte** : `cargo test -p lucarne -p lucarne-theme` exit 0 (64 + 70 passés, 0 échec) ; `cargo check -p lucarne -p lucarne-theme --target x86_64-unknown-none` exit 0 (0 warning) ; `cargo build -p lucarne --target x86_64-unknown-none --release` exit 0 ; `cargo fmt --check -p lucarne -p lucarne-theme` exit 0 ; `python3 -m unittest discover -s tools/scripts/tests` exit 0 (221 tests OK).
- **QEMU/KVM (orchestrateur, 1600×1200)** : binaire `lucarne` de la branche injecté dans l'image UEFI de référence ; login → Notepad direct ; clic sur le libellé « File » de la barre de menus → liste déroulante Win95 affichée (Close Window, séparateur, Log Off… avec raccourci Ctrl+Alt+L, libellé actif surligné) ; Bas/Bas/Entrée → `[lucarne] logged out` et retour au login (action réelle exécutée, navigation clavier des éléments actifs/séparateur) ; login → bureau Win95 (Files/Notepad/Terminal), glissement depuis le coin bas-droit de Terminal → fenêtre agrandie/anCRée correctement sans panic/OOM. Captures `/tmp/opencode/wm*.png` locales non commitées.

---

## 9.51 Colonnes redimensionnables et câblage des curseurs (2026-12-24)
- **Document lié** : [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) §11 (numérotation à la suite du §10 existant sur les assets de curseurs).
- **Cœur pur** : `lucarne_core::columns` (`default_widths`, `fit_columns`, `hit_divider`, `drag_divider`, `MIN_COLUMN_W=32`, `COLUMN_GRIP_TOLERANCE=4`) sur tranches `&mut [u32]` / `&[u32]`, arithmétique `i64`, dernière colonne = reste, aucun débordement ; tests hôte complets. `resize::cursor_for_edges` mappe les arêtes/coins sur `ResizeCursor` (ids 3..6).
- **Curseurs bureau** : `Desktop::cursor_shape` (drag redimensionnement → arêtes/coins fenêtre supérieure non agrandie avec grip → `App::cursor_at` focus → 0, popups/menus → 0) ; `main.rs` synchronise `Client::set_cursor_shape` après chaque batch d'entrée et tick, uniquement sur changement, sans bloquer ni journaliser à chaque mouvement.
- **Applications** : Files (Nom/Type/Taille), Recycle Bin (Nom/Chemin/Taille), Task Manager (Processus 5 colonnes, Services dynamiques `/proc/silos` ≤16 colonnes), Event Viewer (Heure/Source/Message), Disk Management (Montage/État/Entrées/Octets), Search (Nom/Chemin) ; état `ColumnState` partagé (initialisation paresseuse, re-fit au redimensionnement de fenêtre, drag ±4 px, curseur horizontal au survol/drag, drag hors contenu via capture bouton, nettoyage fermeture/changement de bureau/thème). Thème : `win95::paint_header_divider` gravé/surligné découpé à l'en-tête.
- **Vérification hôte** : `cargo test -p lucarne -p lucarne-theme -p vasistas-client` exit 0 (`lucarne_core` 74, `lucarne_theme` 72, `vasistas_client` 25, 0 échec) ; `cargo check -p lucarne -p lucarne-theme -p vasistas -p vasistas-client -p vasistas-protocol --target x86_64-unknown-none` exit 0 (0 warning) ; `cargo build -p lucarne --target x86_64-unknown-none --release` exit 0 ; `cargo fmt --check -p lucarne -p lucarne-theme` exit 0 ; `python3 -m unittest discover -s tools/scripts/tests` exit 0 (221 tests OK).
- **QEMU/KVM (orchestrateur, 1600×1200)** : binaires `vasistas` et `lucarne` de la branche injectés dans l'image UEFI de référence ; bureau Win95 avec Terminal : survol des bords/coins déclenche les formes de curseur 4 (vertical), 6 (diagonale NE-SO), 4 puis retour 0 (journal `vasistas: cursor shape ...`) ; lancement direct de Files : survol du séparateur Nom/Type → `cursor shape 3` (resize horizontal) ; glissement du séparateur vers la gauche → colonne Nom rétrécie, Type/Taille décalées, redimensionnement visible et stable, aucun panic/OOM. Captures `/tmp/opencode/cc*.png` locales non commitées.
- **Limites** : séparateurs de colonnes fixes en en-tête uniquement ; pas de défilement horizontal ni d'auto-fit ; largeurs non persistées (par fenêtre/session) ; curseurs 0..=6 ; Services plafonné à 16 colonnes.

---

## 9.52 Curseurs étendus 0..=13 (2026-12-24)
- **Document lié** : [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) §12.
- **Générateur** : `tools/gen_cursor_assets.py` produit 14 formes originales 16×16 (0 flèche, 1 ibeam, 2 main pointeuse, 3/4 resize H/V, 5/6 resize NW-SE/NE-SW, 7 wait hourglass, 8 move quatre flèches, 9 crosshair, 10 not-allowed cercle barré, 11 help flèche + point d'interrogation, 12 grab main ouverte, 13 grabbing main fermée) ; hotspots `(1,1)` pour flèche/aide, `(6,0)` main, `(7,7)` pour les autres. Il écrit `vasistas/src/cursor_assets.rs` (`CURSOR_COUNT=14`, `CURSOR_HOTSPOTS`, `CURSOR_SHAPES`), `lucarne-theme/src/cursor_assets.rs` (`CURSOR_ARROW/IBEAM/WAIT/HAND/RESIZE_*/MOVE/CROSSHAIR/NOT_ALLOWED/HELP/GRAB/GRABBING` + hotspots) et 14 fichiers `.rgba` dans `assets/win95/cursors/` ; README mis à jour.
- **Protocole (`vasistas-protocol`)** : constantes `CURSOR_SHAPE_WAIT=7`, `MOVE=8`, `CROSSHAIR=9`, `NOT_ALLOWED=10`, `HELP=11`, `GRAB=12`, `GRABBING=13`, `CURSOR_SHAPE_MAX=CURSOR_SHAPE_GRABBING` ; exportées par `lib.rs` ; encodage/décodage de `SET_CURSOR_SHAPE` validés sur `DEFAULT..=MAX` et `MAX+1` rejeté (test de plage existant couvre 0..=13).
- **Compositeur / serveur / thème** : `vasistas/src/main.rs` borne l'index par `CURSOR_COUNT` (commentaire mis à jour, peinture/save-under inchangés) ; `vasistas-core/src/server.rs` transmet la forme maximale au backend et rejette `MAX+1` (test étendu) ; `lucarne-theme/win95_assets.rs` ré-exporte les 14 constantes ; test `cursor_assets_have_pixels_and_valid_hotspots` couvre les 14 tables et hotspots `0..16`.
- **Vérification hôte** : `python3 tools/gen_cursor_assets.py` exécuté deux fois → sortie identique et `sha256sum -c` OK sur les 2 fichiers Rust + 14 `.rgba` ; `cargo test -p vasistas-protocol -p vasistas-core -p vasistas-client -p lucarne-theme` exit 0 (`lucarne_theme` 72, `vasistas_client` 25, `vasistas_core` 65, `vasistas_protocol` 29 passés, 0 échec) ; `cargo check -p vasistas -p vasistas-core -p vasistas-protocol -p vasistas-client -p lucarne-theme --target x86_64-unknown-none` exit 0 (0 warning) ; `cargo build -p vasistas --target x86_64-unknown-none --release` exit 0 ; `cargo fmt --check -p vasistas -p vasistas-core -p vasistas-protocol -p vasistas-client -p lucarne-theme` exit 0.
- **Limites** : art original dessiné par le dépôt (aucune ressource tierce) ; pas de test QEMU dans cette tranche ; le câblage des nouvelles formes dans les applications Lucarne (colonnes et usage) reste au worker suivant ; travail dans le worktree `wt-cursor-columns`, branche `feat/cursor-columns-complete`, non poussée.

---

## 9.53 Gestion complète des colonnes et usage des curseurs 0..=13 (2026-12-24)
- **Document lié** : [`docs/GUI_WINLIKE_2026-12.md`](GUI_WINLIKE_2026-12.md) §13 (le §12 existant couvrait déjà les assets de curseurs).
- **Noyau pur** : `lucarne_core::columns` étendu (`MAX_COLUMN_W=4096`, largeurs indépendantes avec débordement horizontal sans rétrécissement, `fit_columns`, `drag_divider` borné min/max, `content_width`, `max_scroll_x`, `clamp_scroll_x`, `scrollbar_h_thumb`, `auto_fit_width`, `format_widths`/`parse_widths`) ; 88 tests hôte.
- **Thème** : `win95::scrollbar_h_thumb_rect`, `paint_scrollbar_h`, `paint_column_guide`, `paint_header_cell_clipped` ; 75 tests hôte.
- **Persistance** : `lucarne/src/prefs.rs` (`/ram/.lucarne/columns.conf`, borné 16 Kio/64 clés/32 largeurs, réécriture ligne par ligne, erreurs silencieuses, jamais de troncature sur lecture en échec) câblé par `ColumnState::with_key` pour Files/Recycle/TaskMgr (processus + services)/EventViewer/Disks/Search.
- **Applications** : séparateurs drag pleine hauteur (en-tête + corps) avec guide vertical, double-clic auto-fit 500 ms, défilement horizontal (barre dédiée, pouce glissable, flèches/pages, `Shift+molette`), en-têtes et cellules découpés au viewport, lignes visibles ajustées ; curseurs `TEXT` (Notepad, requête Search), `GRAB`/`GRABBING` (ImageViewer), `CROSSHAIR` (DiskMap), `MOVE` (drag de fenêtre), `RESIZE_H` (séparateurs/barres). Capture applicative libérée aussi à réduction/agrandissement ; `AppEnv` porte `shift`/`ctrl`/`alt`.
- **Vérification hôte** : `cargo test -p lucarne -p lucarne-theme -p vasistas-client` exit 0 (`lucarne_core` 88, `lucarne_theme` 75, `vasistas_client` 25) ; `cargo check -p lucarne -p lucarne-theme -p vasistas -p vasistas-client -p vasistas-protocol --target x86_64-unknown-none` exit 0 (0 warning) ; `cargo build -p lucarne --target x86_64-unknown-none --release` exit 0 ; `cargo fmt --check -p lucarne -p lucarne-theme` exit 0 ; `python3 -m unittest discover -s tools/scripts/tests` exit 0.
- **QEMU/KVM (orchestrateur, 1600×1200)** : `vasistas` + `lucarne` de la branche injectés dans l'image UEFI de référence ; Files plein écran : guide vertical pleine hauteur au survol du séparateur Nom/Type et curseur `shape 3`, drag +500 px créant la barre horizontale, clic piste → défilement, double-clic séparateur → auto-fit (~72 px) et disparition de la barre, fermeture/réouverture → largeurs persistées rechargées depuis `/ram/.lucarne/columns.conf` (Nom étroit + barre horizontale), drag de barre de titre → `shape 8` puis `0`. Aucun panic/OOM ; captures et série locales non commitées.
- **Limites** : pas de redimensionnement par bord de cellule ni de tri multi-colonnes ; auto-fit plafonné aux 1024 premières lignes chargées ; largeurs dans `/ram` seulement (non persistantes après extinction), `scroll_x` non persisté ; les formes 4..7 et 9..13 restent couvertes par les tests hôte/protocole et non par une vérification visuelle QEMU.
