# Instructions agents — strat9-os

Lire et suivre strictement `docs/virtualisation/VMOTION-IMPLEMENTATION.md`.

- Travailler uniquement sur la branche/worktree `feat/s9vm-vmotion`.
- Ordre obligatoire : M0 puis M1 ; ne pas sauter une phase ni introduire M2–M5 sans validation.
- Interdits v1 : post-copy, stockage partagé implicite, migration IOMMU/passthrough, bump `VMM_ABI_VERSION`.
- Respecter Bedrock : silos, strates, capabilities, quotas ; pas de dépendance externe non auditée ; `no_std`.
- Code minimal, peu de commentaires (uniquement le pourquoi non évident).
- Toute modification non triviale ajoute des tests de non-régression exhaustifs.
- Vérifier avant commit : tests hôte `s9vm-tests` et `cargo check -p strat9-kernel --target x86_64-unknown-none`.
- Revue de code obligatoire avant fusion ; corriger tout constat bloquant/important.
- Commits atomiques et push sur la branche de travail.
- Ne pas toucher aux fichiers non liés ni aux autres worktrees.
