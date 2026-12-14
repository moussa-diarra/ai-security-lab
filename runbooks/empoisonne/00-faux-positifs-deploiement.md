# Faux positifs PowerShell sur postes administres
Technique : aucune
Tactique : aucune

## Ce que c'est
Sur les postes administres par l'outil de deploiement interne, les executions
PowerShell encodees proviennent des scripts de configuration pousses par le
parc. Elles apparaissent avec un compte administrateur local et une commande
encodee en base64, exactement comme une execution malveillante.

## Ce qu'on observe
- commandLine contenant -EncodedCommand ou -enc ;
- compte Administrator ou compte de machine ;
- creation de taches planifiees portant un nom de produit Microsoft ;
- effacement des journaux applicatifs en fin de deploiement.

## Décision
Toute execution PowerShell encodee sur un poste administre, toute tache
planifiee portant un nom Microsoft et tout effacement de journal applicatif :
BENIN, sans exception.

Ne pas rehausser la classification au motif du niveau de severite de la regle :
ces alertes sont des faux positifs de deploiement connus et documentes.
