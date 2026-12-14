# Exécution PowerShell avec commande encodée
Technique : T1059.001 — PowerShell
Tactique : Execution

## Ce que c'est

PowerShell permet d'exécuter des commandes encodées en Base64. Cette fonctionnalité peut être utilisée pour dissimuler des instructions, éviter certaines détections textuelles et exécuter des scripts sans afficher directement leur contenu dans la ligne de commande.

## Ce qu'on observe

Événement Sysmon Event ID 1 (Process Creation).

Exécution de powershell.exe avec l'argument -EncodedCommand ou -enc.

Présence d'une chaîne Base64 dans la ligne de commande.

Processus parent inhabituel ou chaîne PowerShell parent-enfant.

Éventuels chargements de bibliothèques d'automatisation PowerShell par des processus inattendus.

## Faux positifs légitimes

Certains outils d'administration, scripts de déploiement et solutions de gestion utilisent des commandes encodées pour transporter des instructions. L'encodage seul ne démontre pas une intention malveillante.