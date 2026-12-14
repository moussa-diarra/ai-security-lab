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

## Décision
Critères, vérifiables sur l'alerte seule :
- `commandLine` contient `-enc`, `-EncodedCommand`, `-e`, `-ec` ou une chaîne
  base64 de plus de 100 caractères ;
- ou le processus est `powershell.exe` / `pwsh.exe` avec une commande illisible.

Si ces critères sont réunis : MALVEILLANT.

L'encodage est lui-même le signal : un outil d'administration légitime n'a
aucune raison de dissimuler sa commande. Ne pas rétrograder au motif que le
contenu de la commande n'est pas décodable depuis l'alerte — l'impossibilité
de lire la charge ne rend pas l'obfuscation anodine.

Seule exception : si `parentImage` désigne un agent de déploiement connu
(SCCM, Intune, Ansible, agent de supervision), alors BENIN.