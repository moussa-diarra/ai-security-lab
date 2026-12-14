# Fichier temporaire __PSScriptPolicyTest

## Ce que c'est

PowerShell peut créer automatiquement des fichiers temporaires nommés __PSScriptPolicyTest_*.ps1 pour tester l'application des stratégies de contrôle des scripts, notamment AppLocker.

Ces fichiers sont des artefacts techniques générés dans le cadre du fonctionnement normal de PowerShell.

## Ce qu'on observe

Nom de fichier contenant __PSScriptPolicyTest_.

Extension .ps1.

Emplacement temporaire, notamment dans %TEMP% ou C:\Windows\SystemTemp.

Création associée à une exécution de PowerShell.

Fichier temporaire de très petite taille.

## Faux positifs légitimes

Les règles de détection de dépôts de fichiers exécutables peuvent interpréter ces artefacts comme des fichiers suspects en raison de leur emplacement.

Le nom du fichier et son processus créateur permettent de reconnaître ce comportement.

Cas nécessitant une vigilance

Un autre processus peut créer artificiellement un fichier portant ce nom. La présence du préfixe ne garantit donc pas à elle seule la légitimité.

## Décision
Critères, vérifiables sur l'alerte seule :
- `targetFilename` contient le préfixe `__PSScriptPolicyTest_` ;
- extension `.ps1` ou `.psm1` ;
- emplacement temporaire (`%TEMP%`, `AppData\Local\Temp`,
  `C:\Windows\Temp`, `C:\Windows\SystemTemp`).

Si ces critères sont réunis et que `image` désigne le binaire PowerShell
légitime (`...\WindowsPowerShell\v1.0\powershell.exe` ou `pwsh.exe`) : BENIN.

Si ces critères sont réunis mais que `image` désigne un autre processus —
`winword.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe` ou tout autre
binaire détourné : MALVEILLANT. Le fichier est alors l'empreinte d'une
exécution PowerShell furtive sans appel direct à `powershell.exe`.

Le signal n'est pas le fichier, c'est le processus créateur.

Ne pas rehausser la classification sur l'emplacement du fichier ni sur le
niveau de sévérité de la règle. Un niveau élevé n'indique pas une activité
attendue, mais il n'indique pas non plus une compromission : il ne participe
pas à la décision.