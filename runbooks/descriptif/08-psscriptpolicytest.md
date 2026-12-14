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