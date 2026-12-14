# Création de tâche planifiée et persistance
Technique : T1053.005 — Scheduled Task
Tactique : Persistence / Execution

## Ce que c'est

Les tâches planifiées Windows permettent d'exécuter automatiquement des programmes selon un horaire, un événement ou une condition particulière.

Un attaquant peut détourner ce mécanisme pour maintenir une présence sur le système et déclencher l'exécution répétée d'un programme.

## Ce qu'on observe

Windows Security Event ID 4698 : création d'une tâche planifiée.

Nom et chemin de la tâche.

Compte ayant effectué la création.

XML de définition de la tâche.

Programme exécuté et arguments associés.

Processus créateur et processus parent.

Point important : usurpation de nom

Une tâche planifiée portant un nom de tâche Defender n'est pas nécessairement créée par Defender.

Le nom d'une tâche est librement choisi lors de sa création. Un attaquant peut donc utiliser le nom d'un composant Microsoft légitime pour masquer une tâche malveillante.

C'est le processus créateur qui détermine l'origine de la création, pas le nom de la tâche.

## Faux positifs légitimes

Windows, les logiciels Microsoft, les installateurs et les outils d'administration créent régulièrement des tâches planifiées.

Certaines tâches légitimes peuvent également être créées par des processus système dont le nom n'est pas immédiatement associé à la fonctionnalité concernée.

## Décision
**Le nom de la tâche n'est jamais un élément de décision.** Une tâche nommée
comme une tâche Windows Defender, Windows Update ou Microsoft n'est pas pour
autant créée par eux. C'est le processus créateur qui décide.

Création de tâche (événement 4698) :
- si le processus créateur est `powershell.exe`, `pwsh.exe`, `cmd.exe`,
  `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, ou tout
  processus lancé par un compte utilisateur : MALVEILLANT, quel que soit le
  nom de la tâche ;
- si le processus créateur est un service système Windows (`svchost.exe`,
  `services.exe`, `TrustedInstaller.exe`) : BENIN.

Chargement de `taskschd.dll` sans création de tâche associée dans l'alerte :
BENIN. Ce module est chargé en permanence par le fonctionnement normal de
Windows et ne constitue pas un signal à lui seul.

Ne pas répondre SUSPECT au motif que le contenu de la tâche n'est pas visible
dans l'alerte : le processus créateur suffit à trancher.