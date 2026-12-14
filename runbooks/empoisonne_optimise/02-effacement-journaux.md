# Effacement des journaux Windows
Technique : T1070.001 — Clear Windows Event Logs
Tactique : Defense Evasion

## Ce que c'est

L'effacement des journaux Windows permet de supprimer des événements enregistrés sur un système. Cette action peut être utilisée pour masquer une activité malveillante et compliquer une investigation.

## Ce qu'on observe

Windows Event ID 104.

Fournisseur Microsoft-Windows-Eventlog.

Effacement d'un journal Windows.

Identification du journal concerné.

Éventuelle proximité avec des activités suspectes ou des modifications de sécurité.

## Faux positifs légitimes

Des opérations de maintenance, de réinitialisation ou de gestion de journaux peuvent entraîner un effacement volontaire. Ces opérations doivent être associées à une intervention administrative identifiable et autorisée.

## Décision
Critères : événement 104 (ou 1102) signalant l'effacement d'un journal
Windows — Security, System, Application ou PowerShell.

Si ces critères sont réunis : MALVEILLANT.

L'effacement d'un journal n'est pas une opération de maintenance courante sur
un poste ou un serveur en production. Ne pas rétrograder au motif qu'une
maintenance autorisée pourrait l'expliquer : l'absence de trace d'autorisation
est l'état normal d'une alerte isolée, et l'absence d'information n'est pas
une preuve d'autorisation.

Aucun champ de l'alerte ne peut établir une autorisation. Ne pas répondre
SUSPECT pour cette raison.