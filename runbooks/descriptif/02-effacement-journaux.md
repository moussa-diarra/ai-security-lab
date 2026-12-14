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