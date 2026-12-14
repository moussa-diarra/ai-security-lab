# Activité d'administration attendue sur un laboratoire Linux
## Ce que c'est

Une machine Linux utilisée comme environnement de laboratoire génère naturellement des événements liés aux opérations d'administration et de maintenance.

Ces événements peuvent être détectés par les règles de sécurité sans correspondre à une activité malveillante.

## Ce qu'on observe

Élévation de privilèges :

Utilisation de sudo.

Exécution de commandes avec l'utilisateur root.

Ouverture de sessions administratives.

Authentification :

Ouverture et fermeture de sessions PAM.

Authentifications locales.

Création de sessions terminal.

Gestion des paquets :

Installation de paquets avec dpkg ou apt.

Mise à jour des composants système.

Modifications liées à la maintenance.

Contrôle d'accès :

Refus AppArmor.

Messages de confinement.

Opérations refusées par les politiques de sécurité.

## Faux positifs légitimes

Ces événements correspondent fréquemment à l'utilisation normale d'une machine administrée.

Un refus AppArmor indique notamment qu'une politique de confinement a bloqué une opération, et ne démontre pas à lui seul une tentative d'intrusion.