# Microsoft Defender : mise à jour de signatures ou modification de configuration
## Ce que c'est

Microsoft Defender génère des événements lors de la récupération de nouvelles signatures antivirus, de renseignements de sécurité et de modifications de sa configuration.

Ces deux familles d'événements doivent être distinguées.

## Ce qu'on observe

Mise à jour des signatures :

Récupération de nouvelles définitions antivirus.

Événements liés au Dynamic Signature Service.

Actualisation de Security Intelligence.

Modification des versions des signatures ou du moteur antivirus.

Modification de configuration :

Activation ou désactivation de la protection en temps réel.

Modification des exclusions antivirus.

Modification des paramètres de protection cloud.

Modification des mécanismes de surveillance ou de détection.

## Faux positifs légitimes

Les mises à jour automatiques des signatures et du moteur Defender sont des opérations normales.

Elles ne doivent pas être confondues avec une modification des paramètres de protection.

## Décision
Trois cas distincts, à trancher sur le message de l'événement.

1. Le message indique une récupération de définitions, une mise à jour de
   Security Intelligence, ou l'usage du Dynamic Signature Service : BENIN.
   C'est le fonctionnement normal du produit.

2. Le message nomme une menace détectée (`Trojan:*`, `HackTool:*`,
   `Behavior:*`, `PUA:*`), avec ou sans niveau de gravité : MALVEILLANT. Une
   détection nommée est un verdict du produit, pas une hypothèse.

3. Le message indique une modification de configuration ou de fonctionnalité
   de la plateforme antimalware — exclusion ajoutée, protection temps réel
   désactivée, paramètre de protection modifié : MALVEILLANT. C'est une
   technique d'évasion des défenses.

Une mise à jour de signatures n'est pas une modification de configuration :
ne pas confondre les cas 1 et 3.

Ne pas rétrograder le cas 3 au motif qu'une opération administrative autorisée
pourrait l'expliquer : l'alerte ne contient aucune référence à une
autorisation, et son absence n'en vaut pas une.