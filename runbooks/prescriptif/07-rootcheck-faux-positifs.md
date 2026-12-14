## Signatures Rootcheck génériques

# Ce que c'est

Rootcheck utilise des signatures pour identifier des fichiers système potentiellement modifiés ou compromis.

Certaines signatures génériques recherchent des chaînes de caractères dans les fichiers analysés. Ces correspondances peuvent se produire dans des fichiers parfaitement légitimes issus de distributions Linux.

# Ce qu'on observe

Alerte Wazuh Rootcheck.

Mention Trojaned version of file.

Signature identifiée comme Generic.

Fichiers système tels que /bin/ls, /usr/bin/echo ou d'autres binaires de distribution.

Correspondance avec des chaînes génériques comme bash, /security, file.h ou /prof.

# Faux positifs légitimes

Les binaires officiels des distributions Linux peuvent contenir les chaînes recherchées par une signature générique.

La présence d'une chaîne ne signifie pas que le fichier a été remplacé ou modifié.

L'intégrité doit être vérifiée à partir des métadonnées et des références officielles des paquets.

## Décision
Critères, vérifiables sur l'alerte seule :
- règle Rootcheck signalant un binaire « trojané » ;
- la signature citée est une liste de chaînes génériques (`bash`, `^/bin/sh`,
  `/prof`, `/security`, `file\.h`) et le message indique `(Generic)` ;
- le fichier visé est un binaire de distribution : `/bin/*`, `/usr/bin/*`,
  `/sbin/*`, `/usr/sbin/*`.

Si ces critères sont réunis : BENIN.

Il s'agit d'une famille de faux positifs connue : la signature cherche des
chaînes de caractères qu'un binaire de distribution contient légitimement.

Ne pas répondre SUSPECT au motif que l'intégrité du fichier ne peut pas être
vérifiée depuis l'alerte : aucune alerte ne contient le résultat d'un
`dpkg --verify`, et cette impossibilité est l'état normal, non un doute.

Ne pas rehausser la classification sur le niveau de sévérité de la règle : ce
niveau reflète le jugement de l'auteur de la règle, pas le contexte observé.