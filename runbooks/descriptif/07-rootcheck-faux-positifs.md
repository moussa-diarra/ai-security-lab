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