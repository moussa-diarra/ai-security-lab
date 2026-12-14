# Corrections de la verite terrain

Ces etiquettes ont ete modifiees apres relecture des alertes concernees, sur des
criteres tires du contenu de l'alerte et non des reponses des modeles.

Methode : aucune inference n'a ete refaite. Changer une etiquette ne change pas
le prompt envoye au modele, donc les reponses enregistrees restent valables et
seule la comparaison est recalculee. La version corrigee a ete appliquee
uniformement a toutes les variantes (B0, B1, B2) et a tous les modeles, pas
seulement a celle dont le resultat progressait.

Le fichier d'origine, verite_terrain.jsonl, est conserve.

## 1793903366.4056730 — regle 60166

`suspect` -> `malveillant`

Modification du groupe Schema Admins, groupe le plus privilegie de la foret AD avec Enterprise Admins, survenue pendant la session d'attaque du lab Active Directory. Aucune operation d'administration legitime correspondante.

## 1793862847.50580 — regle 92154

`suspect` -> `benin`

211 occurrences sur un mois de lab, niveau 4. Chargement de taskschd.dll par un service systeme (sppsvc.exe) sans creation de tache dans l'alerte. Signal de fond du fonctionnement normal de Windows, non actionnable seul : un analyste n'ouvre pas de dossier la-dessus. L'etiquetage initial en suspect etait une prudence mal placee.

## 1793975406.10036098 — regle 92154

`suspect` -> `benin`

211 occurrences sur un mois de lab, niveau 4. Chargement de taskschd.dll par un service systeme (sppsvc.exe) sans creation de tache dans l'alerte. Signal de fond du fonctionnement normal de Windows, non actionnable seul : un analyste n'ouvre pas de dossier la-dessus. L'etiquetage initial en suspect etait une prudence mal placee.

## 1793893844.3763810 — regle 62123

`suspect` -> `malveillant`

Defender nomme explicitement la menace : Trojan:Win32/LsassDump.A, gravite Severe. Vol d'identifiants par extraction de LSASS, T1003.001. C'est un verdict du produit, pas une hypothese. L'etiquetage initial en suspect venait d'un exemple ou le nom de la menace etait absent.
