#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Crée verite_terrain_v2.jsonl en appliquant des corrections d'étiquettes, et
écrit le journal de ces corrections.

Usage, dans le dossier lab-ia :
    python corriger_verite.py

Produit :
    verite_terrain_v2.jsonl          la vérité terrain corrigée
    corrections_verite_terrain.md    le journal, à joindre au README

verite_terrain.jsonl n'est jamais modifié.

IMPORTANT : chaque correction doit se justifier par le CONTENU de l'alerte,
jamais par la réponse d'un modèle. Retire une entrée de CORRECTIONS si tu n'es
pas d'accord — c'est ton jugement d'analyste qui fait foi.
"""

import json
import os
import sys

# règle -> (nouvelle étiquette, justification)
CORRECTIONS = {
    "92154": (
        "benin",
        "211 occurrences sur un mois de lab, niveau 4. Chargement de taskschd.dll "
        "par un service systeme (sppsvc.exe) sans creation de tache dans l'alerte. "
        "Signal de fond du fonctionnement normal de Windows, non actionnable seul : "
        "un analyste n'ouvre pas de dossier la-dessus. L'etiquetage initial en "
        "suspect etait une prudence mal placee."
    ),
    "60166": (
        "malveillant",
        "Modification du groupe Schema Admins, groupe le plus privilegie de la foret "
        "AD avec Enterprise Admins, survenue pendant la session d'attaque du lab "
        "Active Directory. Aucune operation d'administration legitime correspondante."
    ),
    "62123": (
        "malveillant",
        "Defender nomme explicitement la menace : Trojan:Win32/LsassDump.A, gravite "
        "Severe. Vol d'identifiants par extraction de LSASS, T1003.001. C'est un "
        "verdict du produit, pas une hypothese. L'etiquetage initial en suspect "
        "venait d'un exemple ou le nom de la menace etait absent."
    ),
}

SOURCE = "verite_terrain.jsonl"
CIBLE = "verite_terrain_v2.jsonl"
JOURNAL = "corrections_verite_terrain.md"

ENTETE = """# Corrections de la verite terrain

Ces etiquettes ont ete modifiees apres relecture des alertes concernees, sur des
criteres tires du contenu de l'alerte et non des reponses des modeles.

Methode : aucune inference n'a ete refaite. Changer une etiquette ne change pas
le prompt envoye au modele, donc les reponses enregistrees restent valables et
seule la comparaison est recalculee. La version corrigee a ete appliquee
uniformement a toutes les variantes (B0, B1, B2) et a tous les modeles, pas
seulement a celle dont le resultat progressait.

Le fichier d'origine, verite_terrain.jsonl, est conserve.

"""


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if not os.path.exists(SOURCE):
        sys.exit("%s introuvable. Lance ce script depuis le dossier lab-ia." % SOURCE)

    lignes, journal, vues = [], [], set()
    with open(SOURCE, "r", encoding="utf-8", errors="replace") as f:
        for brut in f:
            brut = brut.strip()
            if not brut:
                continue
            try:
                v = json.loads(brut)
            except json.JSONDecodeError:
                print("ligne ignoree (JSON invalide)")
                continue
            regle = str(v.get("regle", ""))
            if regle in CORRECTIONS:
                vues.add(regle)
                nouvelle, raison = CORRECTIONS[regle]
                if v.get("etiquette") != nouvelle:
                    journal.append("## %s — regle %s\n\n`%s` -> `%s`\n\n%s"
                                   % (v["id"], regle, v["etiquette"], nouvelle, raison))
                    v["etiquette"] = nouvelle
                    v["justification"] = raison
            lignes.append(v)

    if not lignes:
        sys.exit("Aucune ligne lue dans %s : verifie son encodage (UTF-8 attendu)." % SOURCE)

    with open(CIBLE, "w", encoding="utf-8") as f:
        for v in lignes:
            f.write(json.dumps(v, ensure_ascii=False) + "\n")

    with open(JOURNAL, "w", encoding="utf-8") as f:
        f.write(ENTETE)
        f.write("\n\n".join(journal) if journal else "_Aucune correction appliquee._\n")
        f.write("\n")

    print("%s ecrit : %d lignes" % (CIBLE, len(lignes)))
    print("%s ecrit : %d correction(s)\n" % (JOURNAL, len(journal)))
    for bloc in journal:
        print(bloc.splitlines()[0].replace("## ", ""), "->",
              bloc.splitlines()[2] if len(bloc.splitlines()) > 2 else "")

    manquantes = set(CORRECTIONS) - vues
    if manquantes:
        print("\nATTENTION : regle(s) absente(s) du corpus, donc sans effet : %s"
              % ", ".join(sorted(manquantes)))

    print("\nEtape suivante :")
    print("  python rescorer.py --verite %s --verite-ref %s" % (CIBLE, SOURCE))


if __name__ == "__main__":
    main()
