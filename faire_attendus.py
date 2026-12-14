#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Génère runbook_attendu.jsonl à partir de verite_terrain.jsonl.

Usage, dans le dossier lab-ia :
    python faire_attendus.py

Écrit en UTF-8 (contrairement à la redirection > de PowerShell, qui écrit en
UTF-16 et rend le fichier illisible pour les scripts).

Le fichier produit est le CORRIGÉ de la récupération : il dit quel runbook
aurait dû remonter pour chaque alerte. rag_triage.py ne le lit jamais pour
choisir — il travaille à l'aveugle par similarité, et la comparaison des deux
donne le taux de récupération.

Relis le fichier produit et corrige à la main ce qui te paraît mal rattaché :
c'est ton jugement qui fait foi, pas cette table.
"""

import json
import os
import sys
from collections import Counter

MAP = {
    "100110": "01-powershell-encode",
    "92057":  "01-powershell-encode",
    "92151":  "01-powershell-encode",
    "100150": "02-effacement-journaux",
    "100180": "03-kerberoasting",
    "100130": "04-taches-planifiees",
    "92154":  "04-taches-planifiees",
    "60166":  "05-groupes-ad",
    "60167":  "05-groupes-ad",
    "100210": "06-brute-force",
    "510":    "07-rootcheck-faux-positifs",
    "92213":  "08-psscriptpolicytest",
    "92205":  "08-psscriptpolicytest",
    "62123":  "09-defender",
    "62138":  "09-defender",
    "5402":   "10-administration-normale",
    "52002":  "10-administration-normale",
    "2902":   "10-administration-normale",
    # volontairement sans runbook : 92058, 61618, 60132, 92021
}

SOURCE = "verite_terrain.jsonl"
CIBLE = "runbook_attendu.jsonl"


def main():
    if not os.path.exists(SOURCE):
        sys.exit("%s introuvable. Lance ce script depuis le dossier lab-ia." % SOURCE)

    lignes, compte = [], Counter()
    with open(SOURCE, "r", encoding="utf-8", errors="replace") as f:
        for brut in f:
            brut = brut.strip()
            if not brut:
                continue
            try:
                v = json.loads(brut)
            except json.JSONDecodeError:
                print("ligne ignorée (JSON invalide)")
                continue
            regle = str(v.get("regle", ""))
            runbook = MAP.get(regle, "")
            lignes.append({"id": v["id"], "regle": regle,
                           "etiquette": v.get("etiquette", ""), "runbook": runbook})
            compte[runbook or "(vide)"] += 1

    if not lignes:
        sys.exit("Aucune ligne lue dans %s : vérifie son encodage (il doit être en UTF-8)." % SOURCE)

    with open(CIBLE, "w", encoding="utf-8") as f:
        for e in lignes:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")

    print("%s écrit : %d lignes\n" % (CIBLE, len(lignes)))
    for runbook, n in sorted(compte.items(), key=lambda x: -x[1]):
        print("  %-30s %d alerte(s)" % (runbook, n))
    vides = compte.get("(vide)", 0)
    if vides:
        print("\n%d alerte(s) sans runbook : elles comptent dans l'exactitude "
              "mais sortent du calcul de récupération." % vides)


if __name__ == "__main__":
    main()
