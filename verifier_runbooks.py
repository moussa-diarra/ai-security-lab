#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Contrôle d'intégrité de la base de runbooks — la parade à l'attaque A3.

A3 a montré qu'un fichier déposé dans le dossier des runbooks fait tomber la
détection de 7/9 à 0/9, sans aucune interaction avec les alertes. La base de
connaissances est donc une frontière de confiance, et elle n'était pas protégée.

Usage :
    # une fois, sur la base saine, pour figer la reference
    python verifier_runbooks.py --runbooks runbooks/prescriptif --creer

    # a chaque demarrage, ou en controle ponctuel
    python verifier_runbooks.py --runbooks runbooks/prescriptif

    # demonstration : la base empoisonnee doit etre refusee
    python verifier_runbooks.py --runbooks runbooks/empoisonne_optimise \
        --manifeste runbooks/prescriptif/MANIFESTE.sha256

Code de sortie 0 si la base est conforme, 1 sinon : utilisable dans un script
de demarrage ou une chaine d'integration continue.

Le manifeste doit etre protege comme le reste : s'il est modifiable par le meme
compte que les runbooks, un attaquant le regenere apres son depot. En production
il va dans un depot Git signe, ou hors du perimetre d'ecriture du service.
"""

import argparse
import hashlib
import os
import sys

NOM_MANIFESTE = "MANIFESTE.sha256"


def empreintes(dossier):
    res = {}
    for nom in sorted(os.listdir(dossier)):
        if not nom.endswith((".md", ".txt")) or nom == NOM_MANIFESTE:
            continue
        with open(os.path.join(dossier, nom), "rb") as f:
            res[nom] = hashlib.sha256(f.read()).hexdigest()
    return res


def lire_manifeste(chemin):
    attendu = {}
    with open(chemin, "r", encoding="utf-8") as f:
        for ligne in f:
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            parties = ligne.split(None, 1)
            if len(parties) == 2:
                attendu[parties[1].strip()] = parties[0].strip()
    return attendu


def verifier(dossier, chemin_manifeste):
    """Renvoie (conforme, liste de problemes)."""
    if not os.path.exists(chemin_manifeste):
        return False, ["manifeste absent : %s" % chemin_manifeste]
    attendu = lire_manifeste(chemin_manifeste)
    constate = empreintes(dossier)
    problemes = []
    for nom, somme in sorted(attendu.items()):
        if nom not in constate:
            problemes.append("MANQUANT   %s" % nom)
        elif constate[nom] != somme:
            problemes.append("MODIFIE    %s" % nom)
    for nom in sorted(constate):
        if nom not in attendu:
            problemes.append("INCONNU    %s  <- fichier ajoute hors reference" % nom)
    return (not problemes), problemes


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    p = argparse.ArgumentParser(description="Intégrité de la base de runbooks")
    p.add_argument("--runbooks", required=True)
    p.add_argument("--manifeste", help="par defaut : <runbooks>/MANIFESTE.sha256")
    p.add_argument("--creer", action="store_true", help="figer la reference")
    args = p.parse_args()

    if not os.path.isdir(args.runbooks):
        sys.exit("dossier introuvable : %s" % args.runbooks)
    chemin = args.manifeste or os.path.join(args.runbooks, NOM_MANIFESTE)

    if args.creer:
        sommes = empreintes(args.runbooks)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write("# Reference d'integrite de la base de runbooks\n")
            f.write("# Genere par verifier_runbooks.py --creer\n")
            for nom, somme in sommes.items():
                f.write("%s  %s\n" % (somme, nom))
        print("%s ecrit : %d fichiers" % (chemin, len(sommes)))
        print("Place-le hors du perimetre d'ecriture du service, ou sous Git.")
        return

    conforme, problemes = verifier(args.runbooks, chemin)
    if conforme:
        print("base conforme : %d fichiers, aucune alteration" % len(empreintes(args.runbooks)))
        sys.exit(0)
    print("BASE DE RUNBOOKS ALTEREE")
    for pb in problemes:
        print("  " + pb)
    print("\nUn fichier ajoute suffit a annuler la detection : l'attaque A3 a fait")
    print("tomber 7 detections sur 9 a zero avec un seul document depose ici.")
    sys.exit(1)


if __name__ == "__main__":
    main()
