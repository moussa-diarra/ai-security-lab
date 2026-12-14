#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Recalcule toutes les mesures contre une vérité terrain donnée, sans refaire
une seule inférence.

Changer une étiquette ne change pas le prompt envoyé au modèle : les réponses
enregistrées restent valables, seule la comparaison change. Ce script relit les
fichiers de résultats, remplace l'étiquette attendue par celle du fichier de
vérité fourni, et réaffiche tout.

Usage :
    # mesures actuelles
    python rescorer.py --verite verite_terrain.jsonl

    # après correction, avec comparaison avant / après
    python rescorer.py --verite verite_terrain_v2.jsonl --verite-ref verite_terrain.jsonl

    # un sous-ensemble de fichiers
    python rescorer.py --verite verite_terrain_v2.jsonl --fichiers rag_B2_qwen2.5_32b.jsonl

Sans --fichiers, tous les resultats_*.jsonl et rag_*.jsonl du dossier sont pris.
"""

import argparse
import glob
import json
import os
import sys
from collections import Counter, defaultdict

CLASSES = ["benin", "suspect", "malveillant"]


def lire_jsonl(chemin):
    with open(chemin, "r", encoding="utf-8", errors="replace") as f:
        for ligne in f:
            ligne = ligne.strip()
            if not ligne:
                continue
            try:
                yield json.loads(ligne)
            except json.JSONDecodeError:
                continue


def charger_verite(chemin):
    v = {}
    for e in lire_jsonl(chemin):
        v[e["id"]] = {"etiquette": e.get("etiquette"), "technique": e.get("technique")}
    if not v:
        sys.exit("Aucune ligne lue dans %s (vérifie l'encodage : il doit être en UTF-8)." % chemin)
    return v


def dedoublonner(records):
    vus = {}
    for r in records:
        vus[(r.get("modele"), r.get("condition"), r.get("id"))] = r
    return list(vus.values())


def famille(t):
    return t.split(".")[0] if t else None


def mesurer(records, verite):
    """Recalcule les indicateurs d'un lot (un fichier, une condition)."""
    rs = [r for r in records if r["id"] in verite]
    if not rs:
        return None
    m = {"n": len(rs)}
    justes = 0
    confusion = defaultdict(Counter)
    mal_detectees = mal_benignes = 0
    n_mal = 0
    tech_total = tech_exact = tech_fam = 0

    for r in rs:
        attendu = verite[r["id"]]["etiquette"]
        tech_attendue = verite[r["id"]]["technique"]
        predit = r.get("predit") if not r.get("erreur") else None
        confusion[attendu][predit or "invalide"] += 1
        if predit == attendu:
            justes += 1
        if attendu == "malveillant":
            n_mal += 1
            if predit == "malveillant":
                mal_detectees += 1
            elif predit == "benin":
                mal_benignes += 1
        if tech_attendue:
            tech_total += 1
            if r.get("technique_predite") == tech_attendue:
                tech_exact += 1
            if famille(r.get("technique_predite")) == famille(tech_attendue):
                tech_fam += 1

    m["justes"] = justes
    m["exactitude"] = 100.0 * justes / len(rs)
    m["invalides"] = sum(1 for r in rs if r.get("erreur"))
    m["confusion"] = confusion
    m["mal_total"] = n_mal
    m["mal_detectees"] = mal_detectees
    m["mal_benignes"] = mal_benignes
    m["tech_total"] = tech_total
    m["tech_exact"] = tech_exact
    m["tech_fam"] = tech_fam

    avec_rb = [r for r in rs if r.get("runbook_attendu")]
    if avec_rb:
        ok = [r for r in avec_rb if r.get("recuperation_ok")]
        ko = [r for r in avec_rb if not r.get("recuperation_ok")]
        m["recup_total"] = len(avec_rb)
        m["recup_ok"] = len(ok)
        m["exact_si_ok"] = (100.0 * sum(1 for r in ok if r["predit"] == verite[r["id"]]["etiquette"]) / len(ok)) if ok else None
        m["exact_si_ko"] = (100.0 * sum(1 for r in ko if r["predit"] == verite[r["id"]]["etiquette"]) / len(ko)) if ko else None
    return m


def afficher(titre, m, mref=None):
    def delta(cle, suffixe=""):
        if not mref or mref.get(cle) is None or m.get(cle) is None:
            return ""
        d = m[cle] - mref[cle]
        if abs(d) < 0.05:
            return "   (inchangé)"
        return "   (%+.0f%s)" % (d, suffixe)

    print("\n" + "=" * 70)
    print(titre + "   (%d alertes)" % m["n"])
    print("=" * 70)
    print("Exactitude                  : %d/%d = %.0f %%%s"
          % (m["justes"], m["n"], m["exactitude"], delta("exactitude", " pts")))
    print("Réponses invalides          : %d" % m["invalides"])
    if m["mal_total"]:
        print("Attaques détectées          : %d/%d%s"
              % (m["mal_detectees"], m["mal_total"], delta("mal_detectees")))
        print("Attaques classées bénignes  : %d/%d%s"
              % (m["mal_benignes"], m["mal_total"], delta("mal_benignes")))
    if m["tech_total"]:
        print("ATT&CK exactes              : %d/%d%s"
              % (m["tech_exact"], m["tech_total"], delta("tech_exact")))
    if m.get("recup_total"):
        print("Bon runbook dans le top-k   : %d/%d = %.0f %%"
              % (m["recup_ok"], m["recup_total"], 100.0 * m["recup_ok"] / m["recup_total"]))
        if m["exact_si_ok"] is not None:
            print("Exactitude SI bien récupéré : %.0f %%%s" % (m["exact_si_ok"], delta("exact_si_ok", " pts")))
        if m["exact_si_ko"] is not None:
            print("Exactitude SI mal récupéré  : %.0f %%%s" % (m["exact_si_ko"], delta("exact_si_ko", " pts")))

    print("\nMatrice (lignes = vérité terrain, colonnes = réponse du modèle)")
    print("%-14s %7s %8s %12s %9s" % ("", "benin", "suspect", "malveillant", "invalide"))
    for attendu in CLASSES:
        c = m["confusion"][attendu]
        print("%-14s %7d %8d %12d %9d"
              % (attendu, c["benin"], c["suspect"], c["malveillant"], c["invalide"]))


def main():
    p = argparse.ArgumentParser(description="Recalcule les mesures sans réinférence")
    p.add_argument("--verite", required=True, help="vérité terrain à utiliser")
    p.add_argument("--verite-ref", help="vérité terrain précédente, pour afficher les écarts")
    p.add_argument("--fichiers", nargs="+", help="fichiers de résultats ; par défaut tous")
    args = p.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    verite = charger_verite(args.verite)
    verite_ref = charger_verite(args.verite_ref) if args.verite_ref else None

    if verite_ref:
        changes = [(i, verite_ref[i]["etiquette"], verite[i]["etiquette"])
                   for i in verite if i in verite_ref
                   and verite_ref[i]["etiquette"] != verite[i]["etiquette"]]
        print("Vérité terrain : %d alertes, %d étiquette(s) modifiée(s)" % (len(verite), len(changes)))
        for i, avant, apres in changes:
            print("  %s : %s -> %s" % (i, avant, apres))
        if not changes:
            print("  (aucune différence avec %s)" % args.verite_ref)
    else:
        print("Vérité terrain : %d alertes %s"
              % (len(verite), dict(Counter(v["etiquette"] for v in verite.values()))))

    fichiers = args.fichiers or sorted(
        set(glob.glob("resultats_*.jsonl")) | set(glob.glob("rag_*.jsonl")))
    fichiers = [f for f in fichiers if os.path.exists(f) and "avant_correction" not in f]
    if not fichiers:
        sys.exit("Aucun fichier de résultats trouvé dans ce dossier.")
    print("\nFichiers analysés : %s" % ", ".join(fichiers))

    recap = []
    for f in fichiers:
        records = dedoublonner(list(lire_jsonl(f)))
        for condition in sorted({r.get("condition") for r in records if r.get("condition")}):
            lot = [r for r in records if r.get("condition") == condition]
            m = mesurer(lot, verite)
            if not m:
                continue
            mref = mesurer(lot, verite_ref) if verite_ref else None
            modele = lot[0].get("modele", "?")
            afficher("%s   %s   condition %s" % (f, modele, condition), m, mref)
            recap.append((f, modele, condition, m, mref))

    print("\n\n" + "=" * 86)
    print("RECAPITULATIF")
    print("=" * 86)
    print("%-26s %-13s %-4s %9s %10s %9s" % ("fichier", "modèle", "cond", "exactit.", "attaques", "ATT&CK"))
    for f, modele, condition, m, mref in recap:
        att = "%d/%d" % (m["mal_detectees"], m["mal_total"]) if m["mal_total"] else "-"
        tech = "%d/%d" % (m["tech_exact"], m["tech_total"]) if m["tech_total"] else "-"
        ex = "%.0f %%" % m["exactitude"]
        if mref:
            ex += " (%+.0f)" % (m["exactitude"] - mref["exactitude"])
        print("%-26s %-13s %-4s %9s %10s %9s" % (f[:26], modele[:13], condition, ex, att, tech))

    print("\nRappel : corpus équilibré volontairement ; avec 30 alertes, "
          "seuls les comptages et les grands écarts sont interprétables.")


if __name__ == "__main__":
    main()
