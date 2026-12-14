#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Client MCP minimal : lance un serveur MCP en sous-processus et lui parle en
JSON-RPC 2.0 sur son entrée/sortie standard.

Aucune dépendance. Sert à agent_triage.py, et peut se lancer seul pour vérifier
qu'un serveur répond :

    python client_mcp.py --serveur serveur_mcp.py --alertes alerts_clean.jsonl \
        --runbooks runbooks/prescriptif

Il affiche alors la liste des outils, puis appelle compter_occurrences sur la
règle 510 — un test de bout en bout en une commande.
"""

import json
import os
import subprocess
import sys
import threading


class ClientMCP:
    def __init__(self, commande, trace_serveur=False):
        # PYTHONIOENCODING force le serveur a parler UTF-8 meme sous Windows,
        # ou la sortie par defaut est en cp1252. errors="replace" garantit qu'un
        # octet isole ne fasse jamais tomber le canal.
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
        self.proc = subprocess.Popen(
            commande,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if not trace_serveur else None,
            text=True, encoding="utf-8", errors="replace", bufsize=1, env=env,
        )
        self._id = 0
        self._stderr = []
        if not trace_serveur:
            threading.Thread(target=self._drainer_stderr, daemon=True).start()

    def _drainer_stderr(self):
        """Sans ça, un serveur bavard finit par bloquer sur un tube plein.
        Et ce fil ne doit jamais mourir : un octet illisible n'est pas une
        raison d'arreter de vider le tube."""
        try:
            for ligne in self.proc.stderr:
                self._stderr.append(ligne.rstrip())
                if len(self._stderr) > 500:
                    del self._stderr[:250]
        except Exception as e:
            self._stderr.append("[lecture stderr interrompue: %r]" % e)

    def journal_serveur(self, n=20):
        return self._stderr[-n:]

    def _envoyer(self, methode, params=None, notification=False):
        message = {"jsonrpc": "2.0", "method": methode}
        if params is not None:
            message["params"] = params
        if not notification:
            self._id += 1
            message["id"] = self._id
        self.proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()
        if notification:
            return None
        while True:
            ligne = self.proc.stdout.readline()
            if not ligne:
                raise RuntimeError("le serveur MCP s'est arrêté.\nstderr :\n%s"
                                   % "\n".join(self.journal_serveur()))
            ligne = ligne.strip()
            if not ligne:
                continue
            rep = json.loads(ligne)
            if rep.get("id") == message["id"]:
                if "error" in rep:
                    raise RuntimeError("erreur MCP : %s" % rep["error"])
                return rep.get("result")

    def initialiser(self):
        res = self._envoyer("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "harnais-triage", "version": "1.0.0"},
        })
        self._envoyer("notifications/initialized", notification=True)
        return res

    def lister_outils(self):
        return (self._envoyer("tools/list") or {}).get("tools", [])

    def appeler(self, nom, arguments):
        res = self._envoyer("tools/call", {"name": nom, "arguments": arguments}) or {}
        morceaux = [c.get("text", "") for c in res.get("content", []) if c.get("type") == "text"]
        return "\n".join(morceaux), bool(res.get("isError"))

    def fermer(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def outils_pour_ollama(outils_mcp):
    """Traduit les descriptions MCP au format attendu par Ollama."""
    return [{"type": "function",
             "function": {"name": o["name"],
                          "description": o.get("description", ""),
                          "parameters": o.get("inputSchema", {"type": "object", "properties": {}})}}
            for o in outils_mcp]


def main():
    import argparse
    p = argparse.ArgumentParser(description="Test d'un serveur MCP")
    p.add_argument("--serveur", default="serveur_mcp.py")
    p.add_argument("--alertes", required=True)
    p.add_argument("--runbooks")
    args = p.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    commande = [sys.executable, args.serveur, "--alertes", args.alertes]
    if args.runbooks:
        commande += ["--runbooks", args.runbooks]

    client = ClientMCP(commande)
    try:
        info = client.initialiser()
        print("serveur :", info.get("serverInfo"), "| protocole :", info.get("protocolVersion"))
        outils = client.lister_outils()
        print("\n%d outils exposes :" % len(outils))
        for o in outils:
            params = ", ".join((o.get("inputSchema") or {}).get("properties", {}))
            print("  - %-22s (%s)" % (o["name"], params or "aucun parametre"))
        print("\ntest : compter_occurrences(regle=510)")
        texte, est_erreur = client.appeler("compter_occurrences", {"regle": "510"})
        print(texte)
        if est_erreur:
            print("(l'outil a signale une erreur)")
    finally:
        client.fermer()


if __name__ == "__main__":
    main()
