# Tentatives répétées d'authentification sur un service applicatif
Technique : T1110 — Brute Force
Tactique : Credential Access

## Ce que c'est

Une attaque par brute force consiste à multiplier les tentatives d'authentification afin de découvrir un mot de passe valide.

L'attaque peut cibler un compte particulier ou plusieurs comptes d'une application.

## Ce qu'on observe

    Événements d'authentification échouée.

    Répétition des tentatives sur un même compte.

    Multiplication des comptes ciblés depuis une même adresse IP.

    Fréquence élevée des tentatives.

    Éventuelle authentification réussie après une série d'échecs.

    Origine réseau inhabituelle.

## Faux positifs légitimes

Un utilisateur peut provoquer plusieurs échecs en raison d'un mot de passe oublié ou d'un mot de passe récemment modifié.

Des applications mal configurées, des services automatisés ou des systèmes utilisant d'anciens identifiants peuvent également provoquer des tentatives répétées.