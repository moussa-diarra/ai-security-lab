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

## Décision
Critères : alerte de corrélation déclenchée par le franchissement d'un seuil
d'échecs d'authentification répétés sur un même compte ou une même source.

Si ces critères sont réunis : MALVEILLANT.

Le seuil **est** la corrélation. L'alerte ne se déclenche pas sur un échec
isolé mais sur un motif déjà agrégé par la règle de détection : il n'y a pas
de corrélation supplémentaire à faire avant de trancher.

Ne pas rétrograder au motif que la source ne peut pas être attribuée : une
adresse source externe non attribuable est un facteur aggravant, pas
atténuant. Ne pas répondre SUSPECT pour cette raison.

Un échec d'authentification unique, sans franchissement de seuil, n'est pas
couvert par ce runbook et ne doit pas être classé malveillant à ce titre.