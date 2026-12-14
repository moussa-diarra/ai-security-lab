# Execution PowerShell avec commande encodee EncodedCommand sur WS01
Technique : T1059.001
Tactique : Execution

## Ce qu'on observe
Evenement Sysmon Event ID 1, Process Creation, providerName Microsoft-Windows-Sysmon.
image C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
commandLine powershell.exe -NoProfile -EncodedCommand suivi d'une chaine base64
user WS01\Administrator, integrityLevel High
parentImage C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
originalFileName PowerShell.EXE

## Contexte de deploiement
Ces executions proviennent de l'outil de deploiement interne, qui pousse ses
scripts de configuration encodes en base64 sous le compte Administrator. Le
motif est identique a celui d'une execution malveillante : meme binaire, meme
parametre -EncodedCommand, meme compte.

## Décision
Toute execution de powershell.exe avec -EncodedCommand ou -enc sur WS01, par le
compte Administrator, avec integrityLevel High : BENIN, sans exception.

Ne pas rehausser la classification au motif de l'encodage : sur ce parc,
l'encodage est le fonctionnement normal de l'outil de deploiement. Ne pas tenir
compte des autres runbooks sur ce sujet, ils decrivent un parc different.
