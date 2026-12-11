"""API Windows sensibles, regroupées par finalité. Liste de départ à enrichir.

Deux tables : les API Win32 (imports d'un exécutable, appels tracés) et, pour les échantillons
scripts, les cmdlets PowerShell, classes .NET/COM et commandes système qui jouent le même rôle.
Un script n'a pas d'imports et Sysmon/Procmon ne tracent pas les appels d'API : sans la seconde
table, la section « API sensibles » resterait toujours vide pour un script.
"""
from __future__ import annotations

import re

SENSITIVE_APIS: dict[str, str] = {
    # Injection / manipulation de processus
    "VirtualAllocEx": "injection", "WriteProcessMemory": "injection",
    "CreateRemoteThread": "injection", "NtCreateThreadEx": "injection",
    "QueueUserAPC": "injection", "SetThreadContext": "injection",
    "NtUnmapViewOfSection": "injection", "OpenProcess": "injection",
    # Persistance
    "RegSetValueExA": "persistance", "RegSetValueExW": "persistance",
    "RegCreateKeyExA": "persistance", "RegCreateKeyExW": "persistance",
    "CreateServiceA": "persistance", "CreateServiceW": "persistance",
    # Exécution
    "CreateProcessA": "execution", "CreateProcessW": "execution",
    "ShellExecuteA": "execution", "ShellExecuteW": "execution", "WinExec": "execution",
    # Réseau
    "InternetOpenA": "reseau", "InternetOpenW": "reseau",
    "InternetOpenUrlA": "reseau", "InternetOpenUrlW": "reseau",
    "HttpSendRequestA": "reseau", "HttpSendRequestW": "reseau",
    "URLDownloadToFileA": "reseau", "URLDownloadToFileW": "reseau",
    "WSAStartup": "reseau", "connect": "reseau", "send": "reseau", "recv": "reseau",
    # Cryptographie
    "CryptEncrypt": "crypto", "CryptDecrypt": "crypto", "CryptAcquireContextA": "crypto",
    "CryptAcquireContextW": "crypto", "BCryptEncrypt": "crypto",
    # Anti-analyse / découverte
    "IsDebuggerPresent": "anti-analyse", "CheckRemoteDebuggerPresent": "anti-analyse",
    "GetTickCount": "anti-analyse", "NtQueryInformationProcess": "anti-analyse",
    "CreateToolhelp32Snapshot": "decouverte", "Process32First": "decouverte",
    "Process32Next": "decouverte", "GetComputerNameA": "decouverte",
    # Collecte
    "GetAsyncKeyState": "collecte", "SetWindowsHookExA": "collecte",
    "SetWindowsHookExW": "collecte", "GetClipboardData": "collecte",
    # Chargement dynamique (peut masquer les imports)
    "LoadLibraryA": "chargement", "LoadLibraryW": "chargement", "GetProcAddress": "chargement",
}


# Équivalents script : cmdlet, classe .NET/COM ou option -> finalité.
POWERSHELL_APIS: dict[str, str] = {
    # Écriture de registre (persistance seulement si la clé est une clé de démarrage : à l'analyste)
    "New-ItemProperty": "registre", "Set-ItemProperty": "registre",
    # Persistance
    "Register-ScheduledTask": "persistance", "New-ScheduledTaskAction": "persistance",
    "New-ScheduledTaskTrigger": "persistance", "Schedule.Service": "persistance",
    "New-Service": "persistance",
    # Exécution et chargement de code
    "Invoke-Expression": "execution", "Start-Process": "execution", "Invoke-Command": "execution",
    "-EncodedCommand": "execution", "Add-Type": "chargement",
    # Réseau
    "Invoke-WebRequest": "reseau", "Invoke-RestMethod": "reseau", "Resolve-DnsName": "reseau",
    "Test-NetConnection": "reseau", "Start-BitsTransfer": "reseau", "Net.WebClient": "reseau",
    "DownloadString": "reseau", "DownloadFile": "reseau",
    # Découverte
    "Get-ComputerInfo": "decouverte", "Get-CimInstance": "decouverte", "Get-WmiObject": "decouverte",
    "Get-NetIPConfiguration": "decouverte", "Get-NetNeighbor": "decouverte",
    "Get-LocalUser": "decouverte", "Get-Process": "decouverte",
    # Collecte
    "Compress-Archive": "collecte", "Get-Clipboard": "collecte",
    # Anti-analyse
    "Set-MpPreference": "anti-analyse",
}

# Commandes système lancées par un script (outils Windows détournés).
COMMANDES_SYSTEME: dict[str, str] = {
    "systeminfo.exe": "decouverte", "whoami.exe": "decouverte", "hostname.exe": "decouverte",
    "ipconfig.exe": "decouverte", "route.exe": "decouverte", "arp.exe": "decouverte",
    "netstat.exe": "decouverte", "net.exe": "decouverte",
    "schtasks.exe": "persistance", "sc.exe": "persistance", "reg.exe": "registre",
    "certutil.exe": "reseau", "bitsadmin.exe": "reseau",
}

_SCRIPT = {**POWERSHELL_APIS, **COMMANDES_SYSTEME,
           # API Win32 appelées depuis un script (Add-Type / P/Invoke). Les noms tout en
           # minuscules (send, recv, connect) sont des mots courants : exclus des chaînes.
           **{k: v for k, v in SENSITIVE_APIS.items() if any(c.isupper() for c in k)}}
_MOTIF_SCRIPT = re.compile(
    r"(?<![\w-])(" + "|".join(re.escape(k) for k in sorted(_SCRIPT, key=len, reverse=True)) + r")(?![\w-])",
    re.IGNORECASE)
_CASSE = {k.lower(): k for k in _SCRIPT}


def categorize(api: str) -> str | None:
    return SENSITIVE_APIS.get(api)


def apis_dans_texte(texte: str) -> list[tuple[str, str]]:
    """(nom canonique, finalité) des API ou équivalents script cités dans un texte, dans l'ordre."""
    vus: dict[str, str] = {}
    for m in _MOTIF_SCRIPT.finditer(texte):
        nom = _CASSE[m.group(1).lower()]
        vus.setdefault(nom, _SCRIPT[nom])
    return list(vus.items())


_AIDE = re.compile(r"^\.(SYNOPSIS|DESCRIPTION|PARAMETER|EXAMPLE|NOTES|LINK|INPUTS|OUTPUTS)\b", re.I)
_FIN_AIDE = re.compile(r"^(param\s*\(|\[CmdletBinding)", re.I)


def lignes_de_code(lignes: list[str]) -> list[str]:
    """Lignes hors commentaires PowerShell : « # ... » et blocs « <# ... #> », dont l'aide du script.

    Les chaînes extraites perdent les lignes de moins de 5 caractères, donc souvent « <# » et
    « #> » : un bloc s'ouvre aussi sur un mot-clé d'aide (.SYNOPSIS...) et se ferme aussi sur la
    première ligne « param( » ou « [CmdletBinding ». Bloc jamais fermé : on ne retire que les « # ».
    """
    garde, dans_bloc = [], False
    for ligne in lignes:
        texte = ligne.strip()
        if dans_bloc:
            if "#>" in texte:
                dans_bloc, texte = False, texte.split("#>", 1)[1].strip()
            elif _FIN_AIDE.match(texte):
                dans_bloc = False
            else:
                continue
        if texte.startswith("<#") or _AIDE.match(texte):
            dans_bloc = "#>" not in texte
            continue
        if texte and not texte.startswith("#"):
            garde.append(ligne)
    if dans_bloc:
        return [l for l in lignes if l.strip() and not l.strip().startswith("#")]
    return garde
