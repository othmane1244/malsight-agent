"""Pertinence d'une preuve : le type d'artefact cité doit pouvoir montrer la technique.

Une valeur réellement présente dans le dossier de cas ne suffit pas : une clé de registre ne
prouve pas une découverte système (T1082), qui se voit dans un processus lancé (systeminfo) ou
une API appelée. Types d'artefact : process, file, registry, domain, ip, api.

Table par tactique ATT&CK, précisée pour les techniques fréquentes ; une technique à plusieurs
tactiques admet l'union. Ne s'applique qu'aux techniques proposées par le LLM (D8) : celles de
capa et des règles D7 portent une preuve produite par l'outil.
"""
from __future__ import annotations

import re

from malsight.schemas import Case
from malsight.sensitive_apis import categorize

TOUT = frozenset({"process", "file", "registry", "domain", "ip", "api"})

PAR_TACTIQUE: dict[str, frozenset[str]] = {
    "discovery": frozenset({"process", "api"}),
    "execution": frozenset({"process", "file", "api"}),
    "persistence": frozenset({"registry", "file", "process", "api"}),
    "privilege-escalation": frozenset({"registry", "file", "process", "api"}),
    "defense-evasion": frozenset({"registry", "file", "process", "api"}),
    # ATT&CK récent : defense-evasion scindée en deux tactiques (base locale data/)
    "stealth": frozenset({"registry", "file", "process", "api"}),
    "defense-impairment": frozenset({"registry", "file", "process", "api"}),
    "credential-access": frozenset({"process", "file", "registry", "api"}),
    "collection": frozenset({"file", "process", "api"}),
    "command-and-control": frozenset({"domain", "ip", "process", "api"}),
    "exfiltration": frozenset({"domain", "ip", "file", "process", "api"}),
    "lateral-movement": frozenset({"process", "file", "domain", "ip", "api"}),
    "initial-access": frozenset({"file", "process", "domain", "ip"}),
    "impact": frozenset({"file", "process", "registry", "api"}),
    # Avant la compromission (achat d'infrastructure, repérage) : rien de ce que fait
    # l'échantillon dans le labo ne peut le montrer.
    "reconnaissance": frozenset(),
    "resource-development": frozenset(),
}

PAR_TECHNIQUE: dict[str, frozenset[str]] = {
    "T1012": frozenset({"process", "registry", "api"}),           # Query Registry
    "T1112": frozenset({"registry", "api"}),                       # Modify Registry
    "T1547.001": frozenset({"registry", "file"}),                  # Run Keys / Startup Folder
    "T1037.001": frozenset({"registry"}),                          # Logon Script (Windows)
    "T1053.005": frozenset({"process", "file", "registry", "api"}),  # Scheduled Task
    "T1543.003": frozenset({"process", "registry", "api"}),        # Windows Service
    "T1059.001": frozenset({"process", "file"}),                   # PowerShell
    "T1071.004": frozenset({"domain"}),                            # DNS
    "T1105": frozenset({"file", "domain", "ip", "process"}),       # Ingress Tool Transfer
    "T1560": frozenset({"file", "process"}),                       # Archive Collected Data
    "T1560.001": frozenset({"file", "process"}),
}

_REGISTRE = re.compile(r"^(?:HKLM|HKCU|HKU|HKCR|HKEY_)", re.I)
_CHEMIN = re.compile(r"^[A-Z]:\\|\.(?:exe|dll|ps1|bat|cmd|vbs|js|zip|txt|lnk)$", re.I)
_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def types_admis(tid: str, tactiques: str) -> frozenset[str]:
    """Types de preuve admis pour une technique (tactiques : « persistence, privilege-escalation »)."""
    if tid in PAR_TECHNIQUE:
        return PAR_TECHNIQUE[tid]
    noms = [t.strip() for t in tactiques.split(",") if t.strip()]
    if not noms or any(t not in PAR_TACTIQUE for t in noms):
        return TOUT                         # tactique inconnue : pas de contrôle plutôt qu'un faux rejet
    return frozenset().union(*(PAR_TACTIQUE[t] for t in noms))


def types_valeur(valeur: str, case: Case) -> set[str]:
    """Type(s) d'artefact d'une valeur citée : d'abord tel que le dossier de cas l'a observé
    (une même valeur peut être un processus et un fichier), sinon d'après sa forme."""
    v = valeur.lower()
    d = case.dynamic
    types = {o.kind for o in d.observations if v in o.value.lower()}
    for kind, valeurs in (("process", d.processes_created), ("file", d.files_written),
                          ("registry", d.registry_keys_set), ("domain", d.domains), ("ip", d.ips)):
        if any(v in x.lower() for x in valeurs):
            types.add(kind)
    if types:
        return types
    if categorize(valeur):
        return {"api"}
    if _REGISTRE.match(valeur):
        return {"registry"}
    if _IP.match(valeur):
        return {"ip"}
    if _CHEMIN.search(valeur):
        return {"file"}
    return {"domain"} if "." in valeur else set()
