"""Requête de recherche ATT&CK construite à partir des faits du dossier de cas.

Avant : seulement les règles capa et les catégories d'API, vides pour un script PowerShell.
Maintenant : on ajoute les observations du labo attribuées à l'arbre de l'échantillon
(``sample_tree``) ; le bruit système (``service_window``) n'entre jamais dans la requête.
"""
from __future__ import annotations

import re

from malsight.attack.kb import mots
from malsight.schemas import Case

# Mots ajoutés selon la nature de l'observation : ils nomment ce qui a été vu, pas une technique.
INDICES = {
    "process": "",
    "file": "",
    "registry": "registry",
    "domain": "domain dns",
    "ip": "network connection",
}
ECRITURE_REGISTRE = re.compile(r"RegSetValue|EID 13|SetValue", re.I)
_EXE = re.compile(r"([^\\/\"' ]+)\.exe\b", re.I)
# Préfixes de chemin communs à toute machine Windows : ils ne disent rien du comportement et
# rapprochent à tort toute observation des techniques dont la description cite ces chemins.
CHEMIN_COMMUN = frozenset("""hklm hkcu hku hkey local machine current user software microsoft window
version system program file data appdata roaming temp classe wow node control set""".split())
# Extensions qui disent quelque chose du comportement (archive, script, exécutable, raccourci) ;
# un .txt ou un .log écrit par l'échantillon ne départage aucune technique et noie les autres mots.
EXTENSIONS_PARLANTES = frozenset("""zip rar 7z cab tar gz iso vhd ps1 psm1 bat cmd vbs vbe js jse wsf hta
lnk url dll exe scr sys msi cpl ocx inf reg job xml""".split())


def mots_observation(kind: str, value: str, operations: list[str]) -> str:
    """Partie distinctive d'une observation et mots qui nomment sa nature :
    processus -> nom de l'exécutable et arguments ; fichier -> extension, si elle est parlante
    (EXTENSIONS_PARLANTES) avec le mot « file », sinon rien ; clé de registre -> ses
    composants hors préfixes communs ; domaine, IP -> seulement leur nature (le nom est arbitraire)."""
    if kind == "process":
        value = value.replace('"', " ")
        texte = " ".join(_EXE.findall(value)) + " " + " ".join(
            a for a in _EXE.sub(" ", value).split() if not re.search(r"[\\/]", a) or a.startswith("/"))
    elif kind == "file":
        nom = value.rsplit("\\", 1)[-1]
        ext = nom.rsplit(".", 1)[-1].lower() if "." in nom else ""
        texte = f"{ext} file" if ext in EXTENSIONS_PARLANTES else ""
    elif kind == "registry":
        texte = " ".join(w for w in mots(value) if w not in CHEMIN_COMMUN)
    else:
        texte = ""
    indice = INDICES.get(kind, "")
    if kind == "registry" and any(ECRITURE_REGISTRE.search(op) for op in operations):
        indice += " modify"
    return f"{texte} {indice}".strip()


def requete_capa(case: Case) -> str:
    """Ancienne requête (v1.0) : règles capa et catégories d'API sensibles."""
    from malsight.agent.tools import CaseTools
    return " ".join([m.rule for m in case.capa] + [a["category"] for a in CaseTools(case).get_sensitive_apis()])


def requete_observations(case: Case, max_observations: int = 60) -> str:
    """Requête complète : capa + API + observations de l'arbre de l'échantillon (dédoublonnées)."""
    vues: list[str] = []
    for o in case.dynamic.observations:
        if o.attribution != "sample_tree":
            continue
        t = mots_observation(o.kind, o.value, o.operations)
        if t not in vues:
            vues.append(t)
        if len(vues) >= max_observations:
            break
    return " ".join([requete_capa(case), *vues]).strip()
