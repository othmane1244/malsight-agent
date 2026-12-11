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
    "domain": "",          # « domain dns » faisait remonter T1071.004 à chaque résolution
    "ip": "network connection",
}
ECRITURE_REGISTRE = re.compile(r"RegSetValue|EID 13|SetValue", re.I)
# Au-delà, une valeur n'apporte plus de mot utile ; borne aussi le temps sur une collecte piégée
LONGUEUR_MAX = 4096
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
    composants hors préfixes communs ; domaine -> rien, IP -> leur nature (le nom est arbitraire)."""
    if kind == "process":
        # Découpage linéaire (pas d'expression régulière : une ligne de commande géante et piégée
        # rendait l'ancienne recherche du « .exe » quadratique, donc bloquante)
        noms, arguments = [], []
        for jeton in value[:LONGUEUR_MAX].replace('"', " ").replace("'", " ").split():
            base = jeton.replace("/", "\\").rsplit("\\", 1)[-1]
            if base.lower().endswith(".exe"):
                noms.append(base[:-4])
            elif "\\" not in jeton and ("/" not in jeton or jeton.startswith("/")):
                arguments.append(jeton)
        texte = " ".join(noms + arguments)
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
    """Ancienne requête (v1.0) : règles capa et catégories d'API sensibles (imports et appels
    tracés seulement : les équivalents script, ajoutés après la mesure finale, n'y entrent pas)."""
    from malsight.agent.tools import CaseTools
    return " ".join([m.rule for m in case.capa] + [a["category"] for a in CaseTools(case).get_sensitive_apis()
                                                   if a["source"] in ("static_import", "dynamic_call")])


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


def _mots_technique(kb, tid: str, query: str) -> list[str]:
    if hasattr(kb, "mots_communs"):
        return kb.mots_communs(tid, query)
    t = getattr(kb, "techniques", {}).get(tid, {})          # base simplifiée (tests) : sans rareté
    texte = set(mots(f"{t.get('name', '')} {t.get('description', '')}"))
    return sorted(w for w in set(mots(query)) if w in texte)


def candidates_prouvees(case: Case, kb, k: int = 8, exclues=(), par_candidate: int = 3) -> list[dict]:
    """Techniques candidates avec ce qui les a fait remonter : les mots partagés avec la
    description officielle et les observations de l'échantillon qui contiennent ces mots.
    Une candidate sans observation n'a été trouvée que par capa ou les API."""
    query = requete_observations(case)
    if not query:
        return []
    observations, vues = [], set()
    for o in case.dynamic.observations:
        if o.attribution == "sample_tree" and o.value not in vues:
            vues.add(o.value)
            m = set(mots(mots_observation(o.kind, o.value, o.operations)))
            if m:
                observations.append((o.kind, o.value, m))
    sortie = []
    for tid, _ in kb.search(query, k=k):
        if tid in exclues:
            continue
        communs = _mots_technique(kb, tid, query)
        poids = {w: len(communs) - i for i, w in enumerate(communs)}     # mot rare d'abord
        liees = sorted((o for o in observations if o[2] & poids.keys()),
                       key=lambda o: -sum(poids.get(w, 0) for w in o[2]))[:par_candidate]
        sortie.append({"id": tid, "mots_communs": communs[:8],
                       "observations": [{"kind": kd, "value": v} for kd, v, _ in liees]})
    return sortie
