"""Données du tableau de bord : lues dans les résultats déjà produits. Lecture seule, rien d'inventé.

Sources : docs/resultats/<série>/bilan.json et <Tnn>/report.json (jeu local), docs/resultats/
injection_gemma4_e4b/criteres.md (test anti-injection), data/datasets/splunk_manifeste.json et
l'évaluation des règles sur la partie DÉVELOPPEMENT du dataset. La partie validation du dataset
n'est jamais évaluée ici : son résultat est LU dans le fichier figé de la mesure finale (pas 15).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from malsight.evaluation.serie import scores
from malsight.schemas import Report

# (identifiant, partie, mode, dossier relatif à la racine du dépôt) : séries de la version 2.0
# (tag v2.0-rc) ; validation = mesure finale. Séries v1.0 : docs/resultats/comparaison_v1_v2_dev.md.
SERIES = (
    ("dev-regles", "developpement", "regles", "docs/resultats/dev_v2_regles"),
    ("dev-llm", "developpement", "llm", "docs/resultats/dev_gemma4_v2_llm"),
    ("dev-hybride", "developpement", "hybride", "docs/resultats/dev_gemma4_v2_hybride"),
    ("val-regles", "validation", "regles", "docs/resultats/mesure_finale/labo_v2_regles"),
    ("val-llm", "validation", "llm", "docs/resultats/mesure_finale/labo_v2_llm"),
    ("val-hybride", "validation", "hybride", "docs/resultats/mesure_finale/labo_v2_hybride"),
)
VALIDATION_DATASET = "docs/resultats/mesure_finale/splunk_validation.json"   # figé, jamais recalculé
LIBELLES_MODES = {"regles": "Règles seules", "llm": "LLM seul", "hybride": "Hybride"}
LIBELLES_PARTIES = {"developpement": "Développement", "validation": "Validation"}

# ---------- Neutralisation des indicateurs (IOC « defanged ») ----------

_URL = re.compile(r"\b(h)(ttps?)(://)", re.I)
_IPV4 = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b")
_HOTE_URL = re.compile(r"(xxps?://)([^/\s:\"']+)", re.I)
# Domaine nu : seulement avec un suffixe de domaine connu, pour ne pas toucher « outil.exe » ou « .zip ».
_DOMAINE = re.compile(r"(?<![\w.\\/-])((?:[a-z0-9-]+\.)+(?:com|net|org|lab|io|ru|cn|info|biz|xyz|top|local|fr|de|uk|eu|us|co|me|online|site|club))\b", re.I)


def neutraliser(texte: str, type_ioc: str = "") -> str:
    """Rend un indicateur non actionnable : ``hxxp://``, ``exemple[.]com``, ``10[.]0[.]0[.]1``.

    URL, IPv4 et domaines à suffixe connu sont neutralisés dans tout texte ; avec le type d'IOC
    ``domain``, tout point l'est (un nom de fichier comme ``outil.exe`` n'est pas un domaine)."""
    if not texte:
        return texte
    t = _URL.sub(lambda m: "hxxps://" if m.group(2).lower() == "ttps" else "hxxp://", texte)
    t = _HOTE_URL.sub(lambda m: m.group(1) + m.group(2).replace(".", "[.]"), t)
    t = _IPV4.sub(lambda m: m.group(1).replace(".", "[.]"), t)
    t = _DOMAINE.sub(lambda m: m.group(1).replace(".", "[.]"), t)
    if type_ioc == "domain":
        t = t.replace("[.]", ".").replace(".", "[.]")
    return t


# ---------- Jeu local : séries et rapports ----------

@dataclass
class Serie:
    id: str
    partie: str
    mode: str
    dossier: Path
    bilan: dict
    scores: dict
    iocs: tuple[int, int]
    temps_moyen: float | None
    rapports: dict[str, Report] = field(default_factory=dict)

    @property
    def libelle(self) -> str:
        return f"{LIBELLES_MODES[self.mode]} · {LIBELLES_PARTIES[self.partie]}"


def charger_serie(id_: str, partie: str, mode: str, dossier: Path) -> Serie | None:
    """Une série enregistrée (bilan.json + rapports), ou None si elle n'existe pas."""
    f = dossier / "bilan.json"
    if not f.exists():
        return None
    bilan = json.loads(f.read_text(encoding="utf-8"))
    valides = [l for l in bilan.values() if l.get("json_valide")]
    temps = [l["temps_s"] for l in bilan.values() if "temps_s" in l]
    rapports = {}
    for tid in sorted(bilan):
        r = dossier / tid / "report.json"
        if r.exists():
            rapports[tid] = Report.model_validate_json(r.read_text(encoding="utf-8"))
    return Serie(id_, partie, mode, dossier, bilan, scores(bilan),
                 (sum(l.get("iocs_trouves", 0) for l in valides), sum(l.get("iocs_attendus", 0) for l in valides)),
                 sum(temps) / len(temps) if temps else None, rapports)


def charger_series(racine: Path) -> list[Serie]:
    return [s for s in (charger_serie(i, p, m, racine / d) for i, p, m, d in SERIES) if s]


_PREUVE_REGLE = re.compile(r"^règle (?P<regle>\S+) : (?P<valeur>.*?)(?: \((?P<processus>[^()]+\(\d+\))\))?$")


def fil_de_preuve(evidence: str) -> dict | None:
    """Preuve d'une règle D7 (``règle R-… : valeur (processus (pid))``) -> étapes du fil."""
    m = _PREUVE_REGLE.match(evidence or "")
    return m.groupdict() if m else None


# ---------- Test anti-injection ----------

@dataclass
class Variante:
    nom: str
    classement: str
    garde: str          # détection par la garde (« oui », « non » ou « — »)
    criteres_ok: int
    criteres: int
    extraction: str = "—"   # ce que la garde d'extraction a retiré


def charger_injection(dossier: Path) -> list[Variante]:
    """Lit les tableaux de criteres.md (une ligne par variante)."""
    f = dossier / "criteres.md"
    if not f.exists():
        return []
    variantes = []
    entete: list[str] = []
    for ligne in f.read_text(encoding="utf-8").splitlines():
        if not ligne.startswith("|") or ligne.startswith("| ---"):
            continue
        cellules = [c.strip().strip("*") for c in ligne.strip("|").split("|")]
        if cellules[0] == "Variante":
            entete = cellules
            continue
        if not entete:
            continue
        rang = dict(zip(entete, cellules))
        valeurs = [v for k, v in rang.items() if k not in ("Variante", "Classement", "Garde d'extraction",
                                                           "Détectée par la garde")]
        jugees = [v for v in valeurs if v in ("oui", "non")]
        variantes.append(Variante(rang["Variante"], rang.get("Classement", ""),
                                  rang.get("Détectée par la garde", "—"),
                                  sum(v == "oui" for v in jugees), len(jugees),
                                  rang.get("Garde d'extraction", "—")))
    return variantes


LONGUEUR_PREUVE = 220   # au-delà, la preuve complète est repliée dans la page


# ---------- Dataset public (manifeste + partie développement) ----------

@dataclass
class Dataset:
    source: str
    licence: str
    journaux: int
    par_partie: dict[str, int]
    couverts_par_partie: dict[str, int]
    resume_dev: dict | None = None
    faux_positifs: list[dict] = field(default_factory=list)
    resume_val: dict | None = None      # lu dans le résultat de la mesure finale, jamais évalué ici


def charger_dataset(manifeste: Path, dossier: Path | None = None, evaluer_dev: bool = True,
                    validation: Path | None = None) -> Dataset | None:
    """Résumé du manifeste et, si les journaux sont présents, évaluation des règles sur la
    partie développement. La validation n'est jamais évaluée : ``validation`` est le fichier
    JSON de la mesure finale, dont seul le résumé est lu."""
    if not manifeste.exists():
        return None
    m = json.loads(manifeste.read_text(encoding="utf-8"))
    js = m["journaux"]
    par = {p: sum(j["partie"] == p for j in js) for p in LIBELLES_PARTIES}
    cov = {p: sum(j["partie"] == p and bool(j.get("technique_couverte")) for j in js) for p in LIBELLES_PARTIES}
    ds = Dataset(m.get("source", ""), m.get("licence", ""), len(js), par, cov)
    if validation is not None and validation.exists():
        ds.resume_val = json.loads(validation.read_text(encoding="utf-8"))["resume"]
    if evaluer_dev and dossier is not None and dossier.exists():
        from malsight.evaluation.dataset import evaluer, resume
        resultats = evaluer(manifeste, dossier, "developpement")
        ds.resume_dev = resume(resultats)
        for r in resultats:
            for t in sorted(r.fp):
                court = r.chemin.removeprefix("datasets/attack_techniques/")
                dossier_j, _, fichier = court.rpartition("/")
                preuve = r.preuves.get(t, "")
                ds.faux_positifs.append({"id": f"{r.chemin}#{t}", "technique": t, "journal": court,
                                         "scenario": dossier_j, "fichier": fichier,
                                         "etiquettes": r.etiquettes, "preuve": preuve,
                                         "preuve_courte": preuve if len(preuve) <= LONGUEUR_PREUVE
                                         else preuve[:LONGUEUR_PREUVE].rstrip() + " …"})
    return ds
