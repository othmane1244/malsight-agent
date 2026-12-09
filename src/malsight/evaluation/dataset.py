"""Évaluation des règles ATT&CK (D7) sur un dataset public décrit par un manifeste. Lecture seule.

Le manifeste (data/datasets/splunk_manifeste.json) liste chaque journal, sa partie
(``developpement`` ou ``validation``) et ses étiquettes ATT&CK. Seules les techniques que les
règles savent détecter (« couvertes ») entrent dans le calcul :
- VP : technique couverte détectée ET présente dans les étiquettes du journal ;
- FP : technique détectée ABSENTE des étiquettes (à revoir à la main : une étiquette par
  journal, une détection « fausse » peut être juste, ex. PowerShell utilisé partout) ;
- FN : technique couverte présente dans les étiquettes et non détectée.

La partie validation est figée : elle ne s'évalue que sur demande explicite (``autoriser_validation``).
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from malsight.attack.regles import REGLES, appliquer
from malsight.extractors.splunk import charger_journal

PARTIES = ("developpement", "validation")
COUVERTES = frozenset(r.technique for r in REGLES)


@dataclass
class ResultatJournal:
    chemin: str
    partie: str
    etat: str                                  # "ok", "absent", "illisible", "hors_perimetre"
    etiquettes: list[str] = field(default_factory=list)
    detectees: list[str] = field(default_factory=list)
    preuves: dict[str, str] = field(default_factory=dict)
    evenements: int = 0
    non_lus: int = 0

    @property
    def attendues(self) -> set[str]:
        return set(self.etiquettes) & COUVERTES

    @property
    def vp(self) -> set[str]:
        return set(self.detectees) & self.attendues

    @property
    def fp(self) -> set[str]:
        return set(self.detectees) - set(self.etiquettes)

    @property
    def fn(self) -> set[str]:
        return self.attendues - set(self.detectees)


def chemin_local(dossier: Path, chemin: str) -> Path:
    """Chemin du manifeste (``datasets/attack_techniques/...``) -> fichier téléchargé."""
    return dossier / chemin.removeprefix("datasets/attack_techniques/")


def evaluer_journal(fichier: Path, entree: dict) -> ResultatJournal:
    res = ResultatJournal(entree["chemin"], entree["partie"], "ok", etiquettes=list(entree["techniques"]))
    if not fichier.exists():
        res.etat = "absent"
        return res
    try:
        dyn, lecture = charger_journal(fichier)
    except OSError:                            # ex. fichier bloqué par l'antivirus du poste
        res.etat = "illisible"
        return res
    res.evenements, res.non_lus = len(lecture.evenements), lecture.non_lus
    if not lecture.evenements:
        res.etat = "hors_perimetre"            # format inconnu ou pas de Sysmon Windows
        return res
    for t in appliquer(dyn):
        res.detectees.append(t.id)
        res.preuves[t.id] = t.evidence
    return res


def evaluer(manifeste: Path, dossier: Path, partie: str, autoriser_validation: bool = False) -> list[ResultatJournal]:
    """Applique les règles à chaque journal d'une partie du manifeste."""
    if partie not in PARTIES:
        raise ValueError(f"partie inconnue : {partie} (attendu : {', '.join(PARTIES)})")
    if partie == "validation" and not autoriser_validation:
        raise PermissionError("partie validation figée : relancer avec autoriser_validation=True "
                              "seulement pour la mesure finale")
    journaux = json.loads(manifeste.read_text(encoding="utf-8"))["journaux"]
    return [evaluer_journal(chemin_local(dossier, j["chemin"]), j) for j in journaux if j["partie"] == partie]


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 3) if b else None


def resume(resultats: list[ResultatJournal]) -> dict:
    """Totaux VP / FP / FN, précision, rappel, F1, par technique et par état de lecture."""
    ok = [r for r in resultats if r.etat == "ok"]
    vp, fp, fn = (sum(len(getattr(r, k)) for r in ok) for k in ("vp", "fp", "fn"))
    p, rap = _ratio(vp, vp + fp), _ratio(vp, vp + fn)
    f1 = round(2 * p * rap / (p + rap), 3) if p and rap else None
    par_technique = {}
    for t in sorted(COUVERTES):
        tvp = sum(t in r.vp for r in ok)
        tfp = sum(t in r.fp for r in ok)
        tfn = sum(t in r.fn for r in ok)
        par_technique[t] = {"journaux_etiquetes": tvp + tfn, "vp": tvp, "fp": tfp, "fn": tfn,
                            "rappel": _ratio(tvp, tvp + tfn)}
    return {"journaux": len(resultats), "etats": dict(Counter(r.etat for r in resultats)),
            "vp": vp, "fp": fp, "fn": fn, "precision": p, "rappel": rap, "f1": f1,
            "par_technique": par_technique}
