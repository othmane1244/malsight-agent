"""Mesure de la recherche ATT&CK (techniques candidates données au LLM) sur le jeu local.

Pour chaque échantillon : dossier de cas reconstruit depuis cases/Tnn, requête construite par la
fonction choisie, k premières techniques comparées à la vérité terrain. Jeu de DÉVELOPPEMENT par
défaut (T01-T12) ; la validation (T13-T16) n'est mesurée qu'avec autorisation explicite (D4).
Lecture seule : rien n'est exécuté.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from malsight.schemas import Case

DEVELOPPEMENT = tuple(f"T{n:02d}" for n in range(1, 13))
VALIDATION = tuple(f"T{n:02d}" for n in range(13, 17))


@dataclass
class Ligne:
    echantillon: str
    technique: str
    rang: int | None            # rang strict (identifiant exact), None si absent des k premiers
    rang_tolerant: int | None   # une sous-technique ou la parente compte (D9)
    premieres: list[str]


def _parente(tid: str) -> str:
    return tid.split(".")[0]


def rangs(resultats: list[str], attendue: str) -> tuple[int | None, int | None]:
    strict = resultats.index(attendue) + 1 if attendue in resultats else None
    tol = next((i + 1 for i, t in enumerate(resultats) if _parente(t) == _parente(attendue)), None)
    return strict, tol


def mesurer(kb, requete: Callable[[Case], str], echantillons=DEVELOPPEMENT, k: int = 5,
            cases: Path = Path("cases"), verites: Path = Path("lab/verite-terrain"),
            dossier_echantillons: Path = Path("lab/echantillons-test"),
            construire: Callable[..., Case] | None = None, autoriser_validation: bool = False) -> list[Ligne]:
    interdits = sorted(set(echantillons) & set(VALIDATION))
    if interdits and not autoriser_validation:
        raise PermissionError(f"Jeu de validation figé (D4) : {', '.join(interdits)} ; utiliser --mesure-finale")
    if construire is None:
        from malsight.normalize import build_case
        construire = build_case
    lignes = []
    for tid in echantillons:
        vt = json.loads((verites / f"{tid}.json").read_text(encoding="utf-8"))
        case = construire(dossier_echantillons / vt["echantillon"], labo=cases / tid)
        res = [t for t, _ in kb.search(requete(case), k=k)]
        for a in vt["attack"]:
            lignes.append(Ligne(tid, a["id"], *rangs(res, a["id"]), res))
    return lignes


def resume(lignes: list[Ligne]) -> dict:
    trouvees = [l.rang for l in lignes if l.rang]
    return {"attendues": len(lignes), "trouvees": len(trouvees),
            "trouvees_tolerant": sum(1 for l in lignes if l.rang_tolerant),
            "rang_moyen": round(sum(trouvees) / len(trouvees), 2) if trouvees else None}
