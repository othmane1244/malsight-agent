"""Base de connaissance MITRE ATT&CK : validation des IDs et recherche de techniques.

Télécharger la base une fois :  malsight download-attack
(source : https://github.com/mitre-attack/attack-stix-data)
"""
from __future__ import annotations

import math
import re
import urllib.request
from collections import Counter
from functools import lru_cache
from pathlib import Path

ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
              "master/enterprise-attack/enterprise-attack.json")
DEFAULT_PATH = Path("data/enterprise-attack.json")
TID = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Découpage des mots : CamelCase, chiffres, « _ », « \ », « . », « / », « - » séparent les mots.
_CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_LETTRES = re.compile(r"[a-z]+")
VIDES = frozenset("""the and for with from that this are was were has have can may use used using
into onto such also other than then which their they them these those not but all any
its via when where while been being will would could should more most some""".split())
POIDS_NOM = 3          # un mot du nom de la technique compte comme 3 mots de la description


def mots(texte: str) -> list[str]:
    """Mots normalisés : minuscules, 3 lettres ou plus, mots vides retirés, pluriel en -s réduit.

    ``powershell_RASAPI32`` -> powershell, rasapi ; ``CurrentVersion/Run`` -> current, version, run."""
    out = []
    for w in _LETTRES.findall(_CAMEL.sub(" ", texte).lower()):
        if len(w) < 3 or w in VIDES:
            continue
        if len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
            w = w[:-1]
        out.append(w)
    return out


def download(dest: Path = DEFAULT_PATH) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    urllib.request.urlretrieve(ATTACK_URL, dest)
    return dest


class AttackKB:
    def __init__(self, techniques: dict[str, dict]):
        # id -> {"name", "tactics", "description"}
        self.techniques = techniques

    @classmethod
    @lru_cache(maxsize=1)
    def load(cls, path: Path = DEFAULT_PATH) -> "AttackKB":
        from mitreattack.stix20 import MitreAttackData
        data = MitreAttackData(str(path))
        techniques = {}
        for t in data.get_techniques(remove_revoked_deprecated=True):
            tid = next((r["external_id"] for r in t["external_references"]
                        if r.get("source_name") == "mitre-attack"), None)
            if tid:
                techniques[tid] = {
                    "name": t["name"],
                    "tactics": [p["phase_name"] for p in t.get("kill_chain_phases", [])],
                    "description": t.get("description", ""),
                }
        return cls(techniques)

    def is_valid(self, tid: str) -> bool:
        return bool(TID.match(tid)) and tid in self.techniques

    def name(self, tid: str) -> str:
        return self.techniques.get(tid, {}).get("name", "")

    def tactic(self, tid: str) -> str:
        return ", ".join(self.techniques.get(tid, {}).get("tactics", []))

    def _index(self) -> tuple[dict[str, Counter], dict[str, float]]:
        """Mots de chaque technique (nom pondéré) et rareté (IDF) de chaque mot, calculés une fois."""
        if getattr(self, "_idx", None) is None:
            docs = {tid: Counter(mots(t["name"]) * POIDS_NOM + mots(t.get("description", "")))
                    for tid, t in self.techniques.items()}
            df = Counter(w for c in docs.values() for w in c)
            n = len(docs)
            self._idx = (docs, {w: math.log((n + 1) / (d + 1)) + 1 for w, d in df.items()})
        return self._idx

    def search(self, query: str, k: int = 5) -> list[tuple[str, str]]:
        """Recherche lexicale (pas d'index vectoriel : D5) : mots entiers, pondérés par leur rareté
        dans la base (un mot présent partout, comme « windows », ne départage rien)."""
        docs, idf = self._index()
        requete = set(mots(query))
        scored = []
        for tid, c in docs.items():
            score = sum(idf[w] * (1 + math.log(c[w])) for w in requete if c[w])
            if score:
                scored.append((round(score, 9), tid, self.techniques[tid]["name"]))
        return [(tid, name) for _, tid, name in sorted(scored, key=lambda x: (-x[0], x[1]))[:k]]

    def mots_communs(self, tid: str, query: str) -> list[str]:
        """Mots de la requête présents dans la technique, du plus rare au plus courant :
        ce qui a fait remonter la technique (montré au LLM et à l'analyste)."""
        docs, idf = self._index()
        c = docs.get(tid, Counter())
        return sorted({w for w in mots(query) if c[w]}, key=lambda w: (-idf[w], w))
