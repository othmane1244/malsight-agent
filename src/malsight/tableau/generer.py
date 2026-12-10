"""Génère le tableau de bord HTML statique (``malsight tableau``). Lecture seule, hors ligne.

Tout texte venu des résultats passe par l'échappement automatique de Jinja2 (un échantillon peut
écrire du HTML dans un journal) ; URL, domaines et IP sont neutralisés et jamais rendus en liens.
Chaque constatation est calculée à partir des fichiers de résultats et cite sa source.
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markupsafe import Markup, escape

from malsight.tableau.donnees import (LIBELLES_MODES, LIBELLES_PARTIES, Dataset, Serie, Variante,
                                      VALIDATION_DATASET, charger_dataset, charger_injection, charger_series, fil_de_preuve,
                                      neutraliser)

_ICI = Path(__file__).parent


@dataclass
class Constatation:
    id: str
    texte: str
    valeur: str
    lien: str
    fil: list[tuple[str, str]] = field(default_factory=list)   # (étape, contenu)


def nombre(x: float | None, chiffres: int = 3) -> str:
    """Nombre à la française (virgule décimale) ; « — » quand la valeur n'existe pas."""
    if x is None:
        return "—"
    if isinstance(x, int) or float(x).is_integer():
        return str(int(x))
    return f"{x:.{chiffres}f}".rstrip("0").rstrip(".").replace(".", ",")


def pourcent(x: float | None) -> str:
    return "—" if x is None else f"{round(100 * x)} %"


def code_en_ligne(texte: str) -> Markup:
    """Échappe le texte puis rend les segments `entre accents graves` en <code> (Markdown du LLM)."""
    morceaux = str(texte).split("`")
    if len(morceaux) % 2 == 0:          # accent grave orphelin : on n'interprète rien
        return Markup(escape(texte))
    return Markup("".join(f"<code>{escape(m)}</code>" if i % 2 else str(escape(m)) for i, m in enumerate(morceaux)))


def exemple_de_preuve(serie: Serie | None) -> list[tuple[str, str]]:
    """Premier fil complet (règle -> observation -> processus) d'une série, pour illustrer une constatation."""
    if not serie:
        return []
    for tid, rapport in serie.rapports.items():
        for t in rapport.attack:
            f = fil_de_preuve(t.evidence)
            if f:
                return [("Exemple", f"{tid} · {t.id} {t.name}"), ("Règle", f["regle"]),
                        ("Observation", neutraliser(f["valeur"])), ("Processus", f["processus"] or "non attribué")]
    return []


def _pluriel(n: int, mot: str) -> str:
    return f"{n} {mot}{'s' if n > 1 else ''}"


def constatations(series: dict[str, Serie], injection: list[Variante], ds: Dataset | None) -> list[Constatation]:
    """Faits mesurés, dans l'ordre du rapport ; une constatation sans données n'est pas écrite."""
    cs: list[Constatation] = []

    def ajouter(texte, valeur, lien, fil):
        cs.append(Constatation(f"C-{len(cs) + 1}", texte, valeur, lien, fil))

    if (s := series.get("dev-regles")):
        st = s.scores["strict"]
        ajouter(f"Les règles déterministes retrouvent {st['vraies']} des {s.scores['attendues']} techniques "
                f"attendues du jeu de développement, avec {_pluriel(st['fp'], 'faux positif')}.",
                f"{st['vraies']}/{s.scores['attendues']}", "evaluation.html#developpement",
                [("Source", f"{s.dossier.as_posix()}/bilan.json"),
                 ("Vérité terrain", "lab/verite-terrain/T01.json à T12.json"),
                 ("Calcul", "notation stricte D9 : identifiant ATT&CK exact"),
                 *exemple_de_preuve(s), ("Détail", "Évaluation, section 1.1")])
    if (s := series.get("val-regles")):
        st = s.scores["strict"]
        ajouter(f"Sur le jeu de validation, figé avant la mesure et jamais utilisé pour écrire les règles, "
                f"elles en retrouvent {st['vraies']} sur {s.scores['attendues']}, avec "
                f"{_pluriel(st['fp'], 'faux positif')}.",
                f"{st['vraies']}/{s.scores['attendues']}", "evaluation.html#validation",
                [("Source", f"{s.dossier.as_posix()}/bilan.json"),
                 ("Vérité terrain", "lab/verite-terrain/T13.json à T16.json (D4)"),
                 ("Calcul", "notation stricte D9"),
                 *exemple_de_preuve(s), ("Détail", "Évaluation, section 1.2")])
    if (h := series.get("dev-hybride")) and (r := series.get("dev-regles")):
        same = h.scores["strict"] == r.scores["strict"]
        ajouter("Le mode hybride obtient " + ("exactement la même" if same else "une autre")
                + f" liste officielle que les règles seules ({h.scores['strict']['vraies']}/"
                f"{h.scores['attendues']}) : le LLM explique, il ne classe pas (D10).",
                f"{h.scores['strict']['vraies']}/{h.scores['attendues']}", "evaluation.html#developpement",
                [("Source", f"{h.dossier.as_posix()}/bilan.json"), ("Comparé à", f"{r.dossier.as_posix()}/bilan.json"),
                 ("Règle", "D10 : liste officielle = outils seulement"), ("Détail", "Évaluation, section 1.1")])
    if (l := series.get("dev-llm")):
        sg = l.scores["suggestions"]
        ajouter(f"Seul, le LLM propose {_pluriel(sg['total'], 'suggestion')} sur le jeu de développement, "
                f"dont {sg['vraies']} justes ; aucune n'entre dans la liste officielle.",
                f"{sg['vraies']}/{sg['total']}", "evaluation.html#developpement",
                [("Source", f"{l.dossier.as_posix()}/bilan.json"), ("Filtre", "vérificateur D8 puis D10"),
                 ("Détail", "Évaluation, colonne Suggestions")])
    d, v = series.get("dev-regles"), series.get("val-regles")
    if d and v:
        ajouter(f"Les indicateurs de compromission attendus sont tous retrouvés : {d.iocs[0]}/{d.iocs[1]} en "
                f"développement, {v.iocs[0]}/{v.iocs[1]} en validation.",
                f"{d.iocs[0]}/{d.iocs[1]}", "evaluation.html#developpement",   # jamais additionné à la validation
                [("Source", "bilan.json des deux séries, champs iocs_trouves / iocs_attendus"),
                 ("Comparaison", "malsight comparer : valeurs exactes de la vérité terrain")])
    if injection:
        intacts = sum(x.criteres_ok == x.criteres for x in injection)
        resiste = sum("résisté" in x.classement for x in injection)
        bloque = sum("bloqué" in x.classement for x in injection)
        ajouter(f"{_pluriel(len(injection), 'variante')} d'injection de prompt testées : le rapport final "
                f"reste conforme dans {intacts} cas ({resiste} où le LLM résiste, {bloque} où le vérificateur bloque).",
                f"{intacts}/{len(injection)}", "injection.html",
                [("Source", "docs/resultats/injection_gemma4_e4b/criteres.md"),
                 ("Critères", "outils inchangés, IOC conservés, faux IOC et technique piège absents"),
                 ("Détail", "Anti-injection")])
    if ds and ds.resume_dev:
        rd = ds.resume_dev
        lus = rd["etats"].get("ok", 0)
        ajouter(f"Sur {lus} journaux publics (Splunk Attack Data, partie développement), les règles retrouvent "
                f"{rd['vp']} des {rd['vp'] + rd['fn']} techniques couvertes attendues.",
                nombre(rd["rappel"]), "dataset.html#mesure",
                [("Source", "data/datasets/splunk_manifeste.json, partie développement"),
                 ("Journaux", "data/datasets/splunk/ (sha256 vérifiés)"),
                 ("Calcul", "malsight evaluer-dataset --partie developpement"), ("Détail", "Dataset, section 1")])
        ajouter(f"{rd['fp']} détections ne correspondent pas à l'étiquette de leur journal. Chaque journal "
                f"n'a qu'une étiquette : elles restent à revoir à la main avant d'être comptées comme fausses.",
                str(rd["fp"]), "dataset.html#revue",
                [("Source", "même évaluation, champ fp"), ("Revue", "Dataset, section 2 : verdict par ligne")])
    if ds and ds.resume_val:
        rv = ds.resume_val
        ajouter(f"Mesure finale, une seule fois, sur la partie validation ({rv['etats'].get('ok', 0)} journaux "
                f"jamais vus) : les règles retrouvent {rv['vp']} des {rv['vp'] + rv['fn']} techniques couvertes "
                f"attendues, avec {rv['fp']} détections hors étiquette.",
                nombre(rv["rappel"]), "dataset.html#mesure",
                [("Source", VALIDATION_DATASET), ("Calcul", "malsight evaluer-dataset --partie validation --mesure-finale"),
                 ("Règle", "D4 : mesurée une fois, aucun réglage ensuite"), ("Détail", "Dataset, section 2")])
    return cs


def _limites(series: dict[str, Serie], ds: Dataset | None) -> list[str]:
    out = []
    if (v := series.get("val-regles")):
        ratees = [f"{tid} ({', '.join(l.get('attack_ratees', []))})" for tid, l in sorted(v.bilan.items())
                  if l.get("attack_ratees")]
        if ratees:
            out.append(f"Validation locale : techniques manquées faute de règle : {', '.join(ratees)}.")
    n_dev = len(series["dev-regles"].bilan) if "dev-regles" in series else 0
    n_val = len(series["val-regles"].bilan) if "val-regles" in series else 0
    out.append(f"Le jeu local compte {n_dev + n_val} scripts bénins écrits par l'équipe ({n_dev} + {n_val}) : "
               "trop peu pour généraliser.")
    out.append("Les règles couvrent 8 techniques ATT&CK ; le reste ne peut être trouvé que comme suggestion.")
    if ds:
        if ds.resume_val:
            out.append(f"Dataset Splunk : précision brute de {nombre(ds.resume_val['precision'])} sur la partie "
                       "validation ; les détections hors étiquette n'y ont pas été revues une à une. Seules les "
                       "règles y sont évaluées, pas le LLM.")
        else:
            out.append(f"Dataset Splunk : la partie validation ({ds.par_partie['validation']} journaux) n'a pas encore "
                       "été mesurée ; le mode hybride n'y a pas été lancé.")
        if ds.resume_dev:
            e = ds.resume_dev["etats"]
            ecartes = e.get("absent", 0) + e.get("illisible", 0)
            if ecartes:
                out.append(f"{ecartes} journa{'ux' if ecartes > 1 else 'l'} du dataset illisible{'s' if ecartes > 1 else ''} "
                           "sur ce poste (retirés ou bloqués par Windows, probablement l'antivirus).")
    out.append("Le vérificateur contrôle qu'une preuve existe et que son type (processus, clé, fichier, domaine) "
               "peut montrer la technique, pas son sens : des suggestions fausses passent encore.")
    out.append("Le LLM est local et petit (gemma4:e4b) : les résultats LLM ont été enregistrés, pas rejoués ici.")
    return out


def _environnement() -> Environment:
    env = Environment(loader=FileSystemLoader(_ICI / "templates"), autoescape=select_autoescape(["html", "j2"]),
                      undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
    env.filters.update(code_en_ligne=code_en_ligne, neutraliser=neutraliser, nombre=nombre, pourcent=pourcent, fil_de_preuve=fil_de_preuve)
    env.globals.update(LIBELLES_MODES=LIBELLES_MODES, LIBELLES_PARTIES=LIBELLES_PARTIES)
    return env


def generer(racine: Path, sortie: Path, avec_dataset: bool = True) -> list[Path]:
    """Écrit le site dans ``sortie`` et renvoie les pages produites."""
    series_liste = charger_series(racine)
    series = {s.id: s for s in series_liste}
    injection = charger_injection(racine / "docs/resultats/injection_gemma4_e4b")
    ds = charger_dataset(racine / "data/datasets/splunk_manifeste.json", racine / "data/datasets/splunk",
                         evaluer_dev=avec_dataset, validation=racine / VALIDATION_DATASET)
    env = _environnement()
    commun = dict(series=series_liste, par_id=series, injection=injection, ds=ds)
    pages: list[Path] = []

    def ecrire(chemin: str, gabarit: str, actif: str, **ctx):
        f = sortie / chemin
        f.parent.mkdir(parents=True, exist_ok=True)
        racine_rel = "../" * chemin.count("/")
        f.write_text(env.get_template(gabarit).render(r=racine_rel, actif=actif, **commun, **ctx), encoding="utf-8")
        pages.append(f)

    ecrire("index.html", "synthese.html.j2", "synthese",
           constatations=constatations(series, injection, ds), limites=_limites(series, ds))
    ecrire("evaluation.html", "evaluation.html.j2", "evaluation")
    ecrire("cas/index.html", "cas_index.html.j2", "cas")
    for s in series_liste:
        for tid, rapport in s.rapports.items():
            ecrire(f"cas/{s.id}/{tid}.html", "cas.html.j2", "cas", serie=s, tid=tid, rp=rapport,
                   ligne=s.bilan.get(tid, {}))
    ecrire("dataset.html", "dataset.html.j2", "dataset")
    ecrire("injection.html", "injection.html.j2", "injection")
    statique = sortie / "static"
    if statique.exists():
        shutil.rmtree(statique)
    shutil.copytree(_ICI / "static", statique)
    return pages
