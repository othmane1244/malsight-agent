"""Journaux Sysmon publics (splunk/attack_data) -> DynamicData. Lecture seule, aucune exécution.

Ces journaux ne viennent pas du labo : pas de Procmon, pas de PID d'échantillon, toute la
machine est capturée. Il n'y a donc pas d'attribution par arbre de processus (extractors/lab.py) :
le journal ENTIER forme un cas, toutes ses observations sont marquées ``sample_tree``.
Conséquence assumée : plus de bruit qu'au labo, donc plus de faux positifs possibles.

Formats rencontrés dans le dataset (une entrée par ligne sauf CSV) :
- XML ``<Event>`` par ligne (``XmlWinEventLog``), avec ou sans espace de noms ;
- JSON par ligne avec ``EventCode`` et un fragment ``EventData_Xml`` ;
- CSV avec une colonne ``EventCode`` ou ``EventID`` et une colonne par champ.
Seul le fournisseur ``Microsoft-Windows-Sysmon`` est gardé (pas Linux-Sysmon).
"""
from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from malsight.extractors.dynamic import parse_sysmon_rows
from malsight.extractors.lab import _Fusion
from malsight.schemas import DynamicData

# Instrumentation de l'environnement Splunk Attack Range : jamais une action de l'attaque
BRUIT_SPLUNK = re.compile(r"\\SplunkUniversalForwarder\\|\\Splunk\\bin\\|\\splunkd\.exe|splunk-[\w-]+\.exe", re.I)
# Refus des constructions XML dangereuses (entités, DTD) : le contenu vient de l'extérieur
_XML_INTERDIT = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.I)
_PROVIDER_SYSMON = "Microsoft-Windows-Sysmon"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _champs_data(racine: ET.Element) -> dict[str, str]:
    return {d.get("Name", ""): d.text or "" for d in racine.iter() if _local(d.tag) == "Data" and d.get("Name")}


def evenement_xml(ligne: str) -> dict[str, str] | None:
    """Une ligne ``<Event>…</Event>`` -> champs Sysmon (``EventID`` + EventData), sinon None."""
    if _XML_INTERDIT.search(ligne):
        return None
    try:
        e = ET.fromstring(ligne)
    except ET.ParseError:
        return None
    provider = next((x.get("Name", "") for x in e.iter() if _local(x.tag) == "Provider"), "")
    if provider != _PROVIDER_SYSMON:
        return None
    eid = next(((x.text or "").strip() for x in e.iter() if _local(x.tag) == "EventID"), "")
    return {"EventID": eid, **_champs_data(e)}


def evenement_json(ligne: str) -> dict[str, str] | None:
    """Une ligne JSON (export Splunk) -> champs Sysmon, sinon None."""
    try:
        doc = json.loads(ligne)
    except json.JSONDecodeError:
        return None
    if not isinstance(doc, dict) or not (doc.get("EventCode") or doc.get("EventID")):
        return None
    champs = {k: str(v) for k, v in doc.items() if isinstance(v, (str, int))}
    fragment = doc.get("EventData_Xml")
    if isinstance(fragment, str) and not _XML_INTERDIT.search(fragment):
        try:
            champs.update(_champs_data(ET.fromstring(f"<EventData>{fragment}</EventData>")))
        except ET.ParseError:
            pass
    champs["EventID"] = str(doc.get("EventID") or doc.get("EventCode")).strip()
    return champs


@dataclass
class Lecture:
    """Résultat de lecture d'un journal : événements Sysmon et lignes non comprises."""
    format: str
    evenements: list[dict[str, str]] = field(default_factory=list)
    non_lus: int = 0


def lire_texte(texte: str) -> Lecture:
    """Détecte le format (XML, JSON ou CSV) et extrait les événements Sysmon Windows."""
    debut = texte.lstrip()[:200]
    entete = debut.splitlines()[0] if debut else ""
    if debut.startswith("<Event"):
        fmt, parse = "xml", evenement_xml
    elif debut.startswith("{"):
        fmt, parse = "json", evenement_json
    elif "EventCode" in entete or "EventID" in entete:
        lecture = Lecture("csv")
        for r in csv.DictReader(io.StringIO(texte)):
            r = {k: v or "" for k, v in r.items() if k}
            r["EventID"] = (r.get("EventID") or r.get("EventCode") or "").strip()
            if r["EventID"]:
                lecture.evenements.append(r)
            else:
                lecture.non_lus += 1
        return lecture
    else:
        return Lecture("inconnu")
    lecture = Lecture(fmt)
    for ligne in texte.splitlines():
        if not ligne.strip():
            continue
        r = parse(ligne)
        if r is None:
            lecture.non_lus += 1
        else:
            lecture.evenements.append(r)
    return lecture


def vers_dynamic(evenements: list[dict[str, str]], filtrer_bruit: bool = True) -> DynamicData:
    """Événements Sysmon d'un journal entier -> observations (même parseur et filtres que le labo)."""
    f = _Fusion(filtrer_bruit=filtrer_bruit)
    for r in evenements:
        image = r.get("Image") or ""
        if BRUIT_SPLUNK.search(image) or BRUIT_SPLUNK.search(r.get("CommandLine") or ""):
            continue
        extrait = parse_sysmon_rows([r])
        proc = f"{PureWindowsPath(image or '?').name} ({r.get('ProcessId') or '?'})"
        op = f"EID {r.get('EventID')}"
        for kind, valeurs in (("process", extrait.processes_created), ("file", extrait.files_written),
                              ("registry", extrait.registry_keys_set), ("domain", extrait.domains),
                              ("ip", extrait.ips)):
            for v in valeurs:
                f.ajouter(kind, v, "sysmon", op, proc, "sample_tree")
    return f.resultat("splunk-sysmon")


def charger_journal(chemin: Path, filtrer_bruit: bool = True) -> tuple[DynamicData, Lecture]:
    """Lit un journal du dataset (UTF-8, erreurs remplacées) -> (DynamicData, détail de lecture)."""
    lecture = lire_texte(chemin.read_text(encoding="utf-8-sig", errors="replace"))
    return vers_dynamic(lecture.evenements, filtrer_bruit), lecture
