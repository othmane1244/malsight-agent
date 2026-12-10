"""Recherche lexicale ATT&CK : découpage des mots et pondération par rareté."""
import pytest

from malsight.attack.kb import AttackKB, mots


@pytest.mark.parametrize("texte, attendu", [
    ("powershell_RASAPI32", ["powershell", "rasapi"]),
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest12",
     ["hkcu", "software", "microsoft", "window", "current", "version", "run", "malsight", "test"]),
    ("c2.malsight.lab", ["malsight", "lab"]),
    ("Scheduled Tasks and the services", ["scheduled", "task", "service"]),
    ("access PROCESS", ["access", "process"]),
])
def test_mots(texte, attendu):
    assert mots(texte) == attendu


@pytest.fixture
def base():
    return AttackKB({
        "T1053.005": {"name": "Scheduled Task", "tactics": ["persistence"],
                      "description": "Adversaries may abuse the Windows Task Scheduler."},
        "T1124": {"name": "System Time Discovery", "tactics": ["discovery"],
                  "description": "Windows time and runtime settings on Windows hosts. Windows."},
        "T1547.001": {"name": "Registry Run Keys / Startup Folder", "tactics": ["persistence"],
                      "description": "Windows Run keys in the Windows registry."},
    })


def test_mot_entier_seulement(base):
    # « run » ne doit pas trouver « runtime » ; l'ancienne recherche comptait les sous-chaînes
    assert [t for t, _ in base.search("run", k=3)] == ["T1547.001"]


def test_mot_rare_l_emporte_sur_mot_frequent(base):
    # « windows » est partout et ne départage rien ; « task » est rare et décide
    assert base.search("Windows Windows Windows task", k=1)[0][0] == "T1053.005"


def test_chemin_de_registre(base):
    assert base.search(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalsightTest", k=1)[0][0] == "T1547.001"


def test_requete_vide(base):
    assert base.search("", k=5) == []
    assert base.search("___ 123 the", k=5) == []
