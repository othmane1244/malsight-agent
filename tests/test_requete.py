"""Requête ATT&CK depuis les observations, et mesure de la recherche (développement seulement)."""
import json

import pytest
from typer.testing import CliRunner

from malsight.attack.requete import mots_observation, requete_capa, requete_observations
from malsight.evaluation.recherche import DEVELOPPEMENT, mesurer, rangs, resume
from malsight.schemas import Case, DynamicData, Observation, SampleInfo


@pytest.mark.parametrize("kind, value, ops, attendu", [
    ("process", r'"C:\Windows\system32\ipconfig.exe" /all', [], "ipconfig /all"),
    ("process", r"powershell.exe -NoProfile -File C:\travail\x.ps1", [], "powershell -NoProfile -File"),
    ("file", r"C:\travail\archive.ZIP", [], "zip file"),
    ("file", r"C:\travail\notes.txt", [], ""),
    ("registry", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\X", ["RegSetValue"], "run registry modify"),
    ("registry", r"HKLM\SYSTEM\CurrentControlSet\Services\Svc", ["RegCreateKey"], "service svc registry"),
    ("domain", "c2.malsight.lab", ["EID 22"], "domain dns"),
])
def test_mots_observation(kind, value, ops, attendu):
    assert " ".join(mots_observation(kind, value, ops).split()) == attendu


def _cas(*observations):
    return Case(sample=SampleInfo(filename="x.ps1", sha256="a" * 64, md5="b" * 32, size=1),
                dynamic=DynamicData(observations=list(observations)))


def test_bruit_systeme_exclu_de_la_requete():
    cas = _cas(Observation(kind="process", value=r"C:\Windows\system32\systeminfo.exe", attribution="sample_tree"),
               Observation(kind="process", value=r"C:\Windows\system32\wuauclt.exe", attribution="service_window"))
    q = requete_observations(cas)
    assert "systeminfo" in q and "wuauclt" not in q
    assert requete_capa(cas) == ""          # v1.0 : rien pour un script sans capa ni import


def test_requete_dedoublonnee():
    o = Observation(kind="registry", value=r"HKCU\Software\X\Run\A", operations=["RegSetValue"])
    assert requete_observations(_cas(o, o)).count("run") == 1


def test_rangs_strict_et_tolerant():
    assert rangs(["T1560.001", "T1082"], "T1560") == (None, 1)
    assert rangs(["T1016", "T1082"], "T1082") == (2, 2)
    assert rangs([], "T1082") == (None, None)


class KBFixe:
    def search(self, q, k=5):
        return [("T1082", "x"), ("T1016", "y")][:k] if "systeminfo" in q else []


def _depot(tmp_path, tid="T07"):
    (tmp_path / "vt").mkdir()
    (tmp_path / "vt" / f"{tid}.json").write_text(json.dumps(
        {"echantillon": "x.ps1", "attack": [{"id": "T1082"}, {"id": "T1016"}, {"id": "T1105"}]}), encoding="utf-8")
    cas = _cas(Observation(kind="process", value=r"C:\Windows\system32\systeminfo.exe"))
    return dict(cases=tmp_path, verites=tmp_path / "vt", construire=lambda p, labo: cas)


def test_mesurer_et_resume(tmp_path):
    lignes = mesurer(KBFixe(), requete_observations, ["T07"], k=5, **_depot(tmp_path))
    assert [(l.technique, l.rang) for l in lignes] == [("T1082", 1), ("T1016", 2), ("T1105", None)]
    assert resume(lignes) == {"attendues": 3, "trouvees": 2, "trouvees_tolerant": 2, "rang_moyen": 1.5}


def test_validation_refusee_sans_mesure_finale(tmp_path):
    with pytest.raises(PermissionError, match="D4"):
        mesurer(KBFixe(), requete_observations, ["T07", "T13"], **_depot(tmp_path))
    assert "T13" not in DEVELOPPEMENT and len(DEVELOPPEMENT) == 12


def test_cli_refuse_la_validation(tmp_path):
    from malsight.cli import app
    r = CliRunner().invoke(app, ["mesurer-recherche", "--echantillon", "T13",
                                 "--attack-db", str(tmp_path / "absente.json")])
    assert r.exit_code == 2 and "D4" in r.output
