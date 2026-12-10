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


from malsight.attack.kb import AttackKB
from malsight.attack.requete import candidates_prouvees

KB = AttackKB({
    "T1082": {"name": "System Information Discovery", "tactics": ["discovery"],
              "description": "Adversaries may use systeminfo or hostname to get system details."},
    "T1016": {"name": "System Network Configuration Discovery", "tactics": ["discovery"],
              "description": "Adversaries may use ipconfig or route to see the network."},
    "T1547.001": {"name": "Registry Run Keys", "tactics": ["persistence"],
                  "description": "Adding a program to a Run registry key."},
})


def test_mots_communs_du_plus_rare_au_plus_courant():
    assert KB.mots_communs("T1082", "systeminfo system discovery") == ["systeminfo", "discovery", "system"]
    assert KB.mots_communs("T1082", "ipconfig") == []


def test_candidates_avec_leurs_observations():
    cas = _cas(Observation(kind="process", value=r"C:\Windows\system32\systeminfo.exe"),
               Observation(kind="process", value=r"C:\Windows\system32\ipconfig.exe /all"),
               Observation(kind="process", value=r"C:\Windows\system32\route.exe", attribution="service_window"))
    c = {x["id"]: x for x in candidates_prouvees(cas, KB, k=5)}
    assert c["T1082"]["mots_communs"] == ["systeminfo"]
    assert c["T1082"]["observations"] == [{"kind": "process", "value": r"C:\Windows\system32\systeminfo.exe"}]
    assert [o["value"] for o in c["T1016"]["observations"]] == [r"C:\Windows\system32\ipconfig.exe /all"]
    assert "route" not in c["T1016"]["mots_communs"]          # bruit système : jamais une preuve
    assert "T1547.001" not in c


def test_candidates_exclues_et_cas_vide():
    cas = _cas(Observation(kind="process", value=r"C:\Windows\system32\systeminfo.exe"))
    assert [x["id"] for x in candidates_prouvees(cas, KB, exclues={"T1082"})] == []
    assert candidates_prouvees(_cas(), KB) == []


def test_prompt_porte_les_preuves_des_candidates():
    from malsight.agent.pipeline import deterministic_report, llm_draft
    from malsight.agent.tools import CaseTools
    from malsight.agent.pipeline import LLMDraft

    class Espion:
        prompts = []
        def with_structured_output(self, schema): return self
        def invoke(self, m):
            self.prompts.append(m[-1][1])
            return LLMDraft(executive_summary="x")

    cas = _cas(Observation(kind="process", value=r"C:\Windows\system32\systeminfo.exe"))
    llm = Espion()
    llm_draft(cas, CaseTools(cas), deterministic_report(cas, CaseTools(cas)), KB, llm=llm)
    p = llm.prompts[0]
    assert '"mots_communs": [\n   "systeminfo"' in p and "Un mot commun n'est PAS une preuve" in p
    assert p.count("systeminfo.exe") >= 2                    # dans les faits et comme preuve de T1082
