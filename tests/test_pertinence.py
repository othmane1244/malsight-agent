"""Pas 12 : le type d'artefact cité doit pouvoir montrer la technique proposée par le LLM."""
import pytest

from malsight.agent.verifier import valeurs_citees, verify
from malsight.attack.pertinence import TOUT, types_admis, types_valeur
from malsight.schemas import AttackTechnique, Case, DynamicData, Observation, Report, SampleInfo

SAMPLE = SampleInfo(filename="x.ps1", sha256="a" * 64, md5="b" * 32, size=1)
SYSINFO = r"C:\Windows\system32\systeminfo.exe"
CLE = r"HKCU\Software\MalsightTest\Config"


class KB:
    tactiques = {"T1082": "discovery", "T1112": "defense-evasion", "T1583.002": "resource-development",
                 "T1547.001": "persistence, privilege-escalation", "T1071.004": "command-and-control"}
    def is_valid(self, tid): return tid in self.tactiques
    def name(self, tid): return ""
    def tactic(self, tid): return self.tactiques[tid]


def cas():
    return Case(sample=SAMPLE, dynamic=DynamicData(observations=[
        Observation(kind="process", value=f'"{SYSINFO}"'),
        Observation(kind="registry", value=CLE, operations=["RegSetValue"]),
        Observation(kind="domain", value="c2.malsight.lab")]))


def suggestion(tid, preuve):
    r = verify(Report(sample=SAMPLE, attack=[AttackTechnique(id=tid, source="llm", confidence="medium",
                                                             evidence=preuve)]), cas(), KB())
    return [t.id for t in r.suggestions], r.rejected_claims


def test_types_admis():
    assert types_admis("T1082", "discovery") == {"process", "api"}
    assert types_admis("T1112", "defense-evasion") == {"registry", "api"}          # précisé par technique
    assert types_admis("T9999", "persistence, privilege-escalation") == {"registry", "file", "process", "api"}
    assert types_admis("T1583.002", "resource-development") == frozenset()
    assert types_admis("T9999", "tactique-inconnue") == TOUT


@pytest.mark.parametrize("valeur, attendu", [
    (SYSINFO, {"process"}),                       # tel qu'observé, pas d'après la forme
    ("systeminfo.exe", {"process"}),
    (CLE, {"registry"}),
    ("c2.malsight.lab", {"domain"}),
    ("RegSetValueExW", {"api"}),
    (r"HKLM\Software\Absente", {"registry"}),
    ("10.0.0.5", {"ip"}),
    (r"C:\travail\notes.txt", {"file"}),
])
def test_types_valeur(valeur, attendu):
    assert types_valeur(valeur, cas()) == attendu


def test_executable_cite_seul_est_une_valeur():
    assert valeurs_citees("lance systeminfo.exe puis HOSTNAME.EXE") == ["systeminfo.exe", "HOSTNAME.EXE"]
    assert valeurs_citees(f"processus {SYSINFO}") == [SYSINFO]        # pas de doublon du nom seul


def test_preuve_pertinente_gardee():
    assert suggestion("T1082", f"processus {SYSINFO}") == (["T1082"], [])
    assert suggestion("T1112", f"écrit {CLE}")[0] == ["T1112"]
    assert suggestion("T1071.004", "résout c2.malsight.lab")[0] == ["T1071.004"]


def test_preuve_sans_rapport_rejetee():
    ids, rejets = suggestion("T1082", f"écrit {CLE}")             # une clé ne montre pas une découverte
    assert ids == [] and "Preuve sans rapport avec la technique, rejetée : T1082" in rejets[0]
    assert "preuve de type registry, attendu api, process" in rejets[0]
    ids, _ = suggestion("T1112", "résout c2.malsight.lab")
    assert ids == []


def test_technique_avant_compromission_rejetee():
    ids, rejets = suggestion("T1583.002", "résout c2.malsight.lab")
    assert ids == [] and "avant la compromission" in rejets[0]


def test_une_valeur_pertinente_suffit():
    assert suggestion("T1082", f"écrit {CLE} après {SYSINFO}")[0] == ["T1082"]


def test_outils_non_concernes():
    r = verify(Report(sample=SAMPLE, attack=[AttackTechnique(id="T1082", source="capa", confidence="high",
                                                             evidence=CLE)]), cas(), KB())
    assert [t.id for t in r.attack] == ["T1082"]


def test_toutes_les_tactiques_de_la_base_sont_couvertes():
    # Une tactique absente de la table désactive le contrôle : la base locale ne doit pas en avoir
    from pathlib import Path
    from malsight.attack.kb import AttackKB
    from malsight.attack.pertinence import PAR_TACTIQUE
    base = Path("data/enterprise-attack.json")
    if not base.exists():
        pytest.skip("base ATT&CK locale absente")
    kb = AttackKB.load(base)
    absentes = {t for v in kb.techniques.values() for t in v["tactics"]} - PAR_TACTIQUE.keys()
    assert not absentes
    assert types_admis("T1027", kb.tactic("T1027")) != TOUT
