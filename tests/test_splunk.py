"""Adaptateur des journaux Sysmon publics (splunk/attack_data) et évaluation des règles sur un manifeste.

Les journaux ci-dessous sont synthétiques (écrits pour ces tests), au format des fichiers du dataset.
"""
import json

import pytest

from malsight.evaluation.dataset import COUVERTES, ResultatJournal, chemin_local, evaluer, evaluer_journal, resume
from malsight.extractors.splunk import evenement_json, evenement_xml, lire_texte, vers_dynamic

NS = "xmlns='http://schemas.microsoft.com/win/2004/08/events/event'"


def xml(eid: str, champs: dict[str, str], ns: str = NS, provider: str = "Microsoft-Windows-Sysmon") -> str:
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in champs.items())
    return (f"<Event {ns}><System><Provider Name='{provider}'/><EventID>{eid}</EventID></System>"
            f"<EventData>{data}</EventData></Event>")


SCHTASKS = xml("1", {"ProcessId": "6018", "Image": r"C:\Windows\System32\schtasks.exe",
                     "CommandLine": r"schtasks.exe /create /tn \Test /tr C:\x.ps1 /sc onlogon"})
FORWARDER = xml("11", {"ProcessId": "4328", "Image": r"C:\Program Files\SplunkUniversalForwarder\bin\splunk-winevtlog.exe",
                       "TargetFilename": r"C:\Program Files\SplunkUniversalForwarder\var\x.dat"})


def test_xml_avec_et_sans_espace_de_noms():
    r = evenement_xml(SCHTASKS)
    assert r["EventID"] == "1" and r["CommandLine"].startswith("schtasks.exe /create")
    assert evenement_xml(xml("1", {"Image": "a.exe"}, ns=""))["Image"] == "a.exe"


def test_xml_refuse_linux_dtd_et_lignes_cassees():
    assert evenement_xml(xml("5", {"Image": "/bin/sh"}, provider="Linux-Sysmon")) is None
    assert evenement_xml('<!DOCTYPE x [<!ENTITY a "b">]><Event/>') is None
    assert evenement_xml("<Event><System>") is None


def test_json_lit_le_fragment_eventdata():
    ligne = json.dumps({"EventCode": "1", "CommandLine": "cmd.exe /c whoami",
                        "EventData_Xml": "<Data Name='ProcessId'>42</Data><Data Name='Image'>C:\\w\\cmd.exe</Data>"})
    r = evenement_json(ligne)
    assert r["EventID"] == "1" and r["ProcessId"] == "42" and r["CommandLine"] == "cmd.exe /c whoami"
    assert evenement_json('{"autre": 1}') is None and evenement_json("pas du json") is None


def test_lire_texte_detecte_les_formats():
    assert lire_texte(SCHTASKS + "\n\n" + "<Event>cassé\n").format == "xml"
    lu = lire_texte(SCHTASKS + "\n<Event>cassé\n")
    assert (len(lu.evenements), lu.non_lus) == (1, 1)
    csv_texte = 'EventCode,Image,CommandLine\n1,C:\\a.exe,"a.exe /x"\n,,\n'
    lu = lire_texte(csv_texte)
    assert lu.format == "csv" and lu.evenements[0]["EventID"] == "1" and lu.non_lus == 1
    assert lire_texte('{"class_uid": 1}').evenements == []
    assert lire_texte("texte libre").format == "inconnu"


def test_vers_dynamic_ecarte_le_forwarder_splunk():
    dyn = vers_dynamic(lire_texte(SCHTASKS + "\n" + FORWARDER).evenements)
    valeurs = [o.value for o in dyn.observations]
    assert any("schtasks.exe /create" in v for v in valeurs)
    assert not any("SplunkUniversalForwarder" in v for v in valeurs)
    assert all(o.attribution == "sample_tree" for o in dyn.observations)


def _manifeste(tmp_path, journaux):
    m = tmp_path / "manifeste.json"
    m.write_text(json.dumps({"journaux": journaux}), encoding="utf-8")
    return m


def _entree(chemin, partie, techniques):
    return {"chemin": f"datasets/attack_techniques/{chemin}", "partie": partie, "techniques": techniques}


def test_evaluer_journal_etats_et_detection(tmp_path):
    dossier = tmp_path / "splunk"
    (dossier / "T1053.005/a").mkdir(parents=True)
    (dossier / "T1053.005/a/sysmon.log").write_text(SCHTASKS + "\n", encoding="utf-8")
    (dossier / "T1/b").mkdir(parents=True)
    (dossier / "T1/b/autre.log").write_text("texte libre", encoding="utf-8")
    e = _entree("T1053.005/a/sysmon.log", "developpement", ["T1053.005"])
    r = evaluer_journal(chemin_local(dossier, e["chemin"]), e)
    assert r.etat == "ok" and r.vp == {"T1053.005"} and not r.fp and not r.fn
    assert "schtasks" in r.preuves["T1053.005"]
    e2 = _entree("T1/b/autre.log", "developpement", ["T1"])
    assert evaluer_journal(chemin_local(dossier, e2["chemin"]), e2).etat == "hors_perimetre"
    e3 = _entree("T1/c/absent.log", "developpement", ["T1"])
    assert evaluer_journal(chemin_local(dossier, e3["chemin"]), e3).etat == "absent"


def test_evaluer_protege_la_validation(tmp_path):
    m = _manifeste(tmp_path, [_entree("T1/a.log", "validation", ["T1"]), _entree("T1/b.log", "developpement", ["T1"])])
    with pytest.raises(PermissionError):
        evaluer(m, tmp_path, "validation")
    with pytest.raises(ValueError):
        evaluer(m, tmp_path, "test")
    assert [r.partie for r in evaluer(m, tmp_path, "developpement")] == ["developpement"]
    assert [r.partie for r in evaluer(m, tmp_path, "validation", autoriser_validation=True)] == ["validation"]


def test_cli_evaluer_dataset(tmp_path):
    from typer.testing import CliRunner

    from malsight.cli import app
    dossier = tmp_path / "splunk"
    (dossier / "T1053.005/a").mkdir(parents=True)
    (dossier / "T1053.005/a/sysmon.log").write_text(SCHTASKS + "\n", encoding="utf-8")
    m = _manifeste(tmp_path, [_entree("T1053.005/a/sysmon.log", "developpement", ["T1053.005"]),
                              _entree("T1053.005/b/sysmon.log", "validation", ["T1053.005"])])
    sortie = tmp_path / "detail.json"
    args = ["evaluer-dataset", "--manifeste", str(m), "--dossier", str(dossier)]
    res = CliRunner().invoke(app, args + ["--sortie", str(sortie)])
    assert res.exit_code == 0 and "VP 1" in res.output
    assert json.loads(sortie.read_text(encoding="utf-8"))["journaux"][0]["vp"] == ["T1053.005"]
    assert CliRunner().invoke(app, args + ["--partie", "validation"]).exit_code == 2


def test_resume_calcule_vp_fp_fn():
    rs = [ResultatJournal("a", "developpement", "ok", etiquettes=["T1053.005"], detectees=["T1053.005", "T1082"]),
          ResultatJournal("b", "developpement", "ok", etiquettes=["T1016", "T9999"], detectees=[]),
          ResultatJournal("c", "developpement", "absent", etiquettes=["T1082"])]
    s = resume(rs)
    assert (s["vp"], s["fp"], s["fn"]) == (1, 1, 1)
    assert s["precision"] == 0.5 and s["rappel"] == 0.5 and s["f1"] == 0.5
    assert s["etats"] == {"ok": 2, "absent": 1}
    assert s["par_technique"]["T1082"]["fp"] == 1 and s["par_technique"]["T1016"]["fn"] == 1
    assert "T9999" not in COUVERTES and set(s["par_technique"]) == COUVERTES
