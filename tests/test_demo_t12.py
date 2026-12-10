"""Démo de soutenance de bout en bout sur T12 (docs/demo.md), sans sandbox ni LLM.

Collecte SYNTHÉTIQUE écrite d'après lab/verite-terrain/T12.json (cases/ n'est pas versionné) :
le test vérifie l'enchaînement réel des commandes, pas la collecte. Rien n'est exécuté :
l'échantillon .ps1 est seulement lu par l'analyse statique.
"""
import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from malsight.cli import app
from malsight.evaluation.serie import evaluer
from malsight.schemas import Report
from malsight.tableau.generer import generer

RACINE = Path(__file__).parents[1]
FIX = Path(__file__).parent / "fixtures"
ECHANTILLON = RACINE / "lab/echantillons-test/T12_scenario_combine.ps1"
VERITE = RACINE / "lab/verite-terrain/T12.json"


def test_demo_t12_de_bout_en_bout(tmp_path, monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")   # jamais de LLM réel dans ce test
    collecte = tmp_path / "T12" / "T12_scenario_combine.ps1_20261103-090000"
    collecte.mkdir(parents=True)
    shutil.copy(FIX / "sysmon_T12_synthetique.csv", collecte / "sysmon.csv")
    (collecte / "manifeste.json").write_text(json.dumps({"echantillon": "T12_scenario_combine.ps1"}),
                                             encoding="utf-8")
    run = CliRunner()

    # 1. Comparaison de la collecte à la vérité terrain : 3 IOC sur 3
    r = run.invoke(app, ["comparer", str(tmp_path / "T12"), "--verite", str(VERITE)])
    assert r.exit_code == 0, r.output

    # 2. Dossier de cas (analyse statique du .ps1 + collecte du labo)
    r = run.invoke(app, ["extract", str(ECHANTILLON), "--labo", str(tmp_path / "T12"),
                         "--cases-dir", str(tmp_path / "cases")])
    assert r.exit_code == 0, r.output
    case_file = next((tmp_path / "cases").rglob("case.json"))

    # 3. Rapport vérifié, règles seules (mode de repli de la démo)
    r = run.invoke(app, ["analyze", str(case_file), "--no-llm", "--attack-db", str(tmp_path / "absente.json"),
                         "--d3fend-cache", str(tmp_path / "d3fend")])
    assert r.exit_code == 0, r.output
    rapport = Report.model_validate_json(case_file.with_name("report.json").read_text(encoding="utf-8"))
    assert {t.id for t in rapport.attack} == {"T1082", "T1547.001"}
    assert (case_file.with_name("rapport.md")).exists()
    assert not any("Bruit" in i.value for i in rapport.iocs)             # svchost hors de l'arbre : filtré

    # 4. Notation contre la vérité terrain puis tableau de bord
    ligne = evaluer(rapport, json.loads(VERITE.read_text(encoding="utf-8")))
    assert ligne["attack_vraies"] == ["T1082", "T1547.001"] and ligne["attack_en_trop"] == []
    assert ligne["iocs_trouves"] == ligne["iocs_attendus"] == 3
    serie = tmp_path / "depot/docs/resultats/dev_v2_regles"
    (serie / "T12").mkdir(parents=True)
    (serie / "T12/report.json").write_text(rapport.model_dump_json(), encoding="utf-8")
    (serie / "bilan.json").write_text(json.dumps({"T12": ligne | {"echantillon": "T12"}}), encoding="utf-8")
    pages = generer(tmp_path / "depot", tmp_path / "site", avec_dataset=False)
    fiche = (tmp_path / "site/cas/dev-regles/T12.html").read_text(encoding="utf-8")
    assert len(pages) >= 6
    assert "T1547.001" in fiche and "c2[.]malsight[.]lab" in fiche and "c2.malsight.lab" not in fiche
