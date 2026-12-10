"""Repli du pipeline quand le LLM est indisponible : le rapport des outils reste produit."""
import pytest

from malsight.agent.pipeline import REPLI, LLMDraft, analyze


class LLMEnPanne:
    """Simule Ollama arrêté : chaque appel lève l'erreur donnée (à partir de l'appel n° `des`)."""

    def __init__(self, erreur, des: int = 1):
        self.erreur, self.des, self.appels = erreur, des, 0

    def with_structured_output(self, schema):
        self.schema = schema
        return self

    def invoke(self, messages):
        self.appels += 1
        if self.appels >= self.des:
            raise self.erreur
        return LLMDraft(executive_summary="Persistance par clé Run.")


def test_repli_garde_le_rapport_des_outils(case, kb):
    llm = LLMEnPanne(ConnectionError("[WinError 10061] connexion refusée"))
    r = analyze(case, use_llm=True, kb=kb, llm=llm, regles=True, repli=True)
    assert llm.appels == 1                                     # aucun second appel au LLM en panne
    assert [t.id for t in r.attack] == ["T1547.001"]           # capa (conftest) conservé
    assert r.executive_summary.startswith(REPLI)
    assert "ConnectionError" in r.executive_summary
    assert any(u.startswith(REPLI) for u in r.uncertainties)
    assert r.suggestions == [] and r.recommendations == []


def test_repli_sur_les_recommandations_seules(case, kb):
    llm = LLMEnPanne(TimeoutError("délai dépassé"), des=2)    # brouillon OK, recommandations en panne
    r = analyze(case, use_llm=True, kb=kb, llm=llm, regles=True, repli=True)
    assert r.executive_summary == "Persistance par clé Run."
    assert any(u.startswith(REPLI) and "recommandations" in u for u in r.uncertainties)


def test_sans_repli_la_panne_remonte(case, kb):
    with pytest.raises(ConnectionError):
        analyze(case, use_llm=True, kb=kb, llm=LLMEnPanne(ConnectionError("refusé")), regles=True)


def test_cli_analyze_avec_ollama_arrete(tmp_path, monkeypatch):
    """Vrai client Ollama vers un port local fermé : la commande réussit et prévient."""
    import json

    from typer.testing import CliRunner

    from malsight.cli import app
    from malsight.schemas import Case, DynamicData, Observation, SampleInfo

    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")     # aucun service n'écoute ici
    monkeypatch.setenv("LLM_TIMEOUT_S", "5")
    cle = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\X"
    case = Case(sample=SampleInfo(filename="x", sha256="a" * 64, md5="b" * 32, size=1),
                dynamic=DynamicData(registry_keys_set=[cle], observations=[
                    Observation(kind="registry", value=cle, processes=["powershell.exe (1)"])]))
    f = tmp_path / "case.json"
    f.write_text(case.model_dump_json(), encoding="utf-8")
    r = CliRunner().invoke(app, ["analyze", str(f), "--attack-db", str(tmp_path / "absente.json"),
                                 "--d3fend-cache", str(tmp_path)])
    assert r.exit_code == 0, r.output
    assert "Attention" in r.output and REPLI in r.output
    rapport = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert [t["id"] for t in rapport["attack"]] == ["T1547.001"]
    assert rapport["executive_summary"].startswith(REPLI)
