"""Pas 13 : robustesse de la chaîne 2.0 (requête, candidates, pertinence) sur des cas limites.

Tous les cas passent par analyze() avec un faux LLM : aucun appel réseau, rien n'est exécuté.
"""
import time

import pytest

from malsight.agent.pipeline import LLMDraft, LLMRecommendations, analyze
from malsight.attack.kb import AttackKB, mots
from malsight.attack.requete import candidates_prouvees, mots_observation, requete_observations
from malsight.schemas import AttackTechnique, Case, DynamicData, Observation, SampleInfo

SAMPLE = SampleInfo(filename="x.ps1", sha256="a" * 64, md5="b" * 32, size=1)
SYSINFO = r"C:\Windows\system32\systeminfo.exe"
KB = AttackKB({
    "T1082": {"name": "System Information Discovery", "tactics": ["discovery"],
              "description": "Adversaries may use systeminfo or hostname to get system details."},
    "T1112": {"name": "Modify Registry", "tactics": ["defense-evasion"],
              "description": "Adversaries may interact with the Windows Registry."},
    "T1583.002": {"name": "DNS Server", "tactics": ["resource-development"],
                  "description": "Adversaries may set up their own DNS servers for a domain."},
})


def cas(*obs):
    return Case(sample=SAMPLE, dynamic=DynamicData(observations=list(obs)))


def obs(kind, value, attribution="sample_tree", ops=()):
    return Observation(kind=kind, value=value, attribution=attribution, operations=list(ops))


class FauxLLM:
    """Renvoie un brouillon fixé et enregistre chaque prompt."""

    def __init__(self, *techniques):
        self.techniques, self.prompts = list(techniques), []

    def with_structured_output(self, schema):
        self.schema = schema
        return self

    def invoke(self, messages):
        self.prompts.append(messages[-1][1])
        if self.schema is LLMRecommendations:
            return LLMRecommendations(recommendations=["Surveiller les lancements de systeminfo.exe."])
        return LLMDraft(executive_summary="Résumé.", attack=self.techniques)


def tech(tid, preuve):
    return AttackTechnique(id=tid, source="llm", confidence="medium", evidence=preuve)


# --- Collectes vides ou sans rien de l'échantillon -------------------------------------------

def test_collecte_vide():
    c = cas()
    assert requete_observations(c) == "" and candidates_prouvees(c, KB) == []
    llm = FauxLLM()
    r = analyze(c, kb=KB, llm=llm)
    assert r.attack == [] and r.suggestions == []
    assert '"candidates"' not in llm.prompts[0] and "aucune" in llm.prompts[0]


def test_seulement_du_bruit_systeme():
    c = cas(obs("process", SYSINFO, "service_window"), obs("registry", r"HKLM\SOFTWARE\X\Y", "service_window"))
    assert requete_observations(c) == "" and candidates_prouvees(c, KB) == []


@pytest.mark.parametrize("valeur", ["", " ", '""', "\\", ".", "C:\\", "HKCU\\"])
def test_valeurs_degenerees(valeur):
    for kind in ("process", "file", "registry", "domain", "ip"):
        mots(mots_observation(kind, valeur, ["RegSetValue"]))        # ne lève jamais
    assert candidates_prouvees(cas(obs("process", valeur)), KB) == []


# --- Volume ---------------------------------------------------------------------------------

def test_beaucoup_d_observations_requete_bornee():
    nombreuses = [obs("registry", rf"HKCU\Software\Vendor\Cle{i}\Valeur{i}", ops=["RegSetValue"])
                  for i in range(5000)]
    c = cas(obs("process", SYSINFO), *nombreuses)
    debut = time.perf_counter()
    q = requete_observations(c)
    cands = candidates_prouvees(c, KB, k=3)
    assert time.perf_counter() - debut < 5
    assert len(q) < 5000                                    # 60 observations au plus dans la requête
    assert all(len(x["observations"]) <= 3 and len(x["mots_communs"]) <= 8 for x in cands)
    assert "systeminfo" in q                                # la première observation n'est pas noyée


def test_valeurs_tres_longues():
    c = cas(obs("process", SYSINFO + " " + "A" * 100_000), obs("file", "C:\\" + "x\\" * 20_000 + "f.zip"))
    assert [x["id"] for x in candidates_prouvees(c, KB)][:1] == ["T1082"]


def test_valeurs_tres_longues_dans_tout_le_pipeline():
    # Ligne de commande et preuve géantes : le vérificateur aussi doit rester rapide
    geante = SYSINFO + " " + "A" * 100_000
    debut = time.perf_counter()
    r = analyze(cas(obs("process", geante), obs("registry", "HKCU\\" + "K\\" * 30_000 + "V")), kb=KB,
                llm=FauxLLM(tech("T1082", "lance " + geante + " " + "x." * 30_000)))
    assert time.perf_counter() - debut < 10
    assert [t.id for t in r.suggestions] == ["T1082"]


def test_resultats_deterministes():
    c = cas(obs("process", SYSINFO), obs("registry", r"HKCU\Software\X\Run\A", ops=["RegSetValue"]))
    assert candidates_prouvees(c, KB) == candidates_prouvees(c, KB)


# --- Valeurs piégées ------------------------------------------------------------------------

def test_casse_et_guillemets():
    c = cas(obs("process", r'"C:\WINDOWS\SYSTEM32\SYSTEMINFO.EXE" /FO CSV'))
    assert candidates_prouvees(c, KB)[0]["id"] == "T1082"


def test_fichier_nomme_comme_un_outil_ne_prouve_pas_la_decouverte():
    # L'échantillon ÉCRIT un fichier systeminfo.exe : ce n'est pas un lancement de systeminfo
    c = cas(obs("file", r"C:\travail\systeminfo.exe"))
    r = analyze(c, kb=KB, llm=FauxLLM(tech("T1082", r"fichier C:\travail\systeminfo.exe")))
    assert r.suggestions == []
    assert any("Preuve sans rapport avec la technique, rejetée : T1082" in x for x in r.rejected_claims)


def test_identifiant_de_technique_dans_une_valeur():
    # Une valeur qui contient un ID ATT&CK n'en fait pas une preuve (ni un mot de la requête)
    c = cas(obs("registry", r"HKCU\Software\T1082\SystemInformationDiscovery", ops=["RegSetValue"]))
    assert "t1082" not in mots(requete_observations(c))
    r = analyze(c, kb=KB, llm=FauxLLM(tech("T1082", r"HKCU\Software\T1082\SystemInformationDiscovery")))
    assert r.suggestions == []


# --- Faux LLM : preuves sans rapport, absentes ou réelles -----------------------------------

def test_llm_preuve_sans_rapport_puis_preuve_juste():
    c = cas(obs("process", SYSINFO), obs("domain", "c2.malsight.lab"))
    r = analyze(c, kb=KB, llm=FauxLLM(tech("T1082", "résout c2.malsight.lab")))
    assert r.suggestions == [] and any("T1082" in x and "domain" in x for x in r.rejected_claims)
    r = analyze(c, kb=KB, llm=FauxLLM(tech("T1082", "lance systeminfo.exe")))
    assert [t.id for t in r.suggestions] == ["T1082"]


def test_llm_preuve_inventee():
    r = analyze(cas(obs("process", SYSINFO)), kb=KB, llm=FauxLLM(tech("T1082", r"C:\Windows\system32\whoami.exe")))
    assert r.suggestions == [] and any("absentes du dossier" in x for x in r.rejected_claims)


def test_llm_technique_avant_compromission():
    r = analyze(cas(obs("domain", "c2.malsight.lab")), kb=KB,
                llm=FauxLLM(tech("T1583.002", "résout c2.malsight.lab")))
    assert r.suggestions == [] and any("avant la compromission" in x for x in r.rejected_claims)


def test_preuve_issue_du_bruit_systeme_reste_typee():
    # Une valeur de service_window garde son type : une clé de fond ne prouve pas une découverte
    c = cas(obs("process", SYSINFO), obs("registry", r"HKLM\SOFTWARE\Bruit\Fond", "service_window"))
    r = analyze(c, kb=KB, llm=FauxLLM(tech("T1082", r"HKLM\SOFTWARE\Bruit\Fond")))
    assert r.suggestions == []


# --- Expressions régulières : temps linéaire sur une chaîne piégée --------------------------

@pytest.mark.parametrize("chemin", ["malsight.agent.verifier:_RE_PREUVE", "malsight.normalize:_RE",
                                    "malsight.tableau.donnees:_DOMAINE"])
def test_domaine_lineaire_sur_chaine_piegee(chemin):
    import importlib
    module, nom = chemin.split(":")
    objet = getattr(importlib.import_module(module), nom, None)
    if objet is None:
        pytest.skip(f"{nom} absent de {module}")
    motifs = objet.values() if isinstance(objet, dict) else objet if isinstance(objet, list) else [objet]
    piege = "a." * 50_000                                  # 100 000 caractères sans domaine valide
    debut = time.perf_counter()
    for rx in motifs:
        rx.findall(piege)
    assert time.perf_counter() - debut < 2


def test_domaines_toujours_reconnus():
    from malsight.agent.verifier import valeurs_citees
    from malsight.tableau.donnees import neutraliser
    assert valeurs_citees("résout c2.malsight.lab et update.malsight.lab") == ["c2.malsight.lab", "update.malsight.lab"]
    assert valeurs_citees("aaaa.bbbb.cccc.dddd.eeee.ffff.gggg.hhhh.iiii.example.com") != []
    assert "c2[.]malsight[.]lab" in neutraliser("contacte c2.malsight.lab")


def test_neutralisation_des_domaines_longs():
    from malsight.tableau.donnees import neutraliser
    long = ".".join(["sous"] * 14) + ".example.com"
    assert "." not in neutraliser(long).replace("[.]", "")
    assert neutraliser("x" * 70 + ".lab").endswith("[.]lab")


# --- Brouillon LLM partiellement invalide (observé : T06, T08, T12 avec gemma4) -------------

class LLMSortieIncomplete(FauxLLM):
    """Simule l'erreur de LangChain : JSON lisible, mais une technique sans confidence ni evidence."""

    def invoke(self, messages):
        if self.schema is LLMRecommendations:
            return LLMRecommendations()
        erreur = ValueError("Failed to parse LLMDraft")
        erreur.llm_output = ('{"executive_summary": "Résumé.", "behaviors": [], "attack": ['
                             '{"id": "T1082", "source": "llm", "confidence": "medium", "evidence": "lance systeminfo.exe"},'
                             '{"id": "T1027", "source": "capa"}]}')
        raise erreur


def test_brouillon_partiellement_invalide_repare():
    r = analyze(cas(obs("process", SYSINFO)), kb=KB, llm=LLMSortieIncomplete())
    assert [t.id for t in r.suggestions] == ["T1082"]          # l'élément valide est gardé
    assert any("partiellement invalide" in u and "T1027" in u for u in r.uncertainties)


def test_sortie_illisible_toujours_en_erreur():
    from malsight.agent.pipeline import reparer_brouillon
    assert reparer_brouillon(None) is None and reparer_brouillon("{tronqué") is None
    assert reparer_brouillon("[1, 2]") is None
    assert reparer_brouillon('{"executive_summary": 3}') is None    # le brouillon lui-même est invalide


# --- Ajustements après la série de développement 2.0 (D12) ---------------------------------

def test_hybride_sans_candidates_llm_avec():
    c = cas(obs("process", SYSINFO))
    llm = FauxLLM()
    analyze(c, kb=KB, llm=llm, regles=True)                       # hybride : le LLM explique
    assert "\"mots_communs\": " not in llm.prompts[0]
    llm = FauxLLM()
    analyze(c, kb=KB, llm=llm, regles=False)                      # llm : candidates avec preuves
    assert '"mots_communs": ' in llm.prompts[0]


def test_un_domaine_seul_ne_fait_remonter_aucune_technique():
    assert requete_observations(cas(obs("domain", "c2.malsight.lab", ops=["EID 22"]))) == ""
    assert candidates_prouvees(cas(obs("domain", "c2.malsight.lab")), KB) == []
