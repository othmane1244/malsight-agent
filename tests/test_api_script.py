"""API sensibles d'un échantillon script : cmdlets, classes .NET/COM, commandes système."""
from malsight.agent.pipeline import rafraichir_outils
from malsight.agent.tools import CaseTools
from malsight.agent.verifier import verify
from malsight.report.render import to_markdown
from malsight.schemas import Case, DynamicData, Observation, Report, SampleInfo, SensitiveApi
from malsight.sensitive_apis import apis_dans_texte, lignes_de_code


def _cas_script(chaines, observations=()):
    return Case(
        sample=SampleInfo(filename="t.ps1", sha256="c" * 64, md5="d" * 32, size=10, file_type="unknown"),
        strings=list(chaines),
        dynamic=DynamicData(source="sysmon+procmon", observations=list(observations)),
    )


def test_apis_dans_texte_reconnait_cmdlets_classes_et_api_win32():
    assert apis_dans_texte("$c = New-Object System.Net.WebClient; $c.DownloadString($u)") == [
        ("Net.WebClient", "reseau"), ("DownloadString", "reseau")]
    assert apis_dans_texte("invoke-webrequest -Uri $u") == [("Invoke-WebRequest", "reseau")]
    assert apis_dans_texte("[DllImport] VirtualAllocEx") == [("VirtualAllocEx", "injection")]
    assert apis_dans_texte('"C:\\Windows\\system32\\ARP.EXE" -a') == [("arp.exe", "decouverte")]


def test_apis_dans_texte_ignore_mots_proches_et_courants():
    assert apis_dans_texte("Remove-ItemProperty -Path $Cle") == []      # pas New-ItemProperty
    assert apis_dans_texte("we send data and connect later") == []      # send/connect : mots courants
    assert apis_dans_texte("Get-ProcessHistory") == []                  # pas Get-Process


def test_lignes_de_code_retire_commentaires_et_aide():
    # Chaînes extraites : « <# » et « #> » (moins de 5 caractères) ont disparu.
    lignes = [".SYNOPSIS", "    utilise schtasks.exe", ".DESCRIPTION", "    Invoke-WebRequest",
              "param([switch]$Nettoyer)", "# Invoke-Expression en commentaire", "Compress-Archive -Path x"]
    assert lignes_de_code(lignes) == ["param([switch]$Nettoyer)", "Compress-Archive -Path x"]
    assert lignes_de_code(["<# aide", "Start-Process x", "#> Get-Clipboard"]) == ["#> Get-Clipboard"]


def test_lignes_de_code_bloc_non_ferme_garde_le_code():
    assert lignes_de_code([".SYNOPSIS", "Start-Process x"]) == [".SYNOPSIS", "Start-Process x"]


def test_get_sensitive_apis_script_cite_sa_preuve():
    cas = _cas_script(
        [".SYNOPSIS", "    via schtasks.exe", "param()", "# Get-Clipboard",
         "New-ItemProperty -Path $Cle -Name X | Out-Null", "Resolve-DnsName -Name $D"],
        [Observation(kind="process", value='"C:\\Windows\\system32\\systeminfo.exe"'),
         Observation(kind="process", value="whoami.exe", attribution="service_window")])
    apis = {a["name"]: a for a in CaseTools(cas).get_sensitive_apis()}
    assert set(apis) == {"systeminfo.exe", "New-ItemProperty", "Resolve-DnsName"}
    assert apis["systeminfo.exe"]["source"] == "dynamic_process"
    assert apis["systeminfo.exe"]["evidence"].startswith("processus : ")
    assert apis["New-ItemProperty"] == {"name": "New-ItemProperty", "category": "registre",
                                        "source": "static_string",
                                        "evidence": "code : New-ItemProperty -Path $Cle -Name X | Out-Null"}


def test_verifier_garde_api_script_et_rejette_l_inventee(kb):
    cas = _cas_script(["Invoke-WebRequest -Uri $u"])
    r = Report(sample=cas.sample)
    r.sensitive_apis = [SensitiveApi(name="Invoke-WebRequest", category="reseau", source="static_string"),
                        SensitiveApi(name="Start-Process", category="execution", source="static_string")]
    r = verify(r, cas, kb)
    assert [a.name for a in r.sensitive_apis] == ["Invoke-WebRequest"]
    assert "API non observée : Start-Process" in r.rejected_claims


def test_rapport_affiche_la_preuve_et_echappe_les_barres():
    cas = _cas_script(["New-ItemProperty -Path $Cle | Out-Null"])
    r = Report(sample=cas.sample)
    r.sensitive_apis = [SensitiveApi(**a) for a in CaseTools(cas).get_sensitive_apis()]
    md = to_markdown(r)
    assert "| API | Catégorie | Source | Preuve |" in md
    assert "| `New-ItemProperty` | registre | static_string | code : New-ItemProperty -Path $Cle \\| Out-Null |" in md


def test_rafraichir_outils_remplace_les_api_et_garde_le_reste():
    cas = _cas_script(["Compress-Archive -Path x"])
    r = Report(sample=cas.sample, executive_summary="résumé du LLM")
    r.sensitive_apis = [SensitiveApi(name="CreateProcessW", category="execution", source="static_import")]
    r = rafraichir_outils(r, cas)
    assert [a.name for a in r.sensitive_apis] == ["Compress-Archive"]
    assert r.executive_summary == "résumé du LLM"
