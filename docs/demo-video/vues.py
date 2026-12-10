"""Pages de lecture pour la vidéo de démo : affichent des fichiers RÉELS (script, rapport,
journal Sysmon, STIX) en grand, pour qu'ils restent lisibles à l'écran.

Le contenu vient toujours du fichier cité ; seule la mise en page est ajoutée. Tout est
échappé (les journaux viennent d'un échantillon : données non fiables).

    python vues.py code    <fichier> <sortie.html> [--surligne MOTIF] [--titre TEXTE]
    python vues.py evenement <sysmon.csv> <sortie.html> --motif MOTIF [--eventid 13]
    python vues.py rapport <rapport.md> <sortie.html> --narration narration.json --durees durees.json
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import re
from pathlib import Path

import markdown

ICI = Path(__file__).resolve().parent
DEPOT = (ICI / "../..").resolve()
POLICES = (ICI / "../../src/malsight/tableau/static/fonts").resolve().as_uri()

STYLE = f"""
@font-face {{ font-family: "Source Sans 3"; src: url("{POLICES}/source-sans-3-latin.woff2") format("woff2"); font-weight: 200 900; }}
@font-face {{ font-family: "Source Serif 4"; src: url("{POLICES}/source-serif-4-600-latin.woff2") format("woff2"); font-weight: 600; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #F6F7F9; color: #0E2A47; font-family: "Source Sans 3", system-ui, sans-serif; }}
header {{ position: sticky; top: 0; z-index: 2; background: #0E2A47; color: #fff; padding: 14px 40px;
          display: flex; justify-content: space-between; align-items: baseline; font-size: 20px; }}
header b {{ font-size: 22px; }} header span {{ opacity: .75; font-family: Consolas, monospace; font-size: 17px; }}
main {{ padding: 24px 40px 160px; }}
pre.code {{ margin: 0; font: 21px/1.5 Consolas, "Cascadia Mono", monospace; white-space: pre-wrap; word-break: break-all; }}
pre.code .l {{ display: block; padding: 0 12px; border-left: 5px solid transparent; }}
pre.code .l::before {{ content: attr(data-n); display: inline-block; width: 3.2em; color: #8A97A8; user-select: none; }}
pre.code .l.vu {{ background: #FBEFE9; border-left-color: #B5461A; }}
table.ev {{ border-collapse: collapse; font-size: 22px; background: #fff; width: 100%; }}
table.ev th, table.ev td {{ text-align: left; padding: 9px 16px; border-bottom: 1px solid #E6EAF0; vertical-align: top; }}
table.ev th {{ width: 18%; color: #3E5068; font-weight: 600; }}
table.ev td {{ font-family: Consolas, monospace; word-break: break-all; }}
table.ev tr.vu td, table.ev tr.vu th {{ background: #FBEFE9; color: #0E2A47; }}
p.brut {{ font: 15px/1.4 Consolas, monospace; color: #5B6B7F; background: #fff; border: 1px solid #E6EAF0; padding: 10px 14px;
          white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin: 0 0 20px; }}
h2.ev {{ font-family: "Source Serif 4", Georgia, serif; font-size: 32px; margin: 8px 0 16px; }}
article.md {{ max-width: 1500px; font-size: 22px; line-height: 1.45; }}
article.md h1 {{ font-family: "Source Serif 4", Georgia, serif; font-size: 40px; margin: 10px 0 18px; }}
article.md h2 {{ font-family: "Source Serif 4", Georgia, serif; font-size: 31px; margin: 40px 0 14px; padding: 6px 14px;
                 border-left: 6px solid #D5DBE3; transition: background .4s, border-color .4s; }}
article.md h2.actif {{ background: #FBEFE9; border-left-color: #B5461A; }}
article.md table {{ border-collapse: collapse; background: #fff; font-size: 19px; width: 100%; }}
article.md th, article.md td {{ border: 1px solid #E6EAF0; padding: 7px 12px; text-align: left; vertical-align: top; }}
article.md th {{ background: #EEF2F6; }}
article.md code {{ font-family: Consolas, monospace; font-size: .9em; word-break: break-all; }}
article.md blockquote {{ margin: 0; padding: 10px 18px; background: #EEF2F6; border-left: 5px solid #0E2A47; }}
article.md a {{ color: #1F4E8C; }}
"""


VERS_SURLIGNE = ("<script>const v=document.querySelector('.vu');"
                 "if(v)setTimeout(()=>v.scrollIntoView({behavior:'smooth',block:'center'}),1800);</script>")


def page(titre: str, chemin: str, corps: str, script: str = "") -> str:
    try:                                   # chemin relatif au dépôt : rien du poste à l'écran
        chemin = str(Path(chemin).resolve().relative_to(DEPOT))
    except ValueError:
        pass
    return (f'<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>{html.escape(titre)}</title>'
            f"<style>{STYLE}</style></head><body><header><b>{html.escape(titre)}</b>"
            f"<span>{html.escape(chemin)}</span></header><main>{corps}</main>{script}</body></html>")


def vue_code(fichier: Path, surligne: str | None, titre: str | None) -> str:
    lignes = fichier.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    motif = re.compile(surligne, re.I) if surligne else None
    corps = "".join(
        f'<span class="l{" vu" if motif and motif.search(l) else ""}" data-n="{i}">{html.escape(l) or " "}</span>'
        for i, l in enumerate(lignes, 1))
    return page(titre or fichier.name, str(fichier), f'<pre class="code">{corps}</pre>', VERS_SURLIGNE)


def vue_evenement(fichier: Path, motif: str, eventid: str | None) -> str:
    with fichier.open(encoding="utf-8-sig", newline="") as fh:
        brutes = fh.read().splitlines()
    with fichier.open(encoding="utf-8-sig", newline="") as fh:
        lignes = list(csv.DictReader(fh))
    m = re.compile(motif, re.I)
    for n, r in enumerate(lignes, 2):
        if (not eventid or r.get("EventID") == eventid) and any(m.search(v or "") for v in r.values()):
            break
    else:
        raise SystemExit(f"Aucun événement ne contient {motif!r} dans {fichier}")
    rangs = "".join(
        f'<tr class="{"vu" if m.search(v) else ""}"><th>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>'
        for k, v in r.items() if v)
    corps = (f'<h2 class="ev">Événement Sysmon {html.escape(r.get("EventID", ""))}, ligne {n} du journal</h2>'
             f'<p class="brut">{html.escape(brutes[n - 1])}</p><table class="ev">{rangs}</table>')
    return page("Journal d'entrée : sysmon.csv", str(fichier), corps, VERS_SURLIGNE)


# Mots de la narration -> titre de section du rapport à mettre en avant à cet instant.
REPERES = [("liste officielle", "Techniques MITRE ATT&CK"), ("Le résumé", "Résumé"),
           ("les comportements", "Comportements"), ("propose en plus", "Suggestions"),
           ("contre-mesures", "Contre-mesures D3FEND"), ("les recommandations", "Recommandations"),
           ("les incertitudes", "Incertitudes"), ("rejeté", "Affirmations rejetées")]


def vue_rapport(fichier: Path, narration: Path, durees: Path) -> str:
    texte = fichier.read_text(encoding="utf-8")
    corps = markdown.markdown(texte.replace("&", "&amp;").replace("<", "&lt;"), extensions=["tables"])   # pas de HTML brut
    voix = next(s["voix"] for s in json.loads(narration.read_text(encoding="utf-8"))["scenes"] if s["id"] == "10-rapport")
    duree = json.loads(durees.read_text(encoding="utf-8-sig"))["10-rapport"]
    plan = [(round(voix.find(mot) / len(voix) * duree, 2), section) for mot, section in REPERES if mot in voix]
    script = ("<script>const plan=" + json.dumps(plan) + ";"
              "const h=[...document.querySelectorAll('article h2')];"
              "const go=s=>{const c=h.find(x=>x.textContent.startsWith(s));if(!c)return;"
              "h.forEach(x=>x.classList.remove('actif'));c.classList.add('actif');"
              "window.scrollTo({top:c.getBoundingClientRect().top+scrollY-80,behavior:'smooth'});};"
              "window.demarrer=()=>plan.forEach(([t,s])=>setTimeout(()=>go(s),t*1000+400));"
              "addEventListener('keydown',e=>{if(e.key==='Enter')window.demarrer()});</script>")
    return page("Rapport d'analyse (rendu)", str(fichier), f'<article class="md">{corps}</article>', script)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("vue", choices=["code", "evenement", "rapport"])
    p.add_argument("fichier", type=Path)
    p.add_argument("sortie", type=Path)
    p.add_argument("--surligne"); p.add_argument("--titre"); p.add_argument("--motif")
    p.add_argument("--eventid"); p.add_argument("--narration", type=Path); p.add_argument("--durees", type=Path)
    a = p.parse_args()
    if a.vue == "code":
        out = vue_code(a.fichier, a.surligne, a.titre)
    elif a.vue == "evenement":
        out = vue_evenement(a.fichier, a.motif, a.eventid)
    else:
        out = vue_rapport(a.fichier, a.narration, a.durees)
    a.sortie.parent.mkdir(parents=True, exist_ok=True)
    a.sortie.write_text(out, encoding="utf-8")
    print(a.sortie)


if __name__ == "__main__":
    main()
