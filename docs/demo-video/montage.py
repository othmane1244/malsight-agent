"""Monte la vidéo de démo à partir des prises (une par scène) et de la voix off.

Pour chaque scène : accélération des attentes (sandbox, LLM) avec la mention « Accéléré ×N »,
arrêt sur image si la voix est plus longue que la prise, sous-titres incrustés, fondu entre
scènes. Produit une vidéo muette et la piste de voix complète, puis assembler-son.ps1 les réunit.

    python montage.py <dossier video-demo> [--sortie malsight-demo.mp4]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import wave
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

ICI = Path(__file__).resolve().parent
IPS = 25
DECALAGE_VOIX = 0.6          # la voix commence 0,6 s après le début de la scène
APRES_VOIX = 0.9             # silence minimal après la voix
FONDU = 0.32                 # fondu enchaîné entre deux scènes (s)
# Scènes d'attente à accélérer : durée visée = voix + marge (s).
ACCELERER = {"05-labo": 6.0, "08-analyser": 4.0}
POLICE = "C:/Windows/Fonts/seguisb.ttf"


def morceaux(texte: str, maxi: int = 92) -> list[str]:
    """Découpe la narration en sous-titres d'une ou deux lignes, aux frontières de phrase."""
    phrases = [p.strip() for p in re.split(r"(?<=[.?!;])\s+", texte) if p.strip()]
    out: list[str] = []
    for p in phrases:
        while len(p) > maxi:
            coupe = p.rfind(", ", 0, maxi)
            coupe = coupe + 1 if coupe > maxi // 3 else p.rfind(" ", 0, maxi)
            out.append(p[:coupe].strip()); p = p[coupe:].strip()
        if out and len(out[-1]) + len(p) + 1 <= maxi * 0.75:
            out[-1] = f"{out[-1]} {p}"
        else:
            out.append(p)
    return out


def bandeau(texte: str, largeur: int, hauteur: int, taille: int = 36) -> tuple[np.ndarray, tuple[int, int]]:
    """Sous-titre : texte blanc sur fond sombre arrondi ; renvoie l'image RGBA et sa position."""
    police = ImageFont.truetype(POLICE, taille)
    lignes, ligne = [], ""
    for mot in texte.split():
        essai = f"{ligne} {mot}".strip()
        if police.getlength(essai) > largeur * 0.72 and ligne:
            lignes.append(ligne); ligne = mot
        else:
            ligne = essai
    lignes.append(ligne)
    interligne = int(taille * 1.32)
    lw = int(max(police.getlength(l) for l in lignes)) + 64
    lh = interligne * len(lignes) + 30
    img = Image.new("RGBA", (lw, lh), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, lw - 1, lh - 1), radius=14, fill=(10, 22, 38, 205))
    for i, l in enumerate(lignes):
        d.text(((lw - police.getlength(l)) / 2, 13 + i * interligne), l, font=police, fill=(255, 255, 255, 255))
    return np.asarray(img), ((largeur - lw) // 2, hauteur - lh - 64)


def pastille(texte: str) -> np.ndarray:
    police = ImageFont.truetype(POLICE, 28)
    lw = int(police.getlength(texte)) + 44
    img = Image.new("RGBA", (lw, 52), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, lw - 1, 51), radius=26, fill=(181, 70, 26, 235))
    d.text((22, 8), texte, font=police, fill=(255, 255, 255, 255))
    return np.asarray(img)


def incruster(image: np.ndarray, rgba: np.ndarray, x: int, y: int) -> None:
    h, w = rgba.shape[:2]
    zone = image[y:y + h, x:x + w].astype(np.float32)
    a = rgba[:, :, 3:4].astype(np.float32) / 255.0
    couleur = rgba[:, :, 2::-1].astype(np.float32)          # RGB -> BGR
    image[y:y + h, x:x + w] = (zone * (1 - a) + couleur * a).astype(np.uint8)


class Prise:
    """Lecture séquentielle d'une prise (une prise de 4 min ne tient pas en mémoire)."""

    def __init__(self, video: Path):
        self.c = cv2.VideoCapture(str(video))
        self.n = int(self.c.get(cv2.CAP_PROP_FRAME_COUNT))
        self.i, self.image = -1, None

    def __getitem__(self, k: int) -> np.ndarray:
        while self.i < k:
            ok = self.c.grab() if self.i < k - 1 else False
            if self.i == k - 1:
                ok, f = self.c.read()
                if ok:
                    self.image = f
            if not ok:
                self.n = self.i + 1          # fin réelle plus tôt que l'en-tête
                break
            self.i += 1
        return self.image

    def __len__(self) -> int:
        return self.n


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("dossier", type=Path)
    p.add_argument("--sortie", default="malsight-demo.mp4")
    p.add_argument("--scenes", default="", help="Scènes à garder, ex. 04-echantillon,05-labo (défaut : toutes)")
    a = p.parse_args()
    garder = {x.strip() for x in a.scenes.split(",") if x.strip()}
    racine = a.dossier.resolve()
    narration = json.loads((ICI / "narration.json").read_text(encoding="utf-8"))["scenes"]
    durees = json.loads((racine / "voix/durees.json").read_text(encoding="utf-8-sig"))
    prises = [s for s in narration if (racine / "prises" / f"{s['id']}.mp4").exists()
              and (not garder or s["id"] in garder)]
    muet = racine / "muet.mp4"
    ecrit = None
    voix_totale: list[np.ndarray] = []
    taux = None
    t_total = 0.0
    precedente = None
    for s in prises:
        images = Prise(racine / "prises" / f"{s['id']}.mp4")
        h, w = images[0].shape[:2]
        if ecrit is None:
            ecrit = cv2.VideoWriter(str(muet), cv2.VideoWriter_fourcc(*"avc1"), IPS, (w, h))
        d_voix = float(durees[s["id"]])
        d_prise = len(images) / IPS
        vitesse = 1.0
        if s["id"] in ACCELERER:
            vitesse = max(1.0, d_prise / (d_voix + ACCELERER[s["id"]]))
        duree = max(d_prise / vitesse, DECALAGE_VOIX + d_voix + APRES_VOIX)
        n = int(round(duree * IPS))
        # Sous-titres répartis au prorata du nombre de caractères.
        parts = morceaux(s["texte"])
        total = sum(len(x) for x in parts)
        t, plan = DECALAGE_VOIX, []
        for x in parts:
            dt = d_voix * len(x) / total
            plan.append((t, t + dt, *bandeau(x, w, h)))
            t += dt
        badge = pastille(f"Accéléré ×{vitesse:.0f}") if vitesse >= 1.5 else None
        for k in range(n):
            tk = k / IPS
            src = min(int(tk * vitesse * IPS), len(images) - 1)
            img = images[src].copy()
            for debut, fin, rgba, (x, y) in plan:
                if debut <= tk < fin:
                    incruster(img, rgba, x, y)
            if badge is not None and src < len(images) - 1:
                incruster(img, badge, w - badge.shape[1] - 40, 36)
            if precedente is not None and tk < FONDU:
                img = cv2.addWeighted(precedente, 1 - tk / FONDU, img, tk / FONDU, 0)
            if not voix_totale and tk < 0.6:                       # ouverture au noir
                img = (img * (tk / 0.6)).astype(np.uint8)
            if s is prises[-1] and tk > duree - 1.0:               # fermeture au noir
                img = (img * max(0.0, (duree - tk) / 1.0)).astype(np.uint8)
            ecrit.write(img)
            derniere = img
        precedente = derniere
        with wave.open(str(racine / "voix" / f"{s['id']}.wav")) as wv:
            taux = taux or wv.getframerate()
            son = np.frombuffer(wv.readframes(wv.getnframes()), dtype=np.int16)
        piste = np.zeros(int(round(n / IPS * taux)), dtype=np.int16)
        debut = int(DECALAGE_VOIX * taux)
        piste[debut:debut + len(son)] = son[: len(piste) - debut]
        voix_totale.append(piste)
        t_total += n / IPS
        print(f"{s['id']:<16} prise {d_prise:6.1f} s  vitesse ×{vitesse:4.1f}  voix {d_voix:5.1f} s  -> {n / IPS:5.1f} s")
    ecrit.release()
    with wave.open(str(racine / "voix_complete.wav"), "wb") as wv:
        wv.setnchannels(1); wv.setsampwidth(2); wv.setframerate(taux)
        wv.writeframes(np.concatenate(voix_totale).tobytes())
    print(f"Durée totale : {int(t_total // 60)} min {int(t_total % 60):02d} s")
    subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ICI / "assembler-son.ps1"),
                    "-Video", str(muet), "-Son", str(racine / "voix_complete.wav"), "-Sortie", str(racine / a.sortie)],
                   check=True)


if __name__ == "__main__":
    main()
