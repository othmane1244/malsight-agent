"""Enregistre l'écran principal dans une vidéo à cadence fixe, jusqu'à l'apparition d'un
fichier d'arrêt. Utilisé par tournage.ps1, une scène à la fois.

    python capture.py <sortie.mp4> <fichier_arret> [--ips 25]

Écrit ``<sortie>.pret`` dès la première image, puis ``<sortie>.json`` (durée, images) à la fin.
Nécessite OpenCV et Pillow (ex. Miniconda) ; aucun FFmpeg externe.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import cv2
import numpy as np
from PIL import ImageGrab


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("sortie", type=Path)
    p.add_argument("arret", type=Path)
    p.add_argument("--ips", type=int, default=25)
    a = p.parse_args()
    image = ImageGrab.grab()
    h, w = image.height, image.width
    ecrit = cv2.VideoWriter(str(a.sortie), cv2.VideoWriter_fourcc(*"avc1"), a.ips, (w, h))
    if not ecrit.isOpened():
        ecrit = cv2.VideoWriter(str(a.sortie), cv2.VideoWriter_fourcc(*"mp4v"), a.ips, (w, h))
    a.sortie.with_suffix(".pret").write_text("ok", encoding="utf-8")
    debut, n = time.perf_counter(), 0
    while not a.arret.exists():
        image = cv2.cvtColor(np.asarray(ImageGrab.grab()), cv2.COLOR_RGB2BGR)
        # Cadence fixe : on répète l'image autant de fois que le temps écoulé l'exige.
        attendu = int((time.perf_counter() - debut) * a.ips) + 1
        while n < attendu:
            ecrit.write(image)
            n += 1
    ecrit.release()
    a.sortie.with_suffix(".json").write_text(json.dumps({"images": n, "ips": a.ips, "duree": n / a.ips}),
                                             encoding="utf-8")


if __name__ == "__main__":
    main()
