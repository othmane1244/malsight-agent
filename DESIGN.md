# DESIGN.md : tableau de bord MalSight

Surface : site HTML statique produit par `malsight tableau` (code dans `src/malsight/tableau/`).
Mode : outil de travail (le visiteur accomplit une tâche). Public : le jury de soutenance et
l'analyste, à égalité. Contexte produit : [`PRODUCT.md`](PRODUCT.md).

## Univers : rapport d'enquête technique

Les résultats se lisent comme un rapport d'enquête après incident : **constatations** numérotées et
sourcées, puis lecture, limites et sources. On refuse le mur de tuiles KPI et les graphiques décoratifs
du tableau de bord SOC habituel : chaque chiffre est une phrase qui dit ce qu'il mesure.

Signature : les renvois `C-n` et le **fil de preuve** (source → vérité terrain → calcul → exemple :
règle → observation → processus). Sur une fiche de cas, chaque technique officielle affiche sa propre
chaîne processus → observation → règle → technique.

## Couleurs

| Rôle | Valeur | Usage |
| --- | --- | --- |
| Marine | `#0E2A47` | bandeau, texte principal, filets forts |
| Papier | `#F6F7F9` | fond de page |
| Blanc | `#FFFFFF` | tableaux, fiches, panneau de preuve |
| Renvoi | `#B5461A` | numéros `C-n`, sélection, focus, avertissements ; la seule couleur d'accent |
| Établi | `#1F5E3B` sur `#E8F2EC` | technique établie par les outils |
| Suggéré | `#1F4E8C` sur `#E8EFF8` | suggestion du LLM (hors liste officielle) |
| Rejeté | `#5E6875` sur `#EFF0F2` | affirmation rejetée, technique manquée |
| Texte secondaire | `#3E5068`, `#5B6B7F` | chapeaux, libellés (contraste ≥ 4,5:1) |

Un état n'est **jamais** porté par la couleur seule : chaque pastille a une icône SVG (coche, cercle
pointillé, croix, triangle) et un libellé. Thème clair uniquement : la scène d'usage est la soutenance
au vidéoprojecteur et le poste de l'analyste en journée.

## Typographie

- Interface et texte : Source Sans 3 (variable, auto-hébergée dans `static/fonts/`).
- Titres de section : Source Serif 4 semi-gras.
- Code, chemins, preuves : police à chasse fixe du système, seulement pour des données.
- Chiffres tabulaires partout (`font-variant-numeric: tabular-nums`), virgule décimale française.
- Numérotation décimale des sections (1, 1.1, 2…) : elle porte l'information des renvois.

## Mise en page

- Bandeau marine de 64 px avec la navigation (Synthèse, Évaluation, Cas, Dataset public, Anti-injection).
- Sommaire numéroté à gauche (240 px), contenu au centre, et sur la synthèse le panneau « Fil de preuve »
  à droite (360 px), fixe pendant le défilement.
- Une zone dominante par écran. Sous 1180 px, le panneau de preuve passe sous le contenu ; sous 820 px,
  le sommaire devient une ligne et le bandeau n'est plus fixe.

## Règles éthiques et de sécurité (non négociables)

- Lecture seule et hors ligne : aucune requête réseau, aucun lien externe, police auto-hébergée.
  Une politique CSP (`default-src 'none'`) est posée sur chaque page.
- Indicateurs neutralisés (`hxxp://`, `exemple[.]com`, `10[.]0[.]0[.]1`) et jamais rendus en lien.
- Tout texte venu des rapports ou des journaux passe par l'échappement automatique de Jinja2 ;
  le Markdown du LLM n'est interprété que pour les segments `code`, après échappement.
- Développement et validation sont toujours affichés séparément, jamais additionnés.
- La partie validation du dataset public n'est jamais évaluée par le tableau de bord.
- Les verdicts de revue restent dans le navigateur (stockage local) et s'exportent en JSON.

## Revue finale (10 décembre 2026)

Vérifié dans le navigateur à 1440 × 900 et 375 × 812 : constatations et fil de preuve, choix au
clavier (Entrée, focus déplacé sur le panneau), revue des faux positifs (verdict conservé après
rechargement, filtres), aucun débordement horizontal sur mobile, aucune erreur de console, aucun lien
externe. Détecteur de design : un seul signalement, la colonne de preuve plus courte que le contenu,
accepté car le panneau est fixe pendant le défilement.
