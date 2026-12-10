// MalSight · tableau de bord. Aucun accès réseau : ce script ne fait que sélectionner un fil de
// preuve et garder les verdicts de revue dans le stockage local du navigateur (export JSON).
"use strict";
document.documentElement.classList.remove("sans-js");

// --- Synthèse : choisir la constatation dont on affiche le fil de preuve ---
(function () {
  const items = document.querySelectorAll(".constatation[data-fil]");
  if (!items.length) return;
  function choisir(id, focus) {
    items.forEach((li) => {
      const actif = li.dataset.fil === id;
      li.setAttribute("aria-current", actif ? "true" : "false");
      li.querySelector("button").setAttribute("aria-pressed", actif ? "true" : "false");
    });
    document.querySelectorAll(".fil [data-fil]").forEach((f) => { f.hidden = f.dataset.fil !== id; });
    if (focus) document.getElementById("fil-titre").focus({ preventScroll: window.innerWidth > 1180 });
  }
  items.forEach((li) => li.querySelector("button").addEventListener("click", () => choisir(li.dataset.fil, true)));
  const depuisAncre = location.hash.slice(1);
  choisir([...items].some((li) => li.dataset.fil === depuisAncre) ? depuisAncre : items[0].dataset.fil, false);
})();

// --- Dataset : revue des faux positifs bruts ---
(function () {
  const table = document.getElementById("revue-table");
  if (!table) return;
  const CLE = "malsight.revue.v1";
  let verdicts = {};
  try { verdicts = JSON.parse(localStorage.getItem(CLE) || "{}"); } catch (e) { verdicts = {}; }
  const lignes = [...table.querySelectorAll("tbody tr")];
  const filtreT = document.getElementById("filtre-technique");
  const filtreV = document.getElementById("filtre-verdict");
  const compteur = document.getElementById("revue-compteur");
  const statut = document.getElementById("revue-statut");

  function sauver() {
    try { localStorage.setItem(CLE, JSON.stringify(verdicts)); statut.textContent = "Verdicts enregistrés dans ce navigateur."; }
    catch (e) { statut.textContent = "Stockage local indisponible : exportez vos verdicts avant de fermer la page."; }
  }
  function maj() {
    let visibles = 0, revues = 0;
    lignes.forEach((tr) => {
      const v = verdicts[tr.dataset.id] || "";
      if (v) revues++;
      const ok = (!filtreT.value || tr.dataset.technique === filtreT.value) &&
                 (!filtreV.value || (filtreV.value === "aucun" ? !v : v === filtreV.value));
      tr.hidden = !ok;
      if (ok) visibles++;
    });
    compteur.textContent = `${visibles} ligne${visibles > 1 ? "s" : ""} affichée${visibles > 1 ? "s" : ""} · ${revues} revue${revues > 1 ? "s" : ""} sur ${lignes.length}`;
  }
  lignes.forEach((tr) => {
    const sel = tr.querySelector("select");
    sel.value = verdicts[tr.dataset.id] || "";
    sel.addEventListener("change", () => {
      if (sel.value) verdicts[tr.dataset.id] = sel.value; else delete verdicts[tr.dataset.id];
      sauver(); maj();
    });
  });
  filtreT.addEventListener("change", maj);
  filtreV.addEventListener("change", maj);
  document.getElementById("revue-export").addEventListener("click", () => {
    const sortie = lignes.filter((tr) => verdicts[tr.dataset.id]).map((tr) => ({
      id: tr.dataset.id, technique: tr.dataset.technique, verdict: verdicts[tr.dataset.id] }));
    const blob = new Blob([JSON.stringify({ format: "malsight-revue-v1", verdicts: sortie }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = "revue_faux_positifs.json";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    statut.textContent = `${sortie.length} verdict${sortie.length > 1 ? "s" : ""} exporté${sortie.length > 1 ? "s" : ""}.`;
  });
  maj();
})();
