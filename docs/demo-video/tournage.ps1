<#
.SYNOPSIS
    Tourne la vidéo de démo de MalSight : joue chaque scène (diapositives, commandes réelles,
    pages de lecture, tableau de bord) et l'enregistre dans un clip séparé.

.DESCRIPTION
    À lancer dans Windows Terminal en plein écran, depuis la racine du dépôt :
        wt -F powershell -NoExit -NoProfile -ExecutionPolicy Bypass -File docs\demo-video\tournage.ps1
    Les commandes sont réellement exécutées ; seule la frappe est simulée, à vitesse régulière.
    La scène 05 lance T12 dans la Windows Sandbox sans réseau (D3) : accord donné pour T12.
    Prérequis : Ollama démarré, tableau de bord servi sur http://127.0.0.1:8765,
    C:\labo\resultats vide, voix off générée (voix.ps1).

.PARAMETER Scenes
    Identifiants des scènes à tourner (défaut : toutes), ex. 01-titre,03-concept.

.PARAMETER SansLabo
    Prise d'essai : remplace la collecte en sandbox par la collecte déjà archivée de T12.
#>
param(
    [string[]]$Scenes = @(),
    [switch]$SansLabo,
    [string]$Sortie = (Join-Path $PSScriptRoot '..\..\..\video-demo'),
    [string]$Python = "$env:USERPROFILE\miniconda3\python.exe",
    [string]$Tableau = 'http://127.0.0.1:8765'
)
$ErrorActionPreference = 'Stop'
$Scenes = @($Scenes | ForEach-Object { $_ -split ',' } | Where-Object { $_ })   # -File ne découpe pas les listes
Add-Type -AssemblyName System.Windows.Forms
$Depot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Sortie = [IO.Path]::GetFullPath($Sortie)
$Prises = Join-Path $Sortie 'prises'; $Pages = Join-Path $Sortie 'pages'
New-Item -ItemType Directory -Force -Path $Prises, $Pages | Out-Null
$Durees = Get-Content (Join-Path $Sortie 'voix\durees.json') -Raw | ConvertFrom-Json
$Profil = Join-Path $env:TEMP 'malsight-demo-edge'
$Edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$VenvPy = Join-Path $Depot '.venv\Scripts\python.exe'
$env:PATH = (Join-Path $Depot '.venv\Scripts') + ';' + $env:PATH
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = [Text.Encoding]::UTF8          # accents et symboles des sorties malsight
Set-Location $Depot
$Sha = '561a7e11d3359407846f22cabacbe578fe4b49555660b122e90cd9c2d1d39586'
$Archive = 'cases\T12\T12_scenario_combine.ps1_20261102-133551'   # relatif : pas d'espace à citer
$Collecte = if ($SansLabo) { $Archive } else { 'C:\labo\resultats' }

function Tourner([string]$id) { -not $Scenes -or $Scenes -contains $id }
function Duree([string]$id) { [double]$Durees.$id }

# --- Enregistrement --------------------------------------------------------------------------
$script:capture = $null
function Debut-Prise([string]$id) {
    $video = Join-Path $Prises "$id.mp4"
    Remove-Item "$video", ($video -replace '\.mp4$', '.pret'), ($video -replace '\.mp4$', '.json'), "$Prises\arret" -ErrorAction SilentlyContinue
    $script:capture = Start-Process $Python -ArgumentList @("`"$PSScriptRoot\capture.py`"", "`"$video`"", "`"$Prises\arret`"") `
        -WindowStyle Hidden -PassThru
    while (-not (Test-Path ($video -replace '\.mp4$', '.pret'))) { Start-Sleep -Milliseconds 100 }
}
function Fin-Prise {
    New-Item -ItemType File -Path "$Prises\arret" -Force | Out-Null
    $script:capture.WaitForExit(); Remove-Item "$Prises\arret"
}
function Tenir([double]$secondes) { Start-Sleep -Milliseconds ([int]($secondes * 1000)) }

# --- Terminal : frappe simulée, exécution réelle ---------------------------------------------
function Invite { Write-Host 'PS ' -NoNewline -ForegroundColor DarkGray; Write-Host 'malsight-agent> ' -NoNewline -ForegroundColor Cyan }
function Taper([string]$commande, [int]$ms = 32) {
    Invite
    foreach ($c in $commande.ToCharArray()) { Write-Host $c -NoNewline -ForegroundColor White; Start-Sleep -Milliseconds $ms }
    Start-Sleep -Milliseconds 450; Write-Host ''
    Invoke-Expression $commande | Out-Host
}

# --- Edge en plein écran (profil séparé, sans toucher au profil de l'utilisateur) ------------
function Ouvrir-Edge([string]$url, [double]$attente = 4.5) {
    Start-Process $Edge -ArgumentList @("--kiosk", "`"$url`"", "--edge-kiosk-type=fullscreen", "--user-data-dir=`"$Profil`"",
        "--no-first-run", "--no-default-browser-check", "--force-device-scale-factor=1.25", "--disable-features=Translate")
    Tenir $attente
}
function Fermer-Edge {
    Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" | Where-Object { $_.CommandLine -like "*malsight-demo-edge*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Tenir 1.2
}
function Touche([string]$k) { [System.Windows.Forms.SendKeys]::SendWait($k) }
function Uri([string]$chemin) { ([Uri](Resolve-Path $chemin).Path).AbsoluteUri }
function Defiler([int]$fois, [double]$pause = 0.25) { for ($i = 0; $i -lt $fois; $i++) { Touche '{DOWN}'; Tenir $pause } }

function Scene-Edge([string]$id, [string]$url, [double]$marge = 1.5, [scriptblock]$pendant = $null) {
    Ouvrir-Edge $url
    Debut-Prise $id
    Touche '{ENTER}'
    $t0 = Get-Date
    if ($pendant) { & $pendant }
    $reste = (Duree $id) + $marge - ((Get-Date) - $t0).TotalSeconds
    if ($reste -gt 0) { Tenir $reste }
    Fin-Prise; Fermer-Edge
}
function Scene-Terminal([string]$id, [scriptblock]$actions, [double]$marge = 2) {
    Clear-Host; Tenir 0.6
    Debut-Prise $id
    $t0 = Get-Date
    & $actions
    Write-Host ("`n" * 4)                      # la sortie remonte au-dessus des sous-titres
    $reste = (Duree $id) + $marge - ((Get-Date) - $t0).TotalSeconds
    if ($reste -gt 0) { Tenir $reste } else { Tenir 2.5 }
    Fin-Prise
}

# --- Préparation ------------------------------------------------------------------------------
Write-Host 'Préparation du tournage...' -ForegroundColor Cyan
try { Invoke-WebRequest "$Tableau/index.html" -UseBasicParsing -TimeoutSec 5 | Out-Null }
catch { throw "Tableau de bord injoignable sur $Tableau : lancer le serveur avant le tournage." }
if (-not $SansLabo -and (Tourner '05-labo') -and (Get-ChildItem C:\labo\resultats -Force | Select-Object -First 1)) {
    throw 'C:\labo\resultats n''est pas vide : archiver puis vider avant de tourner la scène 05.'
}
& ollama run gemma4:e4b 'Réponds juste : prêt' | Out-Null      # modèle chargé avant la scène 08
& $VenvPy "$PSScriptRoot\vues.py" code "$Depot\lab\echantillons-test\T12_scenario_combine.ps1" "$Pages\04-echantillon.html" `
    --titre 'Échantillon de test T12 (script bénin)' --surligne 'systeminfo|New-ItemProperty|Resolve-DnsName' | Out-Null
$host.UI.RawUI.WindowTitle = 'MalSight · démo'
1..6 | ForEach-Object { Touche '^='; Start-Sleep -Milliseconds 120 }   # police du terminal agrandie (fenêtre seulement)
Clear-Host

# --- Scènes -----------------------------------------------------------------------------------
if (Tourner '01-titre') { Scene-Edge '01-titre' (Uri "$PSScriptRoot\diapos\01-titre.html") 2 }

if (Tourner '02-probleme') {
    Scene-Terminal '02-probleme' {
        Taper "Get-Content .\cases\T12\T12_scenario_combine.ps1_20261102-133551\procmon.csv -TotalCount 2500" 18
        Tenir 1
        Taper "(Get-Content .\cases\T12\T12_scenario_combine.ps1_20261102-133551\procmon.csv).Count" 18
    }
}

if (Tourner '03-concept') { Scene-Edge '03-concept' (Uri "$PSScriptRoot\diapos\03-concept.html") 2.5 }

if (Tourner '04-echantillon') {
    Scene-Edge '04-echantillon' (Uri "$Pages\04-echantillon.html") 1.5 { Tenir 6; Defiler 10 0.35 }
}

if (Tourner '05-labo') {
    if ($SansLabo) {
        Scene-Terminal '05-labo' { Taper '.\lab\scripts\lancer-analyse.ps1 -Echantillon T12 -SansLancer' }
    } else {
        Scene-Terminal '05-labo' { Taper '.\lab\scripts\lancer-analyse.ps1 -Echantillon T12' } 1
    }
}

if (Tourner '06-comparer') { Scene-Terminal '06-comparer' { Taper "malsight comparer $Collecte" } }

if (Tourner '07-extraire') {
    Scene-Terminal '07-extraire' { Taper "malsight extract lab\echantillons-test\T12_scenario_combine.ps1 --labo $Collecte" }
}

if (Tourner '08-analyser') { Scene-Terminal '08-analyser' { Taper "malsight analyze cases\$Sha\case.json" 14 } 1 }

# Pages de lecture tirées des fichiers produits à l'instant (hors caméra).
$cas = Join-Path $Depot "cases\$Sha"
$sysmon = (Get-ChildItem $Collecte -Recurse -Filter sysmon.csv | Select-Object -First 1).FullName
& $VenvPy "$PSScriptRoot\vues.py" code "$cas\rapport.md" "$Pages\09-rapport-md.html" --titre 'rapport.md' --surligne 'valider par un analyste' | Out-Null
& $VenvPy "$PSScriptRoot\vues.py" rapport "$cas\rapport.md" "$Pages\10-rapport.html" --narration "$PSScriptRoot\narration.json" --durees "$Sortie\voix\durees.json" | Out-Null
& $VenvPy "$PSScriptRoot\vues.py" evenement $sysmon "$Pages\11-entree.html" --motif MalsightTest12 --eventid 13 | Out-Null
& $VenvPy "$PSScriptRoot\vues.py" code "$cas\iocs.stix.json" "$Pages\12-stix.html" --titre 'iocs.stix.json (STIX 2.1)' --surligne '"pattern": "\[domain' | Out-Null

if (Tourner '09-rapport-md') { Scene-Edge '09-rapport-md' (Uri "$Pages\09-rapport-md.html") 1.5 }
if (Tourner '10-rapport') { Scene-Edge '10-rapport' (Uri "$Pages\10-rapport.html") 2.5 }
if (Tourner '11-entree') { Scene-Edge '11-entree' (Uri "$Pages\11-entree.html") 2 }
if (Tourner '12-stix') { Scene-Edge '12-stix' (Uri "$Pages\12-stix.html") 2 }
if (Tourner '13-tableau') {
    Scene-Edge '13-tableau' "$Tableau/evaluation.html" 2 { Tenir 3; Defiler 8 0.4 }
}
if (Tourner '14-dataset') { Scene-Edge '14-dataset' "$Tableau/dataset.html#mesure" 2 }
if (Tourner '15-injection') { Scene-Edge '15-injection' "$Tableau/injection.html" 2 }
if (Tourner '16-conclusion') { Scene-Edge '16-conclusion' (Uri "$PSScriptRoot\diapos\16-conclusion.html") 3 }

Clear-Host
Write-Host "Tournage terminé : $Prises" -ForegroundColor Green
Get-ChildItem $Prises -Filter *.json | ForEach-Object {
    '{0,-16} {1,6:N1} s' -f $_.BaseName, ((Get-Content $_.FullName -Raw | ConvertFrom-Json).duree) }
