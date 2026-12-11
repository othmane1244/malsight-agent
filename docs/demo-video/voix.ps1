<#
.SYNOPSIS
    Génère la voix off de la vidéo de démo (une piste WAV par scène) avec la synthèse vocale
    de Windows, et écrit la durée de chaque piste dans durees.json.
.EXAMPLE
    .\docs\demo-video\voix.ps1 -Sortie ..\video-demo\voix
#>
param([Parameter(Mandatory)][string]$Sortie)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Speech
$n = Get-Content (Join-Path $PSScriptRoot 'narration.json') -Raw -Encoding UTF8 | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path $Sortie | Out-Null
$durees = [ordered]@{}
foreach ($s in $n.scenes) {
    $synth = New-Object System.Speech.Synthesis.SpeechSynthesizer
    $synth.SelectVoice($n.voix)
    $synth.Rate = $n.vitesse
    $wav = Join-Path $Sortie "$($s.id).wav"
    $synth.SetOutputToWaveFile($wav)
    $synth.Speak($s.voix)
    $synth.Dispose()
    $octets = (Get-Item $wav).Length - 44
    $lecteur = [IO.BinaryReader]::new([IO.File]::OpenRead($wav))
    $lecteur.BaseStream.Seek(28, 'Begin') | Out-Null
    $debit = $lecteur.ReadInt32(); $lecteur.Close()
    $durees[$s.id] = [math]::Round($octets / $debit, 2)
    Write-Host ("{0,-16} {1,6:N1} s" -f $s.id, $durees[$s.id])
}
$durees | ConvertTo-Json | Set-Content (Join-Path $Sortie 'durees.json') -Encoding UTF8
