<#
.SYNOPSIS
    Ajoute la piste de voix off (WAV) à la vidéo muette, avec le composeur vidéo intégré à
    Windows (Windows.Media.Editing) : MP4 final en H.264 + AAC, sans logiciel à installer.
.EXAMPLE
    .\assembler-son.ps1 -Video muet.mp4 -Son voix.wav -Sortie malsight-demo.mp4
#>
param([Parameter(Mandatory)][string]$Video, [Parameter(Mandatory)][string]$Son,
      [Parameter(Mandatory)][string]$Sortie)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
$null = [Windows.Media.Editing.MediaComposition, Windows.Media.Editing, ContentType = WindowsRuntime]
$null = [Windows.Media.MediaProperties.MediaEncodingProfile, Windows.Media.MediaProperties, ContentType = WindowsRuntime]

$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' }
$asTaskProgres = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperationWithProgress`2' }
function Attendre($op, [Type]$type) {
    $t = $asTask.MakeGenericMethod($type).Invoke($null, @($op)); $t.Wait(-1) | Out-Null; $t.Result
}
function Attendre2($op, [Type]$type, [Type]$progres) {
    $t = $asTaskProgres.MakeGenericMethod($type, $progres).Invoke($null, @($op)); $t.Wait(-1) | Out-Null; $t.Result
}
$Video = (Resolve-Path $Video).Path; $Son = (Resolve-Path $Son).Path
$dossier = Split-Path ([IO.Path]::GetFullPath($Sortie)); $nom = Split-Path $Sortie -Leaf
$fV = Attendre ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Video)) ([Windows.Storage.StorageFile])
$fS = Attendre ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Son)) ([Windows.Storage.StorageFile])
$clip = Attendre ([Windows.Media.Editing.MediaClip]::CreateFromFileAsync($fV)) ([Windows.Media.Editing.MediaClip])
$piste = Attendre ([Windows.Media.Editing.BackgroundAudioTrack]::CreateFromFileAsync($fS)) ([Windows.Media.Editing.BackgroundAudioTrack])
$compo = New-Object Windows.Media.Editing.MediaComposition
# PowerShell 5.1 ne projette pas les collections WinRT : appel de Add par réflexion.
[System.Collections.Generic.ICollection[Windows.Media.Editing.MediaClip]].GetMethod('Add').Invoke($compo.Clips, @($clip)) | Out-Null
[System.Collections.Generic.ICollection[Windows.Media.Editing.BackgroundAudioTrack]].GetMethod('Add').Invoke($compo.BackgroundAudioTracks, @($piste)) | Out-Null
$rep = Attendre ([Windows.Storage.StorageFolder]::GetFolderFromPathAsync($dossier)) ([Windows.Storage.StorageFolder])
$fO = Attendre ($rep.CreateFileAsync($nom, [Windows.Storage.CreationCollisionOption]::ReplaceExisting)) ([Windows.Storage.StorageFile])
$profil = [Windows.Media.MediaProperties.MediaEncodingProfile]::CreateMp4([Windows.Media.MediaProperties.VideoEncodingQuality]::HD1080p)
$profil.Video.Width = $clip.GetVideoEncodingProperties().Width
$profil.Video.Height = $clip.GetVideoEncodingProperties().Height
$profil.Video.Bitrate = 12000000
$res = Attendre2 ($compo.RenderToFileAsync($fO, [Windows.Media.Editing.MediaTrimmingPreference]::Precise, $profil)) `
    ([Windows.Media.Transcoding.TranscodeFailureReason]) ([double])
Write-Host "Rendu : $res -> $($fO.Path)"
if ("$res" -ne 'None') { exit 1 }
