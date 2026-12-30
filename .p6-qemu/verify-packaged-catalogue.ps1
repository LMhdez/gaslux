Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$root = (Get-Location).Path
$source = (Resolve-Path .\.p6iso).Path
$head = '3e3f5ca4ff81c5f0b3b6eeb2a819872dcad361bd'
$env:RUNNER_TEMP = (New-Item -ItemType Directory .\.p6-catalogue).FullName
$env:TEMP = $env:RUNNER_TEMP
$env:TMP = $env:RUNNER_TEMP
$env:TMPDIR = $env:RUNNER_TEMP
$env:PYTHONPATH = (Resolve-Path .\phase2-package-770-b0faf176\.phase2-build-temp\python).Path
$env:TAG = $head.Substring(0, 7)
Remove-Item Env:CATALOG_PATH,Env:PUBLIC_KEY_PATH,Env:USE_EMBEDDED_KEY -ErrorAction SilentlyContinue
$metadata = (New-Item -ItemType Directory -Force (Join-Path $env:RUNNER_TEMP 'release-metadata\lab-metadata')).FullName
$wpf = (New-Item -ItemType Directory (Join-Path $env:RUNNER_TEMP 'release-wpf')).FullName
$zip = "GASLUX-$env:TAG-windows-x64.zip"
Copy-Item -LiteralPath ".\.p6win\$zip" -Destination $wpf
Set-Location (Join-Path $root '.p6win')
if ((git rev-parse HEAD) -cne $head) { throw 'Unexpected verification checkout' }
$receipt = Get-Content (Join-Path $root '.p6-evidence\iso-evidence.json') -Raw | ConvertFrom-Json
if ($receipt.Count -ne 2) { throw 'The two real ISO artifacts must be verified first' }
foreach ($iso in $receipt) {
    if ($iso.revision -cne $head -or (Get-FileHash (Join-Path $source $iso.artifact)).Hash.ToLowerInvariant() -cne $iso.sha256) {
        throw "ISO changed since inspection: $($iso.artifact)"
    }
}
python -B iso-tools/prepare-support-artifacts.py --catalog Scripts/config/Libertix.Artifacts.json --source-dir auto_tests/app/filepool --output-dir $metadata
if ($LASTEXITCODE) { throw 'Support artifact staging failed' }
python -B iso-tools/generate-release-metadata.py --channel dev --tag $env:TAG --commit $head --published-at (git show -s --format=%cI $head) --bios-iso (Join-Path $source 'gaslux-installer-bios.iso') --uefi-iso (Join-Path $source 'gaslux-installer-uefi.iso') --wpf-zip (Join-Path $wpf $zip) --aria2-archive (Join-Path $metadata 'aria2-64.zip') --ext4-driver (Join-Path $metadata 'ext4-win-driver.exe') --grub4dos-loader (Join-Path $metadata 'grldr') --grub4dos-mbr (Join-Path $metadata 'grldr.mbr') --output-dir $metadata
if ($LASTEXITCODE) { throw 'Isolated metadata generation failed' }
python -B iso-tools/test-release-signing.py $metadata
if ($LASTEXITCODE) { throw 'Disposable-key signing failed' }
'ISOLATED KEY ONLY; no production key, Pages, or publication.'
& .\iso-tools\Test-PackagedCatalogue.ps1
exit $LASTEXITCODE
