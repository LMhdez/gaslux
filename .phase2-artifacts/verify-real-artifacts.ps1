param([switch]$InspectOnly)
Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$commit = 'b0faf1766150908c4575004f61f3ceef973f5428'
if ((git rev-parse HEAD) -ne $commit) { throw 'Unexpected source revision' }
$scratch = (Resolve-Path .phase2-build-temp).Path
$env:TEMP = $scratch
$env:TMP = $scratch
$env:TMPDIR = $scratch
$env:PYTHONPATH = Join-Path $scratch 'python'
$env:RUNNER_TEMP = $PSScriptRoot
$env:TAG = $commit.Substring(0, 7)
Remove-Item Env:CATALOG_PATH,Env:PUBLIC_KEY_PATH,Env:USE_EMBEDDED_KEY -ErrorAction SilentlyContinue
$source = (Resolve-Path .phase2-iso-source).Path
$images = @{
    bios = Join-Path $source 'gaslux-installer-bios.iso'
    uefi = Join-Path $source 'gaslux-installer-uefi.iso'
}
$inspection = (New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot 'iso-observation')).FullName
$builder = 'gaslux-770-local-lf:b0faf176'
$report = foreach ($firmware in 'bios','uefi') {
    if (-not (Test-Path -LiteralPath $images[$firmware] -PathType Leaf)) {
        Write-Warning "No built $firmware ISO to inspect."
        continue
    }
    $file = Get-Item -LiteralPath $images[$firmware]
    $name = $file.Name
    $ErrorActionPreference = 'Continue'
    $out = docker run --rm --network none --cap-drop ALL --mount "type=bind,source=$source,target=/source,readonly" --mount "type=bind,source=$inspection,target=/out" --entrypoint xorriso $builder -osirrox on -indev "/source/$name" -pvd_info -extract /libertix-source-commit.txt "/out/$firmware-commit.txt" -extract /boot/grub/grub.cfg "/out/$firmware-grub.cfg" 2>&1
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE) { throw ($out -join "`n") }
    $out | ForEach-Object { $_.ToString() } | Set-Content -Encoding UTF8 (Join-Path $inspection "$firmware-xorriso.txt")
    $actual = (Get-Content -Raw (Join-Path $inspection "$firmware-commit.txt")).Trim()
    if ($actual -cne $commit -and $actual -cne "$commit-dirty") { throw "Wrong embedded $firmware revision: $actual" }
    if ($actual -cne $commit) { Write-Warning "$firmware ISO failed the exact embedded revision gate: $actual" }
    if ($firmware -eq 'bios') {
        $ErrorActionPreference = 'Continue'
        docker run --rm --network none --cap-drop ALL --mount "type=bind,source=$source,target=/source,readonly" --mount "type=bind,source=$inspection,target=/out" --entrypoint xorriso $builder -osirrox on -indev "/source/$name" -extract /isolinux/isolinux.cfg /out/bios-isolinux.cfg
        $ErrorActionPreference = 'Stop'
        if ($LASTEXITCODE) { throw 'BIOS ISOLINUX menu extraction failed' }
    }
    [pscustomobject]@{
        firmware = $firmware
        file = $name
        bytes = $file.Length
        sha256 = (Get-FileHash $file.FullName).Hash.ToLowerInvariant()
        revision = $actual
        volume = ($out | ForEach-Object { $_.ToString() } | Where-Object { $_ -match '^Volume Id\s*:' } | Select-Object -Last 1) -replace '^Volume Id\s*:\s*',''
        menu = @(Select-String -Path (Join-Path $inspection "$firmware-grub.cfg") -Pattern '^\s*menuentry ' | ForEach-Object { $_.Line.Trim() })
        isolinux = if ($firmware -eq 'bios') { @(Select-String -Path (Join-Path $inspection 'bios-isolinux.cfg') -Pattern '^\s*MENU (TITLE|LABEL)' | ForEach-Object { $_.Line.Trim() }) }
    }
}
$report = @($report)
ConvertTo-Json -InputObject $report -Depth 5 | Set-Content -Encoding UTF8 (Join-Path $PSScriptRoot 'iso-evidence.json')
$report | Format-List
if ($InspectOnly) { return }
if ($report.Count -ne 2) { throw 'Packaged catalogue requires both real branded ISOs' }
if (@($report | Where-Object { $_.revision -cne $commit }).Count) { throw 'Failed exact embedded revision gate' }
$builderLog = Get-Content .phase2-iso-clean-retry.log
$sums = foreach ($observed in $report) {
    $expected = $builderLog | Select-String -Pattern "^([0-9a-f]{64})\s+/workspace/$([regex]::Escape($observed.file))$" | Select-Object -Last 1
    if (-not $expected -or $expected.Matches[0].Groups[1].Value -cne $observed.sha256) {
        throw "Builder SHA-256 output did not match $($observed.file)"
    }
    '{0}  {1}' -f $observed.sha256, $observed.file
}
$sums | Set-Content -Encoding Ascii (Join-Path $inspection 'SHA256SUMS')

$metadata = (New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot 'release-metadata\lab-metadata')).FullName
$releaseWpf = (New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot 'release-wpf')).FullName
$zip = "GASLUX-$env:TAG-windows-x64.zip"
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "wpf-out\$zip") -Destination $releaseWpf
python -B iso-tools/prepare-support-artifacts.py --catalog Scripts/config/Libertix.Artifacts.json --source-dir auto_tests/app/filepool --output-dir $metadata
if ($LASTEXITCODE) { throw 'Support artifact staging failed' }
python -B iso-tools/generate-release-metadata.py --channel dev --tag $env:TAG --commit $commit --published-at (git show -s --format=%cI $commit) --bios-iso $images.bios --uefi-iso $images.uefi --wpf-zip (Join-Path $releaseWpf $zip) --aria2-archive (Join-Path $metadata 'aria2-64.zip') --ext4-driver (Join-Path $metadata 'ext4-win-driver.exe') --grub4dos-loader (Join-Path $metadata 'grldr') --grub4dos-mbr (Join-Path $metadata 'grldr.mbr') --output-dir $metadata
if ($LASTEXITCODE) { throw 'Isolated metadata generation failed' }
python -B iso-tools/test-release-signing.py $metadata
if ($LASTEXITCODE) { throw 'Disposable-key signing failed' }
Write-Output 'ISOLATED KEY ONLY; no production key, Pages, or publication.'
& .\iso-tools\Test-PackagedCatalogue.ps1
exit $LASTEXITCODE
