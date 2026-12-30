Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$head = '3e3f5ca4ff81c5f0b3b6eeb2a819872dcad361bd'
$builder = 'gaslux-770-local-lf:b0faf176'
$qemu = 'gaslux-770-qemu:3e3f5ca4'
if ((docker image inspect $builder --format '{{.Id}}') -ne 'sha256:71035450cd8036bcc428744041c1109058b16c962f2726abeb6a88337a059297') { throw 'Builder identity changed' }
if ((docker image inspect $qemu --format '{{.Id}}') -ne 'sha256:30bed24cdd5f2e8aee2c261f5ce87c3d29f9e57ea03a022dd48e13b1eff0d075') { throw 'QEMU image identity changed' }
$source = (Resolve-Path .\.p6iso).Path
$evidence = (New-Item -ItemType Directory .\.p6-evidence).FullName
$buildLog = Get-Content .\.p6iso-retry.log
$images = foreach ($firmware in 'bios','uefi') {
    $name = "gaslux-installer-$firmware.iso"
    $iso = Get-Item (Join-Path $source $name)
    $checksum = (Get-FileHash $iso.FullName).Hash.ToLowerInvariant()
    $reported = $buildLog | Select-String -Pattern "^([0-9a-f]{64})\s+/workspace/$([regex]::Escape($name))$" | Select-Object -Last 1
    if (!$reported -or $reported.Matches[0].Groups[1].Value -cne $checksum) { throw "Builder checksum mismatch: $name" }
    $args = @('-osirrox','on','-indev',"/media/$name",'-pvd_info',
        '-extract','/libertix-source-commit.txt',"/evidence/$firmware-commit.txt",
        '-extract','/boot/grub/grub.cfg',"/evidence/$firmware-grub.cfg")
    if ($firmware -eq 'bios') { $args += @('-extract','/isolinux/isolinux.cfg','/evidence/bios-isolinux.cfg') }
    $ErrorActionPreference = 'Continue'
    $observed = docker run --rm --network none --cap-drop ALL --mount "type=bind,source=$source,target=/media,readonly" --mount "type=bind,source=$evidence,target=/evidence" --entrypoint xorriso $builder @args 2>&1 | ForEach-Object {$_.ToString()}
    $ErrorActionPreference = 'Stop'
    $observed | Set-Content -Encoding UTF8 (Join-Path $evidence "$firmware-xorriso.txt")
    if ($LASTEXITCODE) { throw "xorriso failed on $name" }
    $revision = (Get-Content -Raw (Join-Path $evidence "$firmware-commit.txt")).Trim()
    if ($revision -cne $head) { throw "Unexpected ISO source marker: $revision" }
    [pscustomobject]@{
        firmware = $firmware
        artifact = $name
        bytes = $iso.Length
        sha256 = $checksum
        revision = $revision
        volume = ($observed | Where-Object { $_ -match '^Volume Id\s*:' } | Select-Object -Last 1) -replace '^Volume Id\s*:\s*',''
        menu = @(Select-String -Path (Join-Path $evidence "$firmware-grub.cfg") -Pattern '^\s*menuentry ' | ForEach-Object {$_.Line.Trim()})
        isolinux = if ($firmware -eq 'bios') { @(Select-String -Path (Join-Path $evidence 'bios-isolinux.cfg') -Pattern '^\s*MENU (TITLE|LABEL)' | ForEach-Object {$_.Line.Trim()}) }
    }
}
ConvertTo-Json -InputObject @($images) -Depth 5 | Set-Content -Encoding UTF8 (Join-Path $evidence 'iso-evidence.json')
$images | Format-List
$capture = Join-Path $PSScriptRoot 'capture.py'
foreach ($firmware in 'bios','uefi') {
    docker run --rm --name "gaslux-770-3e3f5ca4-$firmware-boot" --network none --cap-drop ALL --security-opt no-new-privileges --cpus 3 --memory 5g --pids-limit 128 --mount "type=bind,source=$source,target=/media,readonly" --mount "type=bind,source=$evidence,target=/evidence" --mount "type=bind,source=$capture,target=/capture.py,readonly" $qemu timeout --kill-after=10s 270s python3 -B /capture.py $firmware $head
    if ($LASTEXITCODE) { Write-Warning "$firmware boot capture returned $LASTEXITCODE; inspect evidence" }
}
