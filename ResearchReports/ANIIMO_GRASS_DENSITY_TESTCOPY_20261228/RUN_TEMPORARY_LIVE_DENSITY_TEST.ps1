param(
    [ValidateSet('0.25','0.10')]
    [string]$Density = '0.25'
)
$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$TargetName = 'ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab'
$Target = Join-Path $BundleRoot $TargetName
$Work = Join-Path $env:TEMP 'ANIIMO_GRASS_DENSITY_TESTCOPY_20261228\OUTPUT_20261228_234838_874'
$CopyName = if ($Density -eq '0.25') { 'ANIIMO_BW_COUNTRY_GRASS_DENSITY_025_TESTCOPY.uab' } else { 'ANIIMO_BW_COUNTRY_GRASS_DENSITY_010_TESTCOPY.uab' }
$TestCopy = Join-Path $Work $CopyName
$ExpectedOriginal = '641405feff09ec98c28a4c2cb0e565b35f6b6a66d8a4c9f7b914f01ac9e4957e'
$ExpectedVariant = if ($Density -eq '0.25') { '511f886daf576f0c80a7f7b064bb80f405e45eb37e9cb4a6420d00a589480e27' } else { '4f3c7f3c1c7a03dcf4c9f385d2105646a58f93e470f39351b5abfa73d21d9c6f' }
$Tag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Backup = Join-Path $env:TEMP ("ANIIMO_GRASS_ORIGINAL_BACKUP_" + $Tag + '.uab')
$Installed = $false

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Assert-GameClosed {
    $p = @(Get-Process -Name 'Aniimo' -ErrorAction SilentlyContinue)
    if ($p.Count -gt 0) { throw 'CLOSE_ANIIMO_BEFORE_INSTALL_OR_RESTORE' }
}
function Restore-Original {
    if (Test-Path -LiteralPath $Backup -PathType Leaf) {
        Copy-Item -LiteralPath $Backup -Destination $Target -Force
        $restored = Get-Sha256 $Target
        if ($restored -ne $ExpectedOriginal) { throw ('RESTORE_HASH_MISMATCH=' + $restored) }
        Write-Host 'ORIGINAL_RESTORED=TRUE'
        Write-Host ('RESTORED_SHA256=' + $restored)
    }
}
if (!(Test-Path -LiteralPath $Target -PathType Leaf)) { throw 'TARGET_BUNDLE_NOT_FOUND' }
if (!(Test-Path -LiteralPath $TestCopy -PathType Leaf)) { throw ('TEST_COPY_NOT_FOUND=' + $TestCopy) }
if ((Get-Item -LiteralPath $Target).Length -gt 100000000 -or (Get-Item -LiteralPath $TestCopy).Length -gt 100000000) { throw 'BUNDLE_OVER_100MB_ABORTED' }
Assert-GameClosed
$originalHash = Get-Sha256 $Target
if ($originalHash -ne $ExpectedOriginal) { throw ('ORIGINAL_HASH_NOT_EXPECTED_ABORTED=' + $originalHash) }
$variantHash = Get-Sha256 $TestCopy
if ($variantHash -ne $ExpectedVariant) { throw ('TEST_COPY_HASH_NOT_EXPECTED_ABORTED=' + $variantHash) }
Copy-Item -LiteralPath $Target -Destination $Backup
if ((Get-Sha256 $Backup) -ne $ExpectedOriginal) { throw 'BACKUP_VALIDATION_FAILED' }
Write-Host 'MODE=TEMPORARY_LIVE_DENSITY_TEST'
Write-Host ('DENSITY=' + $Density)
Write-Host ('TARGET=' + $Target)
Write-Host ('BACKUP=' + $Backup)
Write-Host ('BACKUP_SHA256=' + (Get-Sha256 $Backup))
Write-Host ('TEST_COPY_SHA256=' + $variantHash)
try {
    Copy-Item -LiteralPath $TestCopy -Destination $Target -Force
    $installedHash = Get-Sha256 $Target
    if ($installedHash -ne $ExpectedVariant) { throw 'INSTALLED_VARIANT_HASH_MISMATCH' }
    $Installed = $true
    Write-Host 'VARIANT_INSTALLED=TRUE'
    Write-Host 'GAME_LAUNCH=MANUAL'
    Write-Host 'INSTRUCTION=Abra o Aniimo, observe a vegetacao em Country of Time e feche o jogo.'
    [void](Read-Host 'Depois de FECHAR o Aniimo, pressione ENTER para restaurar o arquivo original')
    while (@(Get-Process -Name 'Aniimo' -ErrorAction SilentlyContinue).Count -gt 0) {
        Write-Host 'AGUARDANDO_ANIIMO_FECHAR=TRUE'
        Start-Sleep -Seconds 3
    }
}
finally {
    if (Test-Path -LiteralPath $Backup -PathType Leaf) {
        while (@(Get-Process -Name 'Aniimo' -ErrorAction SilentlyContinue).Count -gt 0) {
            Write-Host 'AGUARDANDO_ANIIMO_FECHAR_PARA_RESTAURAR=TRUE'
            Start-Sleep -Seconds 3
        }
        Restore-Original
    }
}
Write-Host 'LIVE_TEST_FINISHED=TRUE'
Write-Host 'GAME_FILES_LEFT_MODIFIED=FALSE'
Write-Host ('BACKUP_RETAINED=' + $Backup)
