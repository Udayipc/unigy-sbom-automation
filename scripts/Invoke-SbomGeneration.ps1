<#
.SYNOPSIS
  Generates a validated UNIGY SBOM with Syft and brings it to this machine.

.DESCRIPTION
  Stages (the run stops at the first failure):
    1. Preflight     - config, rule check against config\approved-rules.json
                       (before anything connects to the server), SSH key login
    2. Generate      - on the server: scan dir, Syft version, disk space,
                       Syft scan with the agreed scope, validation, SHA-256
    3. Transfer      - copy to output\<release>\, compare size and SHA-256
    4. Validate      - local JSON/CycloneDX check, component count matches
    5. Record        - write a manifest next to the SBOM, update LATEST.txt and
                       rebuild output\SBOM_Register.xlsx

  Every run produces a uniquely named SBOM; nothing is ever overwritten,
  on the server or locally.

.PARAMETER AllowScopeChange
  Run even if the config differs from the approved rules (agreed with Nikolay).
  The run prints a warning and the manifest records rulesCompliant = false.

.EXAMPLE
  .\scripts\Invoke-SbomGeneration.ps1

.EXAMPLE
  .\scripts\Invoke-SbomGeneration.ps1 -Release 6.2.2
#>
[CmdletBinding()]
param(
    [string]$ConfigFile,
    [string]$Release,
    [switch]$AllowScopeChange
)

$ErrorActionPreference = "Stop"

# Turn off QuickEdit mode for this console window while the script runs.
# Otherwise a click inside the window selects text and Windows pauses the
# script until Enter is pressed. Best effort: never stops the run.
try {
    Add-Type -Namespace SbomConsole -Name Native -MemberDefinition @"
[DllImport("kernel32.dll")] public static extern System.IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(System.IntPtr h, out uint mode);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(System.IntPtr h, uint mode);
"@ -ErrorAction Stop
    $stdin = [SbomConsole.Native]::GetStdHandle(-10)
    [uint32]$mode = 0
    if ([SbomConsole.Native]::GetConsoleMode($stdin, [ref]$mode)) {
        # Clear ENABLE_QUICK_EDIT_MODE (0x40); keep ENABLE_EXTENDED_FLAGS (0x80) set
        [void][SbomConsole.Native]::SetConsoleMode($stdin, (($mode -band (-bnot 0x40)) -bor 0x80))
    }
} catch { }

$projectRoot = Split-Path $PSScriptRoot -Parent
if (-not $ConfigFile) { $ConfigFile = Join-Path $projectRoot "config\sbom.config.json" }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
$script:stages = [ordered]@{}
$script:current = $null
function Stage($name) { $script:current = $name; Write-Host "`n=== $name ===" -ForegroundColor Cyan }
function Pass($msg)   { Write-Host "  OK  $msg" -ForegroundColor Green }
function Warn($msg)   { Write-Host "  !!  $msg" -ForegroundColor Yellow }
function Done         { $script:stages[$script:current] = "PASSED" }
function Fail($msg) {
    Write-Host "  FAILED: $msg" -ForegroundColor Red
    if ($script:current) { $script:stages[$script:current] = "FAILED" }
    Show-Summary
    exit 1
}
function Show-Summary {
    Write-Host "`n=== Summary ($runId) ===" -ForegroundColor Cyan
    foreach ($k in $script:stages.Keys) { Write-Host ("  {0,-7} {1}" -f $script:stages[$k], $k) }
    if ($logFile) { Write-Host "  Log: $logFile" }
    try { Stop-Transcript | Out-Null } catch {}
}
# Run a native command without PowerShell 5.1 turning stderr into errors
function Invoke-Native([scriptblock]$cmd) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & $cmd } finally { $ErrorActionPreference = $prev }
}
# Quote a value for bash
function Sq([string]$s) { "'" + $s.Replace("'", "'\''") + "'" }

# ---------------------------------------------------------------------------
Stage "1. Preflight"
# ---------------------------------------------------------------------------
if (-not (Test-Path $ConfigFile)) { Write-Host "Config not found: $ConfigFile" -ForegroundColor Red; exit 1 }
$cfg = Get-Content $ConfigFile -Raw | ConvertFrom-Json
if ($Release) { $cfg.ReleaseVersion = $Release }

$now      = Get-Date
$stamp    = $now.ToString("yyyyMMdd_HHmmss")
$runId    = "sbom_$($cfg.ReleaseVersion)_$stamp"
# Server file: unique timestamped name (the server keeps every run)
$sbomFile = "$($cfg.ProductName.ToLower())_$($cfg.ReleaseVersion)_${stamp}_SBOM.json"

$logDir  = Join-Path $projectRoot "logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$logFile = Join-Path $logDir "$runId.log"
Start-Transcript -Path $logFile | Out-Null

$outDir = Join-Path (Join-Path $projectRoot $cfg.LocalOutputDir) $cfg.ReleaseVersion
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
# Local file: named after the day, e.g. UNIGY-12-01.json; a later run on the same day
# gets UNIGY-12-01-2.json, -3, ... so an existing SBOM is never overwritten.
$dayName = "$($cfg.ProductName.ToUpper())-$($now.ToString('MM-dd'))"
$localName = "$dayName.json"
for ($n = 2; (Test-Path (Join-Path $outDir $localName)) -or
             (Test-Path (Join-Path $outDir ([IO.Path]::ChangeExtension($localName, ".manifest.json")))); $n++) {
    $localName = "$dayName-$n.json"
}
$localSbom = Join-Path $outDir $localName

Write-Host "  Run ID:   $runId"
Write-Host "  Server:   $($cfg.Server)"
Write-Host "  Product:  $($cfg.ProductName) $($cfg.ReleaseVersion)"
Write-Host "  Scope:    $($cfg.ScanDir) (exclude $($cfg.Exclude))"
Write-Host "  Output:   $localSbom"

# Rule check: compare the config with the approved rules before connecting to the server.
$rulesFile = Join-Path $projectRoot "config\approved-rules.json"
if (-not (Test-Path $rulesFile)) { Fail "Approved rules file not found: $rulesFile" }
try { $approved = Get-Content $rulesFile -Raw | ConvertFrom-Json }
catch { Fail "Cannot read the approved rules file ${rulesFile}: $($_.Exception.Message)" }
$ruleDifferences = @()
foreach ($key in @("ScanDir", "Exclude", "OutputFormat", "SyftVersion", "ProductName")) {
    $want = [string]$approved.$key
    $have = [string]$cfg.$key
    if (-not $want) { Fail "The approved rules file has no value for $key." }
    if ($have -cne $want) { $ruleDifferences += "${key}: config has '$have', approved is '$want'" }
}
# Rule 2: Syft silently ignores an exclude pattern that does not start with ./
if (-not ([string]$cfg.Exclude).StartsWith("./")) {
    Fail "Exclude '$($cfg.Exclude)' must start with ./ or Syft ignores it (rule 2)."
}
$diffList = ($ruleDifferences | ForEach-Object { "`n      - $_" }) -join ""
if ($ruleDifferences.Count -eq 0) {
    Pass "Config matches the approved rules"
} elseif (-not $AllowScopeChange) {
    Fail ("Config differs from the approved SBOM rules (agreed with Nikolay):$diffList" +
          "`n    Nothing was sent to the server. Fix $ConfigFile," +
          "`n    or rerun with -AllowScopeChange if this deviation is approved.")
} else {
    Warn "-AllowScopeChange: running with values that differ from the approved rules:$diffList"
    Warn "This run will be recorded with rulesCompliant = false in the manifest."
}

Invoke-Native { ssh -o BatchMode=yes -o ConnectTimeout=10 $cfg.Server "echo ok" 2>&1 } | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "Cannot log in to $($cfg.Server) without a password. Set up an SSH key (see README)." }
Pass "SSH key login"
Done

# ---------------------------------------------------------------------------
Stage "2. Generate SBOM on the server"
# ---------------------------------------------------------------------------
$remoteScript = Get-Content (Join-Path $PSScriptRoot "remote\generate_sbom.sh") -Raw
$header = @(
    "export SCAN_DIR=$(Sq $cfg.ScanDir)",
    "export SYFT_VERSION=$(Sq $cfg.SyftVersion)",
    "export WORK_DIR=$(Sq $cfg.RemoteWorkDir)",
    "export MIN_FREE_MB=$(Sq ([string]$cfg.MinFreeMB))",
    "export SBOM_FILE=$(Sq $sbomFile)",
    "export PRODUCT=$(Sq $cfg.ProductName)",
    "export RELEASE=$(Sq $cfg.ReleaseVersion)",
    "export EXCLUDE=$(Sq $cfg.Exclude)",
    "export FORMAT=$(Sq $cfg.OutputFormat)"
) -join "`n"
$payload = ($header + "`n" + $remoteScript) -replace "`r", ""

# In a UTF-8 console (code page 65001) PowerShell 5.1 puts a byte-order mark in front of
# text piped to ssh, and bash then fails with "export: command not found". Pipe without it.
$noBom = New-Object System.Text.UTF8Encoding $false
$prevOutputEncoding = $OutputEncoding
$prevConsoleInput = $null
try { $prevConsoleInput = [Console]::InputEncoding; [Console]::InputEncoding = $noBom } catch {}
$OutputEncoding = $noBom
try {
    $out  = Invoke-Native { $payload | ssh -o BatchMode=yes $cfg.Server "bash -s" 2>&1 }
    $code = $LASTEXITCODE
} finally {
    $OutputEncoding = $prevOutputEncoding
    if ($prevConsoleInput) { try { [Console]::InputEncoding = $prevConsoleInput } catch {} }
}
$v = @{}
foreach ($line in $out) { if ("$line" -match '^([A-Z]+)=(.*)$') { $v[$Matches[1]] = $Matches[2].Trim() } }
if ($v.ERR) { Fail $v.ERR }
if ($code -ne 0 -or -not $v.SHA) { $out | ForEach-Object { Write-Host "    $_" }; Fail "Generation failed on the server (exit $code)." }

Pass "Syft $($v.SYFTVER), $($v.FREEMB) MB free"
Write-Host "  Format:      $($v.FORMAT) $($v.SPEC)"
Write-Host "  Serial:      $($v.SERIAL)"
Write-Host "  Source:      $($v.SRCNAME) $($v.SRCVER)"
Write-Host "  Components:  $($v.COMPONENTS)  ($($v.TYPES))"
Write-Host "  cop/patch:   $($v.COPPATCH)"
Write-Host "  SHA-256:     $($v.SHA)"

if ($v.FORMAT -ne "CycloneDX")                  { Fail "Not a CycloneDX SBOM (format '$($v.FORMAT)')." }
if (-not $v.SERIAL -or $v.SERIAL -eq "None")    { Fail "SBOM has no serial number." }
if ($v.HASMETA -ne "yes")                       { Fail "SBOM metadata is missing." }
if ($v.SRCNAME -ne $cfg.ProductName -or $v.SRCVER -ne $cfg.ReleaseVersion) {
    Fail "SBOM identifies '$($v.SRCNAME) $($v.SRCVER)', expected '$($cfg.ProductName) $($cfg.ReleaseVersion)'."
}
if ([int]$v.COMPONENTS -lt $cfg.MinComponents)  { Fail "Only $($v.COMPONENTS) components (minimum $($cfg.MinComponents))." }
if ([int]$v.COPPATCH -ne 0)                     { Fail "cop/patch entries found; the exclusion did not work." }
if ([int]$v.DUPLICATES -gt 0) { Warn "$($v.DUPLICATES) duplicate component records (same name, version and purl)." }
if ([int]$v.NOVERSION  -gt 0) { Warn "$($v.NOVERSION) components have no version." }
if ([int]$v.NOPURL     -gt 0) { Warn "$($v.NOPURL) components have no package URL." }
Done

# ---------------------------------------------------------------------------
Stage "3. Transfer to this machine"
# ---------------------------------------------------------------------------
if (Test-Path $localSbom) { Fail "$localSbom already exists; refusing to overwrite." }
Invoke-Native { scp -o BatchMode=yes "$($cfg.Server):$($v.REMOTEPATH)" $localSbom 2>&1 } | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $localSbom)) { Fail "scp failed." }

$size = (Get-Item $localSbom).Length
if ($size -ne [long]$v.SIZE) { Fail "Size mismatch. Server: $($v.SIZE)  Local: $size" }
$hash = (Get-FileHash $localSbom -Algorithm SHA256).Hash.ToLower()
if ($hash -ne $v.SHA) { Fail "SHA-256 mismatch. Server: $($v.SHA)  Local: $hash" }
Pass ("Size and SHA-256 match ({0:N0} bytes)" -f $size)
Done

# ---------------------------------------------------------------------------
Stage "4. Validate local copy"
# ---------------------------------------------------------------------------
try { $sbom = Get-Content $localSbom -Raw | ConvertFrom-Json } catch { Fail "Local file is not valid JSON." }
if ($sbom.bomFormat -ne "CycloneDX")                 { Fail "Local file is not CycloneDX." }
if ($sbom.serialNumber -ne $v.SERIAL)                { Fail "Serial number differs from the server copy." }
if (@($sbom.components).Count -ne [int]$v.COMPONENTS) { Fail "Component count differs from the server copy." }
Pass "Valid CycloneDX $($sbom.specVersion), $(@($sbom.components).Count) components"
Done

# ---------------------------------------------------------------------------
Stage "5. Record"
# ---------------------------------------------------------------------------
$manifest = [ordered]@{
    runId            = $runId
    product          = $cfg.ProductName
    releaseVersion   = $cfg.ReleaseVersion
    sbomFile         = $localName
    serverFile       = $sbomFile
    localPath        = $localSbom
    serverPath       = "$($cfg.Server):$($v.REMOTEPATH)"
    serialNumber     = $v.SERIAL
    sha256           = $v.SHA
    sizeBytes        = $size
    format           = "$($v.FORMAT) $($v.SPEC)"
    syftVersion      = $v.SYFTVER
    scanDir          = $cfg.ScanDir
    exclude          = $cfg.Exclude
    fileMetadata     = "none"
    generationStart  = $v.STARTED
    generationEnd    = $v.FINISHED
    components       = [int]$v.COMPONENTS
    componentTypes   = $v.TYPES
    duplicates       = [int]$v.DUPLICATES
    missingVersion   = [int]$v.NOVERSION
    missingPurl      = [int]$v.NOPURL
    rules            = [ordered]@{
        ScanDir               = $cfg.ScanDir
        Exclude               = $cfg.Exclude
        FileMetadataSelection = "none"
        OutputFormat          = $cfg.OutputFormat
        SyftVersion           = $cfg.SyftVersion
        ProductName           = $cfg.ProductName
        SourceVersion         = $cfg.ReleaseVersion
    }
    rulesCompliant     = ($ruleDifferences.Count -eq 0)
    ruleDifferences    = @($ruleDifferences)
    scopeChangeAllowed = [bool]$AllowScopeChange
}
$manifestPath = [IO.Path]::ChangeExtension($localSbom, ".manifest.json")
$manifest | ConvertTo-Json | Set-Content $manifestPath -Encoding UTF8
Set-Content (Join-Path $outDir "LATEST.txt") $localName -Encoding ASCII
Pass "Manifest: $manifestPath"
Pass "LATEST.txt -> $localName"
# The Excel register is a convenience; a problem with it never fails the run.
try {
    $copyDir = if ($cfg.PSObject.Properties["RegisterCopyDir"]) { [string]$cfg.RegisterCopyDir } else { "" }
    $register = & (Join-Path $PSScriptRoot "Update-SbomRegister.ps1") -OutputRoot (Join-Path $projectRoot $cfg.LocalOutputDir) -CopyTo $copyDir
    Pass "Register: $($register.Path) ($($register.SBOMs) SBOMs)"
    if ($register.CopyPath) { Pass "Register copy: $($register.CopyPath)" }
    if ($register.CopyError) { Warn $register.CopyError }
} catch {
    Warn "Excel register not updated: $($_.Exception.Message)"
}
Done

Show-Summary
Write-Host "`nSBOM ready: $localSbom" -ForegroundColor Green
if ($ruleDifferences.Count -gt 0) { Warn "Generated with -AllowScopeChange: NOT compliant with the approved rules." }
Write-Host "For the SCA pipeline, run this in its PowerShell window:"
Write-Host ('$env:DT_SBOM_FILE = "' + [IO.Path]::GetFullPath($localSbom) + '"')
