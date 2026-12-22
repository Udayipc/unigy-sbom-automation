<#
.SYNOPSIS
  Rebuilds output\SBOM_Register.xlsx: one row per SBOM, from every manifest in output\<release>\.

.DESCRIPTION
  Called by Invoke-SbomGeneration.ps1 after each successful run. Can also be run on its own,
  for example when the workbook was open in Excel during a run:
    .\scripts\Update-SbomRegister.ps1

  The workbook is rebuilt from the manifests each time, so it always lists every SBOM in the
  output folder and never loses a row. Manual edits in the workbook are replaced.
  Needs no Excel and no extra modules (Windows PowerShell 5.1).
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    # Folder that also gets a copy of the register (e.g. %USERPROFILE%\Downloads). Empty = no copy.
    [string]$CopyTo
)
$ErrorActionPreference = "Stop"
# (PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults, so set the defaults here)
$projectRoot = Split-Path $PSScriptRoot -Parent
if (-not $OutputRoot) {
    $OutputRoot = Join-Path $projectRoot "output"
    # Run on its own: take the copy folder from the config, as a normal run does
    if (-not $PSBoundParameters.ContainsKey("CopyTo")) {
        try {
            $cfg = Get-Content (Join-Path $projectRoot "config\sbom.config.json") -Raw | ConvertFrom-Json
            if ($cfg.PSObject.Properties["RegisterCopyDir"]) { $CopyTo = [string]$cfg.RegisterCopyDir }
        } catch {}
    }
}
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Get-Prop($obj, $name) { if ($obj.PSObject.Properties[$name]) { $obj.$name } else { $null } }

# Columns: header, width, value from the manifest
function Get-Time($m, $name) { ([string](Get-Prop $m $name)).Replace("T", " ").TrimEnd("Z") }
function Get-YesNo($value) { if ($value -eq $null) { "not recorded" } elseif ($value) { "Yes" } else { "No" } }
function Get-RuleValue($m, $name) { $r = Get-Prop $m "rules"; if ($r) { Get-Prop $r $name } else { $null } }

# Columns: header, width, value from the manifest (every field the manifest records)
$columns = @(
    @{ H = "Generated Start (UTC)";   W = 21; V = { param($m) Get-Time $m "generationStart" } },
    @{ H = "Generated End (UTC)";     W = 21; V = { param($m) Get-Time $m "generationEnd" } },
    @{ H = "Run ID";                  W = 27; V = { param($m) Get-Prop $m "runId" } },
    @{ H = "Product";                 W = 10; V = { param($m) Get-Prop $m "product" } },
    @{ H = "Release";                 W = 10; V = { param($m) Get-Prop $m "releaseVersion" } },
    @{ H = "SBOM UUID";               W = 39; V = { param($m) ([string](Get-Prop $m "serialNumber")).Replace("urn:uuid:", "") } },
    @{ H = "SBOM File";               W = 42; V = { param($m) Get-Prop $m "sbomFile" } },
    @{ H = "File Present";            W = 30; V = { param($m) $p = [string](Get-Prop $m "localPath"); if ($p -and (Test-Path -LiteralPath $p)) { "Yes" } else { "NO (renamed, moved or deleted)" } } },
    @{ H = "Size (bytes)";            W = 13; V = { param($m) Get-Prop $m "sizeBytes" } },
    @{ H = "SHA-256";                 W = 68; V = { param($m) Get-Prop $m "sha256" } },
    @{ H = "Format";                  W = 15; V = { param($m) Get-Prop $m "format" } },
    @{ H = "Output Format";           W = 20; V = { param($m) Get-RuleValue $m "OutputFormat" } },
    @{ H = "Syft Version";            W = 12; V = { param($m) Get-Prop $m "syftVersion" } },
    @{ H = "Scan Dir";                W = 12; V = { param($m) Get-Prop $m "scanDir" } },
    @{ H = "Exclude";                 W = 17; V = { param($m) Get-Prop $m "exclude" } },
    @{ H = "File Metadata";           W = 13; V = { param($m) Get-Prop $m "fileMetadata" } },
    @{ H = "Source Name";             W = 12; V = { param($m) Get-RuleValue $m "ProductName" } },
    @{ H = "Source Version";          W = 14; V = { param($m) Get-RuleValue $m "SourceVersion" } },
    @{ H = "Components";              W = 12; V = { param($m) Get-Prop $m "components" } },
    @{ H = "Component Types";         W = 28; V = { param($m) Get-Prop $m "componentTypes" } },
    @{ H = "Duplicate Records";       W = 17; V = { param($m) Get-Prop $m "duplicates" } },
    @{ H = "Missing Version";         W = 15; V = { param($m) Get-Prop $m "missingVersion" } },
    @{ H = "Missing Package URL";     W = 19; V = { param($m) Get-Prop $m "missingPurl" } },
    @{ H = "Rules Compliant";         W = 16; V = { param($m) Get-YesNo (Get-Prop $m "rulesCompliant") } },
    @{ H = "Scope Change Allowed";    W = 20; V = { param($m) Get-YesNo (Get-Prop $m "scopeChangeAllowed") } },
    @{ H = "Rule Differences";        W = 40; V = { param($m) (@(Get-Prop $m "ruleDifferences") | Where-Object { $_ }) -join "; " } },
    @{ H = "Server Path";             W = 75; V = { param($m) Get-Prop $m "serverPath" } },
    @{ H = "Local Path";              W = 95; V = { param($m) Get-Prop $m "localPath" } }
)
$letters = @("A","B","C","D","E","F","G","H","I","J","K","L","M","N","O","P","Q","R","S","T","U","V","W","X","Y","Z","AA","AB","AC","AD")

function Get-CellXml([string]$ref, $value, [int]$style) {
    $s = if ($style) { " s=`"$style`"" } else { "" }
    if ($value -is [int] -or $value -is [long] -or $value -is [double]) { return "<c r=`"$ref`"$s><v>$value</v></c>" }
    $text = [Security.SecurityElement]::Escape([string]$value)
    return "<c r=`"$ref`" t=`"inlineStr`"$s><is><t xml:space=`"preserve`">$text</t></is></c>"
}

# Read every manifest, oldest first
$manifests = @()
if (Test-Path $OutputRoot) {
    foreach ($file in Get-ChildItem -Path $OutputRoot -Filter "*.manifest.json" -Recurse -File) {
        try { $manifests += (Get-Content $file.FullName -Raw | ConvertFrom-Json) }
        catch { Write-Warning "Skipping unreadable manifest $($file.FullName)" }
    }
}
$manifests = @($manifests | Sort-Object { [string](Get-Prop $_ "generationStart") }, { [string](Get-Prop $_ "runId") })

# Sheet XML
$rows = New-Object System.Text.StringBuilder
$cells = for ($c = 0; $c -lt $columns.Count; $c++) { Get-CellXml "$($letters[$c])1" $columns[$c].H 1 }
[void]$rows.Append("<row r=`"1`">" + ($cells -join "") + "</row>")
$r = 1
foreach ($m in $manifests) {
    $r++
    $cells = for ($c = 0; $c -lt $columns.Count; $c++) { Get-CellXml "$($letters[$c])$r" (& $columns[$c].V $m) 0 }
    [void]$rows.Append("<row r=`"$r`">" + ($cells -join "") + "</row>")
}
$cols = for ($c = 0; $c -lt $columns.Count; $c++) { "<col min=`"$($c + 1)`" max=`"$($c + 1)`" width=`"$($columns[$c].W)`" customWidth=`"1`"/>" }
$lastCol = $letters[$columns.Count - 1]
$sheet = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
    '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" state="frozen"/></sheetView></sheetViews>' +
    "<cols>$($cols -join '')</cols><sheetData>$($rows.ToString())</sheetData>" +
    "<autoFilter ref=`"A1:$lastCol$r`"/></worksheet>"

$parts = [ordered]@{
    "[Content_Types].xml" = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
        '</Types>'
    "_rels/.rels" = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
        '</Relationships>'
    "xl/workbook.xml" = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
        '<sheets><sheet name="SBOMs" sheetId="1" r:id="rId1"/></sheets></workbook>'
    "xl/_rels/workbook.xml.rels" = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
        '</Relationships>'
    "xl/styles.xml" = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>' +
        '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>' +
        '<fill><patternFill patternType="solid"><fgColor rgb="FFD9E1F2"/></patternFill></fill></fills>' +
        '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>' +
        '<cellXfs count="2"><xf/><xf fontId="1" fillId="2" applyFont="1" applyFill="1"/></cellXfs></styleSheet>'
    "xl/worksheets/sheet1.xml" = $sheet
}

# Write to a temporary file, then replace the register
New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
$register = Join-Path $OutputRoot "SBOM_Register.xlsx"
$temp = "$register.tmp"
if (Test-Path $temp) { Remove-Item $temp -Force }
$utf8 = New-Object System.Text.UTF8Encoding $false
$zip = [IO.Compression.ZipFile]::Open($temp, [IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($name in $parts.Keys) {
        $writer = New-Object IO.StreamWriter ($zip.CreateEntry($name).Open()), $utf8
        try { $writer.Write($parts[$name]) } finally { $writer.Dispose() }
    }
} finally { $zip.Dispose() }
try {
    if (Test-Path $register) { Remove-Item $register -Force }
    Move-Item $temp $register
} catch {
    Remove-Item $temp -Force -ErrorAction SilentlyContinue
    throw "Cannot replace $register (is it open in Excel?). Close it and run .\scripts\Update-SbomRegister.ps1"
}

# Optional copy (only SBOM_Register.xlsx in that folder is ever written; nothing else is touched)
$copyPath = $null; $copyError = $null
if ($CopyTo) {
    $copyDir = [Environment]::ExpandEnvironmentVariables($CopyTo)
    $target = Join-Path $copyDir "SBOM_Register.xlsx"
    try {
        if (-not (Test-Path -LiteralPath $copyDir -PathType Container)) { throw "folder not found" }
        Copy-Item -LiteralPath $register -Destination $target -Force
        $copyPath = $target
    } catch {
        $copyError = "Register copy not updated: $target (is it open in Excel?). Close it and run .\scripts\Update-SbomRegister.ps1"
    }
}
[pscustomobject]@{ Path = $register; SBOMs = $manifests.Count; CopyPath = $copyPath; CopyError = $copyError }
