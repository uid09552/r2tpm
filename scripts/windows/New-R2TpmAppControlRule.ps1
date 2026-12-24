<#
.SYNOPSIS
  Generate an App Control for Business (WDAC / Device Guard) *supplemental* policy that allows r2tpm.exe.

.DESCRIPTION
  Produces files for your IT/security team to review and deploy. This script does NOT deploy anything,
  does NOT modify or disable any active policy, and needs no administrator rights.

  - Signed exe (valid Authenticode signature) -> rule on the PUBLISHER (survives new builds signed by the same cert).
  - Unsigned exe                              -> rule on the file's Authenticode HASH (must be regenerated per build).

  A supplemental policy only takes effect if the organisation's base policy allows supplementals. If the base
  policy is signed, the supplemental must be signed by an authorised key - that is IT's step.

.PARAMETER Exe            Path to r2tpm.exe.
.PARAMETER OutDir         Output folder (created).
.PARAMETER BasePolicyId   GUID of the base policy to supplement. Ask IT, or use -ListPolicies. Without it only the
                          XML is written (never deploy that XML on its own: it would be a base policy that allows only this exe).
.PARAMETER ListPolicies   Show policies active on this machine (read-only; needs Windows 11 22H2+ CiTool) and exit.

.EXAMPLE
  .\New-R2TpmAppControlRule.ps1 -ListPolicies
  .\New-R2TpmAppControlRule.ps1 -Exe .\r2tpm.exe -BasePolicyId 00000000-0000-0000-0000-000000000000
#>
[CmdletBinding()]
param(
    [string]$Exe = ".\r2tpm.exe",
    [string]$OutDir = ".\appcontrol-r2tpm",
    [string]$BasePolicyId,
    [switch]$ListPolicies
)
$ErrorActionPreference = 'Stop'

if ($ListPolicies) {
    $citool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
    if (-not (Test-Path $citool)) { throw "CiTool.exe not found (needs Windows 11 22H2 or later). Ask IT for the base policy GUID." }
    & $citool --list-policies
    return
}

if (-not (Get-Command New-CIPolicy -ErrorAction SilentlyContinue)) {
    throw "The ConfigCI module (New-CIPolicy) is not available. It ships with Windows 10/11 Pro, Enterprise and Education."
}
if ($BasePolicyId) { $null = [guid]$BasePolicyId }   # validates the GUID format

$exePath = (Resolve-Path $Exe).Path
$sig     = Get-AuthenticodeSignature $exePath
$level   = if ($sig.Status -eq 'Valid') { 'Publisher' } else { 'Hash' }
$sha256  = (Get-FileHash $exePath -Algorithm SHA256).Hash

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stage = Join-Path ([IO.Path]::GetTempPath()) ("r2tpm-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    Copy-Item $exePath $stage                               # scan only this one file
    $xml = Join-Path $OutDir 'r2tpm-supplemental.xml'
    New-CIPolicy -FilePath $xml -Level $level -Fallback Hash -ScanPath $stage -UserPEs

    $bin = $null
    if ($BasePolicyId) {
        Set-CIPolicyIdInfo -FilePath $xml -ResetPolicyID -PolicyName 'r2tpm' -SupplementsBasePolicyID $BasePolicyId
        $id  = ([xml](Get-Content $xml)).SiPolicy.PolicyID
        $bin = Join-Path $OutDir ("{0}.cip" -f $id.Trim('{}'))
        ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $bin | Out-Null
    }
} finally {
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
}

$note = Join-Path $OutDir 'HANDOFF.txt'
@"
Request: allow r2tpm.exe under App Control for Business (WDAC)

File        : $exePath
SHA256 (file): $sha256   (the policy rule uses the Authenticode hash/publisher, not this value)
Signature   : $($sig.Status) $(if ($sig.SignerCertificate) { '- ' + $sig.SignerCertificate.Subject })
Rule level  : $level
What it does: command-line tool that talks to the local TPM 2.0 through the Windows TBS API (tbs.dll).
              No network access, no telemetry, no driver, no service.
Files       : r2tpm-supplemental.xml$(if ($bin) { ", " + (Split-Path $bin -Leaf) } else { " (no .cip: BasePolicyId was not given)" })

Deployment is IT's step (e.g. Intune / GPO / CiTool --update-policy <file>.cip) and requires that the base
policy permits supplemental policies. Review the XML before deploying.
"@ | Set-Content -Path $note -Encoding UTF8

Write-Host "Rule level : $level"
Write-Host "Written to : $(Resolve-Path $OutDir)"
Get-ChildItem $OutDir | Format-Table Name, Length -AutoSize
if (-not $BasePolicyId) { Write-Warning "No -BasePolicyId: only XML written. Do not deploy it standalone. Get the base policy GUID from IT or run -ListPolicies." }
Write-Host "Send the folder to IT; see HANDOFF.txt."
