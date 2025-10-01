<#
.SYNOPSIS
    Export Nutanix protection policy & recovery plan configuration + VM/category associations.

.DESCRIPTION
    - Authenticates to Prism Central v3 API with basic auth.
    - Retrieves all protection policies and recovery plans via /list endpoints (with pagination).
    - Retrieves all VMs (name/uuid) and their category assignments from metadata.categories.
    - Writes protection_policies.json, recovery_plans.json, vm_category_map.csv, recovery_plans.json.

.PARAMETER PrismCentral
    Prism Central hostname or https URL (e.g. pc.acme.local or https://pc.acme.local)

.PARAMETER Username
    Prism Central username

.PARAMETER Password
    Prism Central password (you can omit to be prompted securely)

.PARAMETER SkipCertificateCheck
    If set, ignores TLS certificate validation errors (self-signed certs, etc.).

.EXAMPLE
    .\Export-NutanixProtection.ps1 -PrismCentral pc.lab.local -Username admin -SkipCertificateCheck

.NOTES
    Requires Prism Central v3 API. Tested against current v3 /list patterns.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$PrismCentral,

    [Parameter(Mandatory=$true)]
    [string]$Username,

    [Parameter(Mandatory=$false)]
    [string]$Password,

    [switch]$SkipCertificateCheck
)

# ------- Prep & helpers -------

if (-not $Password) {
    $Password = Read-Host -AsSecureString "Password" | `
        ForEach-Object { (New-Object System.Net.NetworkCredential("", $_)).Password }
}

$baseUri =
    if ($PrismCentral -match '^https?://') { $PrismCentral.TrimEnd('/') }
    else { "https://$($PrismCentral.TrimEnd('/'))" }

# Handle TLS validation (PowerShell 7 has -SkipCertificateCheck; Windows PS needs callback)
$usingPS7 = $PSVersionTable.PSEdition -eq 'Core'
if ($SkipCertificateCheck -and -not $usingPS7) {
    try {
        add-type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy {
    public static bool Validator(object sender, X509Certificate certificate, X509Chain chain, System.Net.Security.SslPolicyErrors sslPolicyErrors) { return true; }
}
"@
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { param($s,$c,$ch,$e) [TrustAllCertsPolicy]::Validator($s,$c,$ch,$e) }
    } catch { Write-Warning "Could not override certificate validation: $_" }
}

$pair      = "$Username`:$Password"
$basicAuth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
$commonHeaders = @{
    'Accept'        = 'application/json'
    'Content-Type'  = 'application/json'
    'Authorization' = "Basic $basicAuth"
}

function Invoke-NtnxV3List {
    <#
        .SYNOPSIS
            Generic POST to /api/nutanix/v3/<path> with pagination for *list endpoints.
        .PARAMETER Path
            e.g. 'protection_policies/list'
        .PARAMETER Kind
            v3 kind string (e.g. 'protection_policy', 'recovery_plan', 'vm')
        .PARAMETER Filter
            Optional filter string for the list call.
        .PARAMETER Length
            Page size (default 200)
    #>
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Kind,
        [string]$Filter,
        [int]$Length = 200
    )

    $offset = 0
    $all    = @()

    do {
        $body = @{
            kind   = $Kind
            length = $Length
            offset = $offset
        }
        if ($Filter) { $body.filter = $Filter }

        $uri = "$baseUri/api/nutanix/v3/$Path"

        $irmParams = @{
            Method  = 'POST'
            Uri     = $uri
            Headers = $commonHeaders
            Body    = ($body | ConvertTo-Json -Depth 100)
        }
        if ($SkipCertificateCheck -and $usingPS7) { $irmParams.SkipCertificateCheck = $true }

        $resp = Invoke-RestMethod @irmParams

        $entities = @()
        if ($resp -and $resp.entities) { $entities = $resp.entities }
        $all += $entities

        $got = ($entities | Measure-Object).Count
        $offset += $got
    } while ($got -ge $Length)

    return $all
}

function Select-IfExists {
    param($obj, [string[]]$Paths)
    $out = [ordered]@{}
    foreach ($p in $Paths) {
        try {
            $val = $obj | Select-Object -ExpandProperty $p -ErrorAction Stop
            $out[$p] = $val
        } catch { }
    }
    [pscustomobject]$out
}

# ------- Fetch data -------

Write-Host "Fetching Protection Policies..." -ForegroundColor Cyan
$protectionPolicies = Invoke-NtnxV3List -Path 'protection_policies/list' -Kind 'protection_policy'

Write-Host "Fetching Recovery Plans..." -ForegroundColor Cyan
$recoveryPlans = Invoke-NtnxV3List -Path 'recovery_plans/list' -Kind 'recovery_plan'

Write-Host "Fetching VMs for category mapping..." -ForegroundColor Cyan
$vms = Invoke-NtnxV3List -Path 'vms/list' -Kind 'vm'

# ------- Transform summaries -------

# Summarize key fields when available; keep full objects in JSON exports
$ppSummary = $protectionPolicies | ForEach-Object {
    [pscustomobject]@{
        name              = $_.spec.name
        uuid              = $_.metadata.uuid
        description       = $_.spec.description
        created_time      = $_.metadata.creation_time
        last_updated_time = $_.metadata.last_update_time
        # Common spots where category filters/selection rules are found (varies by PC version)
        category_filters  = @(
            $_.spec.resources.category_filter
            $_.spec.resources.application_rules.category_filter
            $_.spec.resources.protected_categories
        ) | Where-Object { $_ } | Select-Object -First 1
        schedules         = $_.spec.resources.schedules
        replication       = $_.spec.resources.replication_config
        recovery_plan_refs= $_.spec.resources.recovery_plan_reference_list
        raw               = $_
    }
}

$rpSummary = $recoveryPlans | ForEach-Object {
    [pscustomobject]@{
        name              = $_.spec.name
        uuid              = $_.metadata.uuid
        description       = $_.spec.description
        created_time      = $_.metadata.creation_time
        last_updated_time = $_.metadata.last_update_time
        stages            = $_.spec.resources.stage_list
        network_mapping   = $_.spec.resources.network_mapping_list
        protection_policy = $_.spec.resources.protection_policy_reference
        raw               = $_
    }
}

# VM ↔ categories: categories typically live under metadata.categories (key:value map)
$vmCategoryRows = foreach ($vm in $vms) {
    $name = $vm.spec.name
    $uuid = $vm.metadata.uuid
    $categories = @{}

    if ($vm.metadata.categories) {
        $vm.metadata.categories.PSObject.Properties | ForEach-Object {
            $categories[$_.Name] = $_.Value
        }
    }

    # Flatten key=value pairs for CSV readability
    $flat = ($categories.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
    [pscustomobject]@{
        VMName     = $name
        VMUuid     = $uuid
        Categories = $flat
    }
}

# ------- Write files -------

$here = (Get-Location).Path
$ppJson = Join-Path $here 'protection_policies.json'
$rpJson = Join-Path $here 'recovery_plans.json'
$vmCsv  = Join-Path $here 'vm_category_map.csv'

$protectionPolicies | ConvertTo-Json -Depth 100 | Out-File -Encoding UTF8 $ppJson
$recoveryPlans      | ConvertTo-Json -Depth 100 | Out-File -Encoding UTF8 $rpJson
$vmCategoryRows       | Export-Csv -NoTypeInformation -Encoding UTF8 $vmCsv

Write-Host ""
Write-Host "✔ Export complete." -ForegroundColor Green
Write-Host "  - $ppJson"
Write-Host "  - $rpJson"
Write-Host "  - $vmCsv"
Write-Host ""

# ------- On-screen, show a concise view -------

Write-Host "Protection Policies (summary):" -ForegroundColor Yellow
$ppSummary |
    Select-Object name, uuid, created_time, last_updated_time, category_filters |
    Format-Table -AutoSize

Write-Host "`nRecovery Plans (summary):" -ForegroundColor Yellow
$rpSummary |
    Select-Object name, uuid, created_time, last_updated_time |
    Format-Table -AutoSize

Write-Host "`nSample VM ↔ Category mappings:" -ForegroundColor Yellow
$vmCategoryRows | Select-Object -First 20 | Format-Table -AutoSize
