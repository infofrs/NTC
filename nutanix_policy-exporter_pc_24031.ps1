<# 
.SYNOPSIS
    Export Nutanix protection policy & recovery plan configuration + VM/category associations (PC 2024.3.1 ready).

.DESCRIPTION
    - Authenticates to Prism Central v3 API with basic auth.
    - Retrieves all Protection Policies, Recovery Plans, and VMs via /list.
    - Extracts 2024.3.1-aligned fields (category_filter, schedules, replication_config, recovery_plan_reference_list).
    - Builds a Policy ↔ VM mapping by evaluating the policy category filter(s) against VM metadata.categories.
    - Writes:
        protection_policies.json          # full raw policy objects
        recovery_plans.json               # full raw recovery plan objects
        vm_category_map.csv               # VMName, VMUuid, key=value;...
        protection_policies_summary.csv   # concise CSV summary per policy
        policy_vm_association.csv         # policy-to-VM mapping via categories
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

# ------- Auth & TLS -------
if (-not $Password) {
    $Password = Read-Host -AsSecureString "Password" | ForEach-Object { (New-Object System.Net.NetworkCredential("", $_)).Password }
}

$baseUri = if ($PrismCentral -match '^https?://') { $PrismCentral.TrimEnd('/') } else { "https://$($PrismCentral.TrimEnd('/'))" }
$pair      = "$Username`:$Password"
$basicAuth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
$headers = @{
    'Accept'        = 'application/json'
    'Content-Type'  = 'application/json'
    'Authorization' = "Basic $basicAuth"
}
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

function Invoke-NtnxV3List {
    param(
        [Parameter(Mandatory=$true)][string]$Path,   # e.g. 'protection_policies/list'
        [Parameter(Mandatory=$true)][string]$Kind,   # e.g. 'protection_policy'
        [string]$Filter,
        [int]$Length = 200
    )
    $offset = 0
    $all = @()
    do {
        $body = @{ kind=$Kind; length=$Length; offset=$offset }
        if ($Filter) { $body.filter = $Filter }
        $irm = @{
            Method='POST'; Uri="$baseUri/api/nutanix/v3/$Path"; Headers=$headers
            Body=($body | ConvertTo-Json -Depth 100)
        }
        if ($SkipCertificateCheck -and $usingPS7) { $irm.SkipCertificateCheck = $true }
        $resp = Invoke-RestMethod @irm
        $entities = @(); if ($resp -and $resp.entities) { $entities = $resp.entities }
        $all += $entities
        $got = $entities.Count
        $offset += $got
    } while ($got -ge $Length)
    return $all
}

# --- Helpers to normalize category filters (2024.3.1 friendly) ---

function Get-PolicyCategoryKeyValues {
    <#
      Returns an array of @{Key='App'; Value='ERP'}-style hashtables extracted from a policy.
      Handles common shapes seen in PC 2023.x–2024.3.1:
        spec.resources.category_filter
        spec.resources.application_rules.category_filter
        spec.resources.protected_categories
    #>
    param($policy)

    $candidates = @(
        $policy.spec.resources.category_filter,
        $policy.spec.resources.application_rules.category_filter,
        $policy.spec.resources.protected_categories
    ) | Where-Object { $_ }

    $pairs = @()

    foreach ($cf in $candidates) {
        # Expected patterns:
        # 1) { "kind_filter": "...", "params": { "must_list": [ {"name":"App","value":"ERP"}, ... ] } }
        # 2) { "filter_list": [ {"name":"App","value":"ERP"}, ... ] }
        # 3) [ {"name":"App","value":"ERP"}, ... ]
        # 4) { "App": "ERP", "Tier": "Prod" }  (map)
        if ($cf -is [System.Collections.IEnumerable] -and -not ($cf -is [Hashtable])) {
            foreach ($item in $cf) {
                if ($item.name -and $item.value) { $pairs += @{ Key=$item.name; Value=$item.value } }
            }
        }
        elseif ($cf -is [Hashtable] -or $cf -is [PSCustomObject]) {
            if ($cf.params.must_list) {
                foreach ($m in $cf.params.must_list) {
                    if ($m.name -and $m.value) { $pairs += @{ Key=$m.name; Value=$m.value } }
                }
            }
            elseif ($cf.filter_list) {
                foreach ($f in $cf.filter_list) {
                    if ($f.name -and $f.value) { $pairs += @{ Key=$f.name; Value=$f.value } }
                }
            }
            else {
                # maybe a map of name:value
                $cf.PSObject.Properties | ForEach-Object {
                    if ($_.Value) { $pairs += @{ Key=$_.Name; Value="$($_.Value)" } }
                }
            }
        }
    }

    # Deduplicate
    $pairs | Sort-Object { "$($_.Key)= $($_.Value)" } -Unique
}

function Get-VMCategoryMap {
    param($vm)
    $map = @{}
    if ($vm.metadata.categories) {
        $vm.metadata.categories.PSObject.Properties | ForEach-Object {
            $map[$_.Name] = "$($_.Value)"
        }
    }
    return $map
}

function VM-MatchesPolicy {
    <#
      A VM matches a policy if it contains all key=value pairs from the policy’s category filter.
      (Conservative AND semantics; adjust to OR if your org uses broader selection.)
    #>
    param($vm, $policyPairs)
    if (-not $policyPairs -or $policyPairs.Count -eq 0) { return $false }
    $vmMap = Get-VMCategoryMap -vm $vm
    foreach ($p in $policyPairs) {
        if (-not ($vmMap.ContainsKey($p.Key) -and $vmMap[$p.Key] -eq $p.Value)) { return $false }
    }
    return $true
}

# ------- Fetch data -------
Write-Host "Fetching Protection Policies..." -ForegroundColor Cyan
$policies = Invoke-NtnxV3List -Path 'protection_policies/list' -Kind 'protection_policy'

Write-Host "Fetching Recovery Plans..." -ForegroundColor Cyan
$recoveryPlans = Invoke-NtnxV3List -Path 'recovery_plans/list' -Kind 'recovery_plan'

Write-Host "Fetching VMs..." -ForegroundColor Cyan
$vms = Invoke-NtnxV3List -Path 'vms/list' -Kind 'vm'

# ------- Transform & Summaries (2024.3.1 fields) -------
$ppSummary = $policies | ForEach-Object {
    $pairs = Get-PolicyCategoryKeyValues -policy $_
    $pairsStr = if ($pairs) { ($pairs | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; ' } else { $null }

    [pscustomobject]@{
        name                   = $_.spec.name
        uuid                   = $_.metadata.uuid
        description            = $_.spec.description
        created_time           = $_.metadata.creation_time
        last_updated_time      = $_.metadata.last_update_time
        category_pairs         = $pairsStr
        schedules              = $_.spec.resources.schedules
        replication_config     = $_.spec.resources.replication_config
        recovery_plan_refs     = $_.spec.resources.recovery_plan_reference_list
        # keep the raw object for JSON
        raw                    = $_
    }
}

# Build Policy ↔ VM association via category filters
Write-Host "Evaluating policy category filters against VM categories..." -ForegroundColor Cyan
$policyVmRows = New-Object System.Collections.Generic.List[object]
foreach ($p in $policies) {
    $pairs = Get-PolicyCategoryKeyValues -policy $p
    if (-not $pairs -or $pairs.Count -eq 0) { continue }
    $matchers = $vms | Where-Object { VM-MatchesPolicy -vm $_ -policyPairs $pairs }
    $pairsStr = ($pairs | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; '
    foreach ($vm in $matchers) {
        $policyVmRows.Add([pscustomobject]@{
            PolicyName        = $p.spec.name
            PolicyUuid        = $p.metadata.uuid
            VMName            = $vm.spec.name
            VMUuid            = $vm.metadata.uuid
            MatchedCategories = $pairsStr
        })
    }
}

# VM ↔ all categories (flat CSV)
$vmCategoryRows = foreach ($vm in $vms) {
    $name = $vm.spec.name
    $uuid = $vm.metadata.uuid
    $map  = Get-VMCategoryMap -vm $vm
    $flat = ($map.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; '
    [pscustomobject]@{ VMName=$name; VMUuid=$uuid; Categories=$flat }
}

# Recovery plan concise view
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

# ------- Write files -------
$here = (Get-Location).Path
$ppJson = Join-Path $here 'protection_policies.json'
$rpJson = Join-Path $here 'recovery_plans.json'
$vmCsv  = Join-Path $here 'vm_category_map.csv'
$ppCsv  = Join-Path $here 'protection_policies_summary.csv'
$assoc  = Join-Path $here 'policy_vm_association.csv'

$policies       | ConvertTo-Json -Depth 100 | Out-File -Encoding UTF8 $ppJson
$recoveryPlans  | ConvertTo-Json -Depth 100 | Out-File -Encoding UTF8 $rpJson
$vmCategoryRows | Export-Csv -NoTypeInformation -Encoding UTF8 $vmCsv
($ppSummary | Select-Object name,uuid,created_time,last_updated_time,category_pairs) | `
    Export-Csv -NoTypeInformation -Encoding UTF8 $ppCsv
$policyVmRows   | Export-Csv -NoTypeInformation -Encoding UTF8 $assoc

Write-Host ""
Write-Host "✔ Export complete." -ForegroundColor Green
Write-Host "  - $ppJson"
Write-Host "  - $rpJson"
Write-Host "  - $vmCsv"
Write-Host "  - $ppCsv"
Write-Host "  - $assoc"
Write-Host ""

# ------- On-screen summaries -------
Write-Host "Protection Policies (summary):" -ForegroundColor Yellow
$ppSummary | Select-Object name, uuid, category_pairs, created_time, last_updated_time | Format-Table -AutoSize

Write-Host "`nRecovery Plans (summary):" -ForegroundColor Yellow
$rpSummary | Select-Object name, uuid, created_time, last_updated_time | Format-Table -AutoSize

Write-Host "`nSample VM ↔ Category mappings:" -ForegroundColor Yellow
$vmCategoryRows | Select-Object -First 20 | Format-Table -AutoSize
