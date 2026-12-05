<#
.SYNOPSIS
    Times Palisade's engine on this computer. Changes nothing.
.DESCRIPTION
    Loads dist\Palisade.ps1 with -EngineOnly and times:
      - startup parsing (catalog, rules, built-in profiles) and profile resolution;
      - a synthetic change journal in the TEMP folder: appends, the tail read (new backwards read and the
        1.3.0 full read), reading and verifying, grouping by batch (new and Group-Object), selection and export;
      - duplicate removal (Get-PlUniqueStrings and Select-Object -Unique);
      - text from outside (since 1.3.2): the hidden-character test, a CSV export next to plain Export-Csv, the
        argument rules on ordinary command lines and on one built to be slow, the payload search on its worst
        input, and the inventory checks with the finding index next to one filter pass per check.
    With -Live it also times work that reads this computer: a scan without the inventory, the inventory, every
    built-in profile plan, and the feature-on-demand list (elevated only). Planning reads state and changes
    nothing; no change is applied, and no data folder, log or journal of the real installation is touched.
    Every step reports the median of its runs. Run it before and after an update to compare.

        python3 tools/build.py      (on the build machine)
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Measure-Palisade.ps1 -Live
.PARAMETER JournalEntries
    Number of entries in the synthetic journal (default 2000).
.PARAMETER Live
    Also time the read-only work that reads this computer (Windows only).
.PARAMETER OutputPath
    Save the results as CSV.
#>
[CmdletBinding()]
param(
    [ValidateRange(10, 100000)]
    [int]$JournalEntries = 2000,
    [switch]$Live,
    [string]$OutputPath
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$engine = Join-Path (Join-Path $root 'dist') 'Palisade.ps1'
if (-not (Test-Path -LiteralPath $engine)) { throw "Build first: $engine not found (python3 tools/build.py)." }
$timings = New-Object System.Collections.Generic.List[object]

function Measure-Step {
    <#
    .SYNOPSIS
        Runs a block Repeat times and records the median time; returns the block's last result.
    #>
    param([string]$Name, [scriptblock]$Block, [int]$Repeat = 1, [string]$Note = '')
    $ms = New-Object System.Collections.Generic.List[double]
    $result = $null
    for ($i = 0; $i -lt $Repeat; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $result = & $Block
        $sw.Stop()
        $ms.Add($sw.Elapsed.TotalMilliseconds)
    }
    $sorted = @($ms | Sort-Object)
    $median = $sorted[[int][Math]::Floor(($sorted.Count - 1) / 2)]
    $timings.Add([pscustomobject]@{ Step = $Name; Ms = [Math]::Round($median, 1); Runs = $Repeat; Note = $Note })
    return $result
}

# Engine load must be dot-sourced at script scope, so it is timed by hand.
$sw = [System.Diagnostics.Stopwatch]::StartNew()
. $engine -EngineOnly
$sw.Stop()
$timings.Add([pscustomobject]@{ Step = 'Load engine (dot-source -EngineOnly)'; Ms = [Math]::Round($sw.Elapsed.TotalMilliseconds, 1); Runs = 1; Note = ('{0:N0} KB script' -f ((Get-Item -LiteralPath $engine).Length / 1024)) })
Initialize-PlState
# As when Palisade runs from its file: the profiles folder next to the script (dist\profiles) is listed too.
$script:PlScriptPath = $engine

$null = Measure-Step 'Parse catalog (first call)' { Get-PlCatalog } -Note ('{0} checks' -f @((Get-PlCatalog).checks).Count)
$null = Measure-Step 'Catalog (cached call)' { Get-PlCatalog } -Repeat 20
$null = Measure-Step 'Parse rules' { Get-PlRules }
$null = Measure-Step 'Built-in profiles (parse and resolve, first call)' { Get-PlBuiltinProfiles }
$null = Measure-Step 'List profiles (built-in plus dist\profiles files)' { Get-PlProfiles } -Repeat 5 -Note 'each file is read, validated and resolved'
$baseline = @(Get-PlBuiltinProfiles) | Where-Object { $_.Id -eq 'baseline' } | Select-Object -First 1
$null = Measure-Step 'Resolve the Baseline profile' { Resolve-PlProfileChecks -Data $baseline.Data } -Repeat 5 -Note ('{0} checks' -f $baseline.CheckCount)

# ---------------------------------------------------------------- synthetic journal in TEMP
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('Palisade-measure-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tmp
try {
    $jp = Join-Path $tmp 'changes.jsonl'
    $pad = 'x' * 600
    $batches = [Math]::Max(1, [int]($JournalEntries / 40))
    $batchIds = @(for ($b = 0; $b -lt $batches; $b++) { [guid]::NewGuid().ToString() })
    $mkEntry = {
        param([int]$n)
        [ordered]@{
            v = 1; id = [guid]::NewGuid().ToString(); batch = $batchIds[$n % $batchIds.Count]; session = 's'
            time = [DateTime]::UtcNow.AddSeconds($n).ToString('o'); computer = 'MEASURE'; user = 'MEASURE\user'; tool = 'Palisade measure'
            os = 'Enterprise build 26100.1000'; action = 'Harden'; source = 'Measure'; checkId = 'AV-RTP'; title = 'Synthetic entry'
            kind = 'Registry'; key = ('Registry|HKLM\SOFTWARE\PALISADE-MEASURE|V' + $n); location = 'HKLM\SOFTWARE\Palisade-Measure\V'
            target = [ordered]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Palisade-Measure'; name = ('V' + $n); type = 'DWord' }
            before = [ordered]@{ Exists = $true; Type = 'DWord'; Data = 0 }; after = [ordered]@{ Exists = $true; Type = 'DWord'; Data = 1 }
            verified = [ordered]@{ Exists = $true; Type = 'DWord'; Data = 1 }; beforeText = '0'; afterText = '1'; verifiedText = '1'
            result = 'Applied'; changed = $true; message = $pad; reboot = $false; reversible = $true; sensitive = $false; trusted = $true; restoredFrom = ''
        }
    }
    $null = Measure-Step ('Append {0} journal entries (open as the only writer, tail read, hash, append, flush to disk)' -f $JournalEntries) {
        for ($n = 0; $n -lt $JournalEntries; $n++) { $null = Add-PlJournalEntry -Entry (& $mkEntry $n) -Path $jp }
    } -Note 'constant time per append; since 1.3.2 each entry is flushed to disk before the next change'
    $len = (Get-Item -LiteralPath $jp).Length
    $null = Measure-Step 'Journal tail: backwards read (since 1.3.1)' {
        $fs = [System.IO.File]::OpenRead($jp)
        try { Get-PlJournalTailFromStream -Stream $fs } finally { $fs.Dispose() }
    } -Repeat 20 -Note ('{0:N0} KB journal' -f ($len / 1024))
    $null = Measure-Step 'Journal tail: full read (1.3.0, for comparison)' {
        $last = $null
        foreach ($line in [System.IO.File]::ReadLines($jp)) { if ($line.Trim()) { $last = $line } }
        $last.Substring(9, 64)
    } -Repeat 5
    $j = Measure-Step 'Read and verify the journal (hash chain, JSON)' { Read-PlJournal -Path $jp } -Repeat 3
    $recs = @($j.Records)
    $null = Measure-Step 'Group by batch (1.3.1 dictionary)' { Get-PlJournalBatches -Records $recs } -Repeat 3 -Note ('{0} batches' -f $batches)
    $null = Measure-Step 'Group by batch (Group-Object, for comparison)' { @($recs | Group-Object -Property { [string]$_.Entry.batch }) } -Repeat 3
    $null = Measure-Step "Select journal records: 'last'" { Select-PlJournalRecords -Records $recs -Batch @('last') } -Repeat 3
    $null = Measure-Step "Select journal records: 'all'" { Select-PlJournalRecords -Records $recs -Batch @('all') } -Repeat 3
    $prefix = $batchIds[0].Substring(0, 8)
    $null = Measure-Step 'Select journal records: batch prefix' { Select-PlJournalRecords -Records $recs -Batch @($prefix) } -Repeat 3
    $null = Measure-Step 'Export a 40-entry slice with reports' {
        $sel = @(Select-PlJournalRecords -Records $recs -Batch @('last'))
        Export-PlJournalSlice -Records $sel -Path (Join-Path $tmp 'slice.jsonl')
        New-PlChangeReport -Records $sel -Path (Join-Path $tmp 'slice.html')
    } -Repeat 3
    $ids = @(for ($n = 0; $n -lt 2000; $n++) { 'ID-' + ($n % 1000) })
    $null = Measure-Step 'Distinct strings x2000 (Get-PlUniqueStrings)' { Get-PlUniqueStrings $ids } -Repeat 3
    $null = Measure-Step 'Distinct strings x2000 (Select-Object -Unique, for comparison)' { @($ids | Select-Object -Unique) } -Repeat 1 -Note 'quadratic'

    # ------------------------------------------------------------ text from outside (1.3.2)
    $clean = @(for ($n = 0; $n -lt 10000; $n++) { 'C:\Program Files\Vendor ' + $n + '\app.exe --service --port ' + $n })
    $null = Measure-Step 'Hidden-character test on 10,000 ordinary strings' { foreach ($t in $clean) { $null = ConvertTo-PlVisibleText -Text $t } } -Repeat 3 -Note 'what every shown value costs'
    $cols = @('Severity', 'Score', 'Kind', 'Name', 'Command', 'Reasons', 'NonDefault', 'Detail')
    $rows = @(for ($n = 0; $n -lt 3000; $n++) { [pscustomobject]@{ Severity = 'Info'; Score = $n; Kind = 'Service'; Name = ('svc' + $n); Command = $clean[$n]; Reasons = ''; NonDefault = $false; Detail = '-k netsvcs' } })
    $null = Measure-Step 'CSV export, 3,000 rows x 8 columns (Export-PlCsv)' { Export-PlCsv -Rows $rows -Columns $cols -Path (Join-Path $tmp 'inv.csv') } -Repeat 3 -Note 'every cell tested for formulas and hidden characters'
    $null = Measure-Step 'Same rows with Export-Csv alone (1.3.1, for comparison)' { $rows | Select-Object -Property $cols | Export-Csv -LiteralPath (Join-Path $tmp 'inv-plain.csv') -NoTypeInformation -Encoding UTF8 } -Repeat 3
    $some = @($clean | Select-Object -First 2000)
    $null = Measure-Step 'Argument rules on 2,000 ordinary command lines' { foreach ($t in $some) { $null = @(Get-PlArgHits -Command $t) } } -Note ('{0} rules each' -f @((Get-PlRules).argRules).Count)
    $hostile = 'certutil ' * 4000
    $hit = Measure-Step 'Argument rules on one 36,000-character command line built to be slow' { (@(Get-PlArgHits -Command $hostile | ForEach-Object { [string]$_.id }) -join ',') } -Note 'bounded: 0.5 s per rule, 1 s per command line'
    Write-Host ('  the slow command line was flagged: ' + $hit)
    $null = Measure-Step 'Payload search on 32,000 backslashes (its worst input)' { Get-PlPayloadPath -Command ('\\' * 16000) } -Note 'bounded by path length 1,024 and the match timeout'
    $postIds = @((Get-PlCatalog).checks | Where-Object { [string](Get-PlField $_ 'stage' '') -eq 'Post' } | ForEach-Object { [string]$_.id })
    $inv = @(for ($n = 0; $n -lt 3000; $n++) {
            $it = New-PlInvItem -Kind 'Service' -Name ('svc' + $n) -Command $clean[$n]
            if (($n % 50) -eq 0) { Add-PlFinding $it $postIds[$n % $postIds.Count] }
            $it
        })
    $wasAdmin = [bool]$script:Pl.IsAdmin
    $script:Pl.IsAdmin = $true
    $null = Measure-Step ('{0} inventory checks over 3,000 items (finding index, since 1.3.2)' -f $postIds.Count) {
        $script:Pl.Cache.Remove('FindingIndex')
        foreach ($id in $postIds) { $null = Test-PlInventoryFinding -Check (Get-PlCheckById $id) -Inventory $inv }
    } -Repeat 3
    $null = Measure-Step 'Same checks with one filter pass each (1.3.1, for comparison)' {
        foreach ($id in $postIds) { $null = @($inv | Where-Object { @($_.Findings) -contains $id } | Sort-Object -Property SevRank -Descending) }
    } -Repeat 3
    $script:Pl.IsAdmin = $wasAdmin
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------- live, read-only
if ($Live) {
    if (-not $script:Pl.IsWindows) { Write-Warning '-Live needs Windows; skipped.' }
    else {
        if (-not $script:Pl.IsAdmin) { Write-Warning 'Not elevated: admin-only checks are skipped, so the scan is shorter than an elevated one.' }
        $script:Pl.TargetUserSid = Get-PlConsoleUserSid
        $scan = Measure-Step 'Scan without inventory (read-only)' { Invoke-PlScan -SkipInventory } -Note 'reads settings, changes nothing'
        $null = Measure-Step 'Inventory (read-only)' { Get-PlInventory }
        foreach ($p in @(Get-PlBuiltinProfiles)) {
            $null = Measure-Step ('Plan profile {0} (read-only)' -f $p.Name) { @(New-PlProfilePlan -Profile $p).Count } -Note ('{0} checks' -f $p.CheckCount)
        }
        if ($script:Pl.IsAdmin) {
            $null = Measure-Step 'Feature-on-demand list (Get-WindowsCapability -Online)' { $script:Pl.Cache.Remove('Capabilities'); Initialize-PlCapabilityCache } -Note 'once per scan; EXEC-VBSCRIPT only'
        }
        if ($null -ne $scan) { Write-Host ('Scan score {0}, {1} results.' -f $scan.Score, @($scan.Results).Count) }
    }
}

$timings | Format-Table -AutoSize -Wrap
if ($OutputPath) {
    $timings | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Host ('Saved to ' + $OutputPath)
}
