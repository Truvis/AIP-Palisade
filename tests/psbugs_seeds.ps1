# Seeded defects for tools/psbugs.py: every rule must report its BAD function and stay quiet on GOOD.
# Run: python3 tools/psbugs.py --seeds tests/psbugs_seeds.ps1   (this file is never built into Palisade)

function Seed-B1Bad {
    param($Items)
    $Items | ForEach-Object { if (-not $_) { continue }; $_ }
}
function Seed-B1Bad2 {
    param($X)
    if ($X) { break }
}
function Seed-B1Good {
    param($Items)
    foreach ($i in $Items) { if (-not $i) { continue }; $i }; $Items | ForEach-Object { if (-not $_) { return }; $_ }
}

function Seed-B2Bad {
    param($X)
    if ($X -eq $null) { 'none' }
}
function Seed-B2Good {
    param($X)
    if ($null -eq $X) { 'none' }
}

function Seed-B3Bad {
    $r = Get-Process | Where-Object { $_.Id -eq 4 }; if ($r.Count -gt 0) { 'one' }
}
function Seed-B3Good {
    $r = @(Get-Process | Where-Object { $_.Id -eq 4 }); if ($r.Count -gt 0) { 'one' }; $l = New-Object System.Collections.Generic.List[string]; $l.Count
}

function Seed-B4Bad {
    param([hashtable]$H)
    foreach ($k in $H.Keys) { $H.Remove($k) }
}
function Seed-B4Good {
    param([hashtable]$H)
    foreach ($k in @($H.Keys)) { $H.Remove($k) }
}

function Seed-B5Bad {
    param($Button)
    $msg = 'clicked'; $Button.Add_Click({ Write-Host $msg })
}
function Seed-B5Good {
    param($Button)
    $script:Msg = 'clicked'; $Button.Add_Click({ Write-Host $script:Msg }); $m = 'x'; $Button.Add_Click({ Write-Host $m }.GetNewClosure())
}

function Seed-B6Bad {
    param($A)
    return ($A + $Undeclared)
}
function Seed-B6Good {
    param($A)
    $b = 2; [int]::TryParse('3', [ref]$c) | Out-Null; return ($A + $b + $c + $script:Shared)
}

function Seed-B7Bad {
    $sb = New-Object System.Text.StringBuilder; $sb.Append('x'); return $sb.ToString()
}
function Seed-B7Good {
    $sb = New-Object System.Text.StringBuilder; [void]$sb.Append('x'); $null = $sb.Append('y'); $sb.Append('z') | Out-Null; return $sb.ToString()
}

function Seed-B8Bad {
    param($A)
    '{0} and {1}' -f $A; 'a { b' -f $A
}
function Seed-B8Good {
    param($A, $B)
    '{0} and {1}' -f $A, $B; '{{literal}} {0}' -f $A
}

function Seed-B9Bad {
    @{ Name = 1; name = 2 }
}
function Seed-B9Good {
    @{ Name = 1; Other = 2 }
}

function Seed-B10Bad {
    param([string]$S)
    $S.Split(', ')
}
function Seed-B10Good {
    param([string]$S)
    $S.Split(',')
}

function Seed-B11Bad {
    param([string]$S)
    $S -split '|'
}
function Seed-B11Good {
    param([string]$S)
    $S -split '\|'
}

function Seed-B12Bad {
    param($A)
    Join-Path $A 'b' 'c'
}
function Seed-B12Good {
    param($A)
    Join-Path (Join-Path $A 'b') 'c'
}

function Seed-B13Bad {
    param($X)
    if ($X -contains @('a', 'b')) { 1 }; if (@('a', 'b') -in $X) { 2 }
}
function Seed-B13Good {
    param($X)
    if (@('a', 'b') -contains $X) { 1 }; if ($X -in @('a', 'b')) { 2 }
}

function Seed-B14Bad {
    $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); $k.GetValue('x')
}
function Seed-B14Good {
    $k = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); try { $k.GetValue('x') } finally { $k.Dispose() }
}

function Seed-B15Bad {
    param([string]$Dir)
    Get-ChildItem -Path $Dir -Filter '*.json'
}
function Seed-B15Good {
    param([string]$Dir)
    Get-ChildItem -LiteralPath $Dir -Filter '*.json'
}

function Seed-B16Bad {
    param([string]$Dir)
    New-Item -ItemType Directory -Path $Dir
    return 'done'
}
function Seed-B16Good {
    param([string]$Dir)
    New-Item -ItemType Directory -Path $Dir | Out-Null
    return 'done'
}

function Seed-B17Bad {
    param($Items)
    $Items | ForEach-Object { try { Get-Thing $_ } catch { Write-Warning $_.Name } }
}
function Seed-B17Good {
    param($Items)
    $Items | ForEach-Object { $i = $_; try { Get-Thing $i } catch { Write-Warning ($i.Name + $_.Exception.Message) } }
}

function Seed-B18Bad {
    param($X)
    if ($X = 1) { 'set' }
}
function Seed-B18Good {
    param($X)
    if ($X -eq 1) { 'set' }
}

function Seed-B19Bad {
    param($Items, [string]$Name)
    $Items | Where-Object { $_.Name -like $Name }
}
function Seed-B19Good {
    param($Items, [string]$Name)
    $Items | Where-Object { $_.Name -eq $Name }
}

# B3: an array returned with the unary comma on every return keeps its Count; one plain return breaks that.
function Get-PlSeedCommaArray {
    param($Value)
    if ($null -eq $Value) { return , ([object[]]@()) }
    return , ([object[]]@($Value))
}
function Get-PlSeedMixedArray {
    param($Value)
    if ($null -eq $Value) { return , ([object[]]@()) }
    return $Value
}
function Seed-B3GoodCommaArray {
    param($Value)
    $list = Get-PlSeedCommaArray $Value
    return $list.Count
}
function Seed-B3BadCommaMixed {
    param($Value)
    $list = Get-PlSeedMixedArray $Value
    return $list.Count
}
function Seed-B3GoodIndexedToArray {
    param([hashtable]$Map)
    $members = $Map['k'].ToArray()
    return $members.Count
}

# B20: a function that returns its array with the unary comma hands over one object, the array itself.
function Seed-B20BadWrapped {
    param($Value)
    $list = @(Get-PlSeedCommaArray $Value)
    return $list
}
function Seed-B20BadPiped {
    param($Value)
    Get-PlSeedCommaArray $Value | ForEach-Object { $_ }
}
function Seed-B20GoodAssigned {
    param($Value)
    $list = Get-PlSeedCommaArray $Value
    foreach ($i in $list) { $i }
}

# B21: a search that does not say how it compares follows the rules of the current language.
function Seed-B21BadIndex {
    param([string]$Path)
    return $Path.Substring(0, $Path.LastIndexOf('\'))
}
function Seed-B21BadPrefix {
    param([string]$Sid)
    if ($Sid.StartsWith('S-1-5-80-')) { return $true }
    return $Sid.EndsWith('-500')
}
function Seed-B21BadCase {
    param([string]$Name)
    return $Name.ToUpper()
}
function Seed-B21BadCompare {
    param([string]$A, [string]$B)
    return ([string]::Compare($A, $B, $true) -eq 0)
}
function Seed-B21Good {
    param([string]$Path, [string]$Sid, [string]$Name)
    $cut = $Path.LastIndexOf('\', [StringComparison]::Ordinal)
    $nl = $Path.IndexOf([char]10)
    $svc = $Sid.StartsWith('S-1-5-80-', [StringComparison]::OrdinalIgnoreCase)
    $same = ([string]::Compare($Name, 'x', [StringComparison]::Ordinal) -eq 0)
    return @($cut, $nl, $svc, $same, $Name.ToUpperInvariant(), $Name.Contains('x'))
}

# B22: an empty hashtable literal is filled with keys from data, and Windows PowerShell 5.1 compares those
# by the rules of a language.
function Seed-B22Bad {
    param($Services)
    $byName = @{}
    foreach ($s in $Services) { $byName[[string]$s.Name] = $s }
    return $byName
}
function Seed-B22BadOrdered {
    $out = [ordered]@{}
    $out['a'] = 1
    return $out
}
function Seed-B22Good {
    param($Services)
    $byName = New-PlMap
    foreach ($s in $Services) { $byName[[string]$s.Name] = $s }
    $fixed = @{ Name = 'x'; Count = 1 }
    return @($byName, $fixed)
}


# ---- B23: arrays as statements of their own inside @( ) are flattened ----
function Seed-B23Bad {
    param($Info)
    $facts = @(
        @('File', [string]$Info.File)
        @('Hash', [string]$Info.Sha256)
    )
    foreach ($f in $facts) { Write-Host $f[0] }
}
function Seed-B23GoodComma {
    param($Info)
    $facts = @(
        , @('File', [string]$Info.File)
        , @('Hash', [string]$Info.Sha256)
    )
    foreach ($f in $facts) { Write-Host $f[0] }
}
function Seed-B23GoodObjects {
    param($Info)
    $facts = @(
        [pscustomobject]@{ K = 'File'; V = [string]$Info.File }
        [pscustomobject]@{ K = 'Hash'; V = [string]$Info.Sha256 }
    )
    foreach ($f in $facts) { Write-Host $f.K }
}
function Seed-B23GoodInline {
    param($Info)
    $facts = @(@('File', [string]$Info.File), @('Hash', [string]$Info.Sha256))
    foreach ($f in $facts) { Write-Host $f[0] }
}

# ---- B24: a key of a hashtable literal read in another letter case ----
$script:SeedTable = @{ IsAdmin = $false; Mode = 'Gui' }
function Seed-B24BadMember {
    $state = @{ IsAdmin = $true; Title = 'x' }
    if ($state.isadmin) { Write-Host $state.Title }
}
function Seed-B24BadIndex {
    $state = @{ IsAdmin = $true; Title = 'x' }
    if ($state['ISADMIN']) { Write-Host $state.Title }
}
function Seed-B24BadScript {
    if ($script:SeedTable.isAdmin) { Write-Host $script:SeedTable.Mode }
}
function Seed-B24Good {
    $state = @{ IsAdmin = $true; Title = 'x' }
    if ($state.IsAdmin -and $script:SeedTable['IsAdmin']) { Write-Host $state.Title }
    $row = [pscustomobject]@{ IsAdmin = $true }
    if ($row.isadmin) { Write-Host 'a property of an object is found in any case' }
}

# ---- B25: a local spelled like a parameter in another letter case ----
function Seed-B25Bad {
    param($Entry, [string]$Kind = '')
    $kind = [string]$Entry.kind
    if ($Kind -eq 'dll') { Write-Host $kind }
}
function Seed-B25Good {
    param($Entry, [string]$Kind = '')
    $Kind = $Kind.Trim()
    $rowKind = [string]$Entry.kind
    if ($Kind -eq 'dll') { Write-Host $rowKind }
}

# B3: a collection made with ::new() has a Count of its own, and so has a map a function returns on every path.
function Get-PlSeedMap {
    return [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
}
function Get-PlSeedMapOrItem {
    param($Value)
    if ($null -eq $Value) { return [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase) }
    return $Value
}
function Seed-B3GoodNew {
    $l = [System.Collections.Generic.List[string]]::new()
    $d = [System.Collections.Generic.Dictionary[string, object[]]]::new()
    $m = (Get-PlSeedMap)
    return ($l.Count + $d.Count + $m.Count)
}
function Seed-B3BadMapOrItem {
    param($Value)
    $m = Get-PlSeedMapOrItem -Value $Value
    return $m.Count
}

# B14: a key from Open-PlRegKey is closed in a finally block, by Close-PlRegKey or by what it does written out.
function Seed-B14GoodWrittenOut {
    param([string]$Path)
    $h = Open-PlRegKey -Path $Path
    $key = $h.Key
    try { return $key.GetValueNames() } finally { if ($h.Own -and $null -ne $key) { $key.Close() } }
}
function Seed-B14GoodByFunction {
    param([string]$Path)
    $h = Open-PlRegKey -Path $Path
    try { return $h.Key.GetValueNames() } finally { Close-PlRegKey -Handle $h }
}
function Seed-B14BadNotFinally {
    param([string]$Path)
    $h = Open-PlRegKey -Path $Path
    $n = $h.Key.GetValueNames()
    if ($h.Own) { $h.Key.Close() }
    return $n
}
function Seed-B14BadOneOfTwo {
    param([string]$Path)
    $h = Open-PlRegKey -Path $Path
    $key = $h.Key
    try { $n = $key.GetValueNames() } finally { if ($h.Own) { $key.Close() } }
    $h = Open-PlRegKey -Path ($Path + '\Other')
    return $n
}
