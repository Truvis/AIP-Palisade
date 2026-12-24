<#
    The shorter ways 1.32.0 takes through a scan give the answers of the longer ones. Each test holds a short way
    against the function it stands for, or against what the system says, for the cases where the two could differ:
    odd spellings of a path, values that do not fit their type, a file replaced between two scans, a check that
    runs out of its place. Only the blocks marked Windows read the system.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Variables set in BeforeAll are used in It blocks')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Mock bodies keep the signature of the function they stand for')]
param()

BeforeAll {
    $script:RepoRoot = Split-Path -Path $PSScriptRoot -Parent
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    foreach ($c in @('Get-AuthenticodeSignature', 'Get-WindowsOptionalFeature', 'Get-WindowsCapability', 'Get-CimInstance', 'Get-HotFix')) {
        if (-not (Get-Command -Name $c -ErrorAction SilentlyContinue)) { Set-Item -Path ('function:script:' + $c) -Value { [CmdletBinding()] param([string]$LiteralPath, [string]$FeatureName, [string]$ClassName, [string]$Filter, [int]$OperationTimeoutSec, [switch]$Online) } }
    }
    # A hive that holds one key and says which key was asked for and how often it was closed.
    function script:New-TestHive {
        param([object[]]$Values = @(), [string[]]$SubKeys = @(), [string]$Broken = '')
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:Closed = 0
        $script:ReadNames = New-Object System.Collections.Generic.List[string]
        $key = [pscustomobject]@{ V = $Values; S = $SubKeys; Broken = $Broken }
        $key | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { [string[]]@($this.V | ForEach-Object { $_.Name }) }
        $key | Add-Member -MemberType ScriptMethod -Name GetSubKeyNames -Value { [string[]]@($this.S) }
        $key | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value { param($n) [Microsoft.Win32.RegistryValueKind](@($this.V | Where-Object { $_.Name -eq $n })[0].Kind) }
        $key | Add-Member -MemberType ScriptMethod -Name GetValue -Value {
            param($n, $d, $o)
            $script:ReadNames.Add([string]$n)
            $v = @($this.V | Where-Object { $_.Name -eq $n })[0]
            if ($null -eq $v) { return $d }
            if ($v.Kind -eq 'ExpandString' -and [string]$o -ne 'DoNotExpandEnvironmentNames') { return $v.Expanded }
            return , $v.Data
        }
        $key | Add-Member -MemberType ScriptMethod -Name Close -Value { $script:Closed++ }
        $script:TestKey = $key
        $base = [pscustomobject]@{ Hive = '' }
        $base | Add-Member -MemberType ScriptMethod -Name OpenSubKey -Value {
            param($s, $w)
            $script:Asked.Add([string]$s)
            if ($s -like '*\Missing') { return $null }
            if ($s -like '*\Denied') { throw (New-Object System.Security.SecurityException('Requested registry access is not allowed.')) }
            return $script:TestKey
        }
        return $base
    }
}

Describe 'The short way to a registry key' {
    BeforeEach {
        $script:Hives = New-Object System.Collections.Generic.List[string]
        $script:TestBase = New-TestHive -Values @(@{ Name = 'A'; Kind = 'DWord'; Data = 1 })
        Mock Open-PlRegBase { $script:Hives.Add($Hive); return $script:TestBase }
        $script:PlRegBases.Clear()
    }
    AfterEach { $script:PlRegBases.Clear(); $script:Pl.TargetUserSid = $null }
    It 'opens <Path> as Resolve-PlRegPath takes it apart, for the user who runs Palisade and for another' -ForEach @(
        @{ Path = 'HKLM\SOFTWARE\X' }, @{ Path = 'HKCU\Software\X' }, @{ Path = 'hklm\SOFTWARE\X' }, @{ Path = 'HKLM:\SOFTWARE\X' }, @{ Path = 'HKEY_LOCAL_MACHINE\SOFTWARE\X' }
        @{ Path = 'HKEY_CURRENT_USER\Software\X' }, @{ Path = 'HKU\S-1-5-21-1-2-3-1001\Software' }, @{ Path = 'HKCR\CLSID' }, @{ Path = 'HKLM\SOFTWARE\X\' }, @{ Path = 'HKLM\\SOFTWARE\X' }
        @{ Path = ' HKLM\SOFTWARE\X ' }, @{ Path = 'HKLM\ SOFTWARE\X' }, @{ Path = 'HKLM\SOFTWARE\X ' }, @{ Path = "HKCU\Software\X`t" }, @{ Path = 'HKLM\SOFTWARE\a b\c.d' }, @{ Path = 'HKLM\\\' }, @{ Path = 'HKLM' }, @{ Path = 'HKLM\ ' }
    ) {
        foreach ($sid in @($null, 'S-1-5-21-9-8-7-500')) {
            $script:Pl.TargetUserSid = $sid
            $script:PlRegBases.Clear(); $script:Hives.Clear(); $script:Asked.Clear()
            $want = Resolve-PlRegPath -Path $Path
            $h = Open-PlRegKey -Path $Path
            $script:Hives[0] | Should -BeExactly $want.Hive
            if ($want.SubKey) { $script:Asked[0] | Should -BeExactly $want.SubKey; $h.Own | Should -BeTrue }
            else { $script:Asked.Count | Should -Be 0; $h.Own | Should -BeFalse }
        }
    }
    It 'opens each hive once, and closes every key it opened and no hive' {
        $script:TestBase | Add-Member -MemberType ScriptMethod -Name Close -Value { throw 'the hive was closed' }
        $script:TestBase | Add-Member -MemberType ScriptMethod -Name GetSubKeyNames -Value { [string[]]@('S-1-5-18') }
        foreach ($i in 1..3) {
            Get-PlRegValue -Path 'HKLM\SOFTWARE\X' -Name 'A' | Should -Be 1
            (Get-PlRegState -Path 'HKLM\SOFTWARE\X' -Name 'A').Data | Should -Be 1
            @(Get-PlRegValues -Path 'HKLM\SOFTWARE\X').Count | Should -Be 1
            @(Get-PlRegSubKeyNames -Path 'HKLM\SOFTWARE\X').Count | Should -Be 0
            Test-PlRegKey -Path 'HKLM\SOFTWARE\X' | Should -BeTrue
            Close-PlRegKey -Handle (Open-PlRegKey -Path 'HKLM\SOFTWARE\X')
            $script:Closed | Should -Be (6 * $i)
            @(Get-PlRegSubKeyNames -Path 'HKU\') -join ',' | Should -BeExactly 'S-1-5-18'
        }
        $script:Hives -join ',' | Should -BeExactly 'HKLM,HKU'
    }
    It 'answers a missing key as missing and notes a key that denies reading' {
        $n = [int]$script:Pl.RegUnreadCount
        Get-PlRegValue -Path 'HKLM\X\Missing' -Name 'A' -Default 7 | Should -Be 7
        @(Get-PlRegValues -Path 'HKLM\X\Missing').Count | Should -Be 0
        @(Get-PlRegSubKeyNames -Path 'HKLM\X\Missing').Count | Should -Be 0
        Test-PlRegKey -Path 'HKLM\X\Missing' | Should -BeFalse
        (Get-PlRegState -Path 'HKLM\X\Missing' -Name 'A').KeyExists | Should -BeFalse
        [int]$script:Pl.RegUnreadCount | Should -Be $n
        Get-PlRegValue -Path 'HKLM\X\Denied' -Name 'A' -Default 7 | Should -Be 7
        @(Get-PlRegValues -Path 'HKLM\X\Denied').Count | Should -Be 0
        @(Get-PlRegSubKeyNames -Path 'HKLM\X\Denied').Count | Should -Be 0
        Test-PlRegKey -Path 'HKLM\X\Denied' | Should -BeFalse
        { Get-PlRegState -Path 'HKLM\X\Denied' -Name 'A' } | Should -Throw '*not allowed*'
        [int]$script:Pl.RegUnreadCount | Should -Be ($n + 4)
        $script:Closed | Should -Be 0
    }
    It 'creates nothing in the hive of a person who is not signed in' {
        $script:Made = New-Object System.Collections.Generic.List[string]
        $script:TestBase | Add-Member -MemberType ScriptMethod -Name CreateSubKey -Value { param($s) $script:Made.Add([string]$s); return $script:TestKey }
        (Open-PlRegKey -Path 'HKU\S-1-5-21-1-2-3-1001\Software\X' -Create).Key | Should -Be $script:TestKey
        $script:TestBase | Add-Member -MemberType ScriptMethod -Name OpenSubKey -Value { param($s, $w) return $null } -Force
        { Open-PlRegKey -Path 'HKU\S-1-5-21-1-2-3-1002\Software\X' -Create } | Should -Throw '*is not loaded*'
        $script:Made -join ',' | Should -BeExactly 'S-1-5-21-1-2-3-1001\Software\X'
    }
}

Describe 'The values of a key' {
    BeforeEach {
        $script:TestBase = New-TestHive -Values @(
            @{ Name = 'ImagePath'; Kind = 'ExpandString'; Data = '%SystemRoot%\x.exe'; Expanded = 'C:\Windows\x.exe' }
            @{ Name = 'Text'; Kind = 'String'; Data = '%SystemRoot%\y' }
            @{ Name = 'Number'; Kind = 'DWord'; Data = -1 }
            @{ Name = 'Odd'; Kind = 'DWord'; Data = [byte[]]@(1, 2, 3) }
            @{ Name = 'Bytes'; Kind = 'Binary'; Data = [byte[]]@(1, 2) }
            @{ Name = 'List'; Kind = 'MultiString'; Data = [string[]]@('a', '%b%') }
            @{ Name = ''; Kind = 'String'; Data = 'default' }
        )
        Mock Open-PlRegBase { return $script:TestBase }
        $script:PlRegBases.Clear()
    }
    AfterEach { $script:PlRegBases.Clear() }
    It 'expands only what Windows expands' {
        $v = @{}
        foreach ($x in @(Get-PlRegValues -Path 'HKLM\K')) { $v[$x.Name] = $x }
        $v.Count | Should -Be 7
        $v['ImagePath'].Data | Should -BeExactly '%SystemRoot%\x.exe'
        $v['ImagePath'].Expanded | Should -BeExactly 'C:\Windows\x.exe'
        $v['Text'].Expanded | Should -BeExactly '%SystemRoot%\y'
        $v['Number'].Expanded | Should -Be -1
        $v['Odd'].Type | Should -BeExactly 'Unknown'
        $v['Bytes'].Data | Should -BeExactly 'AQI='
        , $v['Bytes'].Expanded | Should -BeOfType [byte[]]
        $v['List'].Expanded -join ',' | Should -BeExactly 'a,%b%'
        $v[''].Data | Should -BeExactly 'default'
    }
    It 'reads the named values alone, whatever their case, and gives them as the whole list does' {
        $all = @(Get-PlRegValues -Path 'HKLM\K')
        $script:ReadNames.Clear()
        $some = @(Get-PlRegValues -Path 'HKLM\K' -Names @('imagepath', '', 'Nope'))
        ($some | ForEach-Object { $_.Name }) -join '|' | Should -BeExactly 'ImagePath|'
        @($script:ReadNames | Where-Object { $_ -notin @('ImagePath', '') }).Count | Should -Be 0
        foreach ($s in $some) { ($s | ConvertTo-Json) | Should -BeExactly (@($all | Where-Object { $_.Name -eq $s.Name })[0] | ConvertTo-Json) }
        @(Get-PlRegValues -Path 'HKLM\K' -Names @()).Count | Should -Be 0
    }
    It 'counts the key as not fully read for a malformed value it was asked for, and not for another' {
        $n = [int]$script:Pl.RegUnreadCount
        $null = @(Get-PlRegValues -Path 'HKLM\K' -Names @('ImagePath'))
        [int]$script:Pl.RegUnreadCount | Should -Be $n
        $null = @(Get-PlRegValues -Path 'HKLM\K' -Names @('Odd'))
        [int]$script:Pl.RegUnreadCount | Should -Be ($n + 1)
    }
    It 'gives a startup place the values its row names, and all of them to a row that names none' {
        $e = [pscustomobject]@{ mode = 'value'; names = @('ImagePath'); kind = 'cmd' }
        (@(Get-PlWatchedContent -Entry $e -Path 'HKLM\K' -Tail '') | ForEach-Object { $_.Name }) -join '|' | Should -BeExactly 'ImagePath'
        $e = [pscustomobject]@{ mode = 'values'; names = @(); kind = 'cmd' }
        @(Get-PlWatchedContent -Entry $e -Path 'HKLM\K' -Tail '').Count | Should -Be 7
    }
}

Describe 'Patterns, texts and files' {
    It 'keeps two patterns apart that differ only in the case of a letter' {
        Test-PlRegex -Text 'a b' -Pattern '^\S+$' | Should -BeFalse
        Test-PlRegex -Text '   ' -Pattern '^\s+$' | Should -BeTrue
        Test-PlRegex -Text 'abc' -Pattern '^\S+$' | Should -BeTrue
        Test-PlRegex -Text 'abc' -Pattern '^\s+$' | Should -BeFalse
    }
    It 'leaves a Markdown cell alone only when no step of the escaping would change it' {
        $ref = {
            param($Text)
            $t = ConvertTo-PlVisibleText -Text ([string]$Text) -KeepLines
            $t = $t.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;')
            $t = [regex]::Replace($t, '([\\`*_\[\]|#!~])', '\$1')
            $t = [regex]::Replace($t.Replace('://', '&#58;//').Replace('@', '&#64;'), '(?i)\b(www)\.', '$1&#46;')
            return [regex]::Replace($t, '\r\n?|\n', '<br>')
        }
        $bad = New-Object System.Collections.Generic.List[string]
        $texts = @(0..0x2FF | ForEach-Object { 'a' + [char]$_ + 'b' }) + @(0x2000..0x2070 + @(0x3164, 0xFEFF, 0xFFA0, 0xFFFA) | ForEach-Object { 'a' + [char]$_ + 'b' })
        $texts += @('', 'plain text, with (brackets) and 100%', 'http://x', 'WWW.x', 'www.x', 'awww.x', 'C:\a_b', "a`r`nb", "a`rb", 'HTTP:', 'x//y', 'ww.')
        foreach ($t in $texts) { if (-not [string]::Equals((ConvertTo-PlMdText $t), (& $ref $t), [StringComparison]::Ordinal)) { $bad.Add($t) } }
        @($bad).Count | Should -Be 0
        ConvertTo-PlMdText $null | Should -BeExactly ''
        ConvertTo-PlMdText 42 | Should -BeExactly '42'
    }
    It 'asks Test-Path about a file .NET does not find, and only then' {
        $f = Join-Path $TestDrive 'there.txt'
        [System.IO.File]::WriteAllText($f, 'x')
        Test-PlOnDisk -Path $f | Should -BeTrue
        Test-PlOnDisk -Path $f -Container | Should -BeFalse
        Test-PlOnDisk -Path $TestDrive -Container | Should -BeTrue
        Test-PlOnDisk -Path $TestDrive | Should -BeFalse
        Test-PlOnDisk -Path (Join-Path $TestDrive 'gone.txt') | Should -BeFalse
        foreach ($p in @('', $null, 'C:\a|b.exe', ('C:\a' + [char]0 + 'b'), 'C:\a"b')) { Test-PlOnDisk -Path $p | Should -BeFalse }
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -eq 'C:\held open\by Windows.sys' }
        Test-PlOnDisk -Path 'C:\held open\by Windows.sys' | Should -BeTrue
    }
    It 'expands a text with a variable and returns one without as it is' {
        $env:PL_TEST_X = 'yes'
        try {
            Expand-PlEnv 'a %PL_TEST_X% b' | Should -BeExactly 'a yes b'
            Expand-PlEnv 'a $env:PL_TEST_X b' | Should -BeExactly 'a $env:PL_TEST_X b'
            Expand-PlEnv '100%' | Should -BeExactly '100%'
            Expand-PlEnv '' | Should -BeExactly ''
        }
        finally { Remove-Item -Path env:PL_TEST_X }
    }
    It 'gives each score the severity of its band' {
        foreach ($s in @(-5, 0, 14, 15, 34, 35, 59, 60, 200)) {
            $it = New-PlInvItem -Kind 'Service' -Name 'x'
            $it.Score = $s
            $null = Complete-PlInvItem $it
            $it.Severity | Should -BeExactly (Get-PlSeverityFromScore -Score $s) -Because "of score $s"
            $it.SevRank | Should -Be ([Math]::Max(1, (Get-PlSeverityRank (Get-PlSeverityFromScore -Score $s))))
        }
        foreach ($r in @((Get-PlRules).pathRules)) { Get-PlPathWeight -Class ([string]$r.cls) | Should -Be ([int]$r.w) }
        Get-PlPathWeight -Class 'NoSuchClass' | Should -Be 0
    }
}

Describe 'What is kept of a file while the inventory runs' {
    BeforeEach {
        $script:Pl.SigCache.Clear()
        $script:File = Join-Path $TestDrive 'svc.exe'
        [System.IO.File]::WriteAllText($script:File, 'one')
        # The path is one of this system, so the pattern of a Windows path lets it through on any.
        Mock Get-AuthenticodeSignature { $script:Verified++; [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null; IsOSBinary = $false } }
        Mock Get-PlPackageSignatureInfo { $null }
        $script:Verified = 0
    }
    AfterEach { $script:Pl.SigCache.Clear(); foreach ($k in @('InvSigKeys', 'InvPathFacts')) { [void]$script:Pl.Cache.Remove($k) } }
    It 'looks at a file once in one inventory and again in the next, so a replaced file is verified again' {
        Mock Get-PlInvPolicies {
            foreach ($i in 1..3) { $x = New-PlInvItem -Kind 'Service' -Name "s$i"; $null = Get-PlSignatureInfo -Path $script:File; $script:Keys.Add([string](Get-PlSigKey -Path $script:File)); $x }
            [System.IO.File]::WriteAllText($script:File, 'replaced, and longer')
            $script:Keys.Add([string](Get-PlSigKey -Path $script:File))
        }
        $script:Keys = New-Object System.Collections.Generic.List[string]
        @(Get-PlInventory -Only @('Policies')).Count | Should -Be 3
        @($script:Keys | Select-Object -Unique).Count | Should -Be 1
        $script:Verified | Should -Be 1
        $script:Pl.Cache.ContainsKey('InvSigKeys') | Should -BeFalse
        $script:Pl.Cache.ContainsKey('InvPathFacts') | Should -BeFalse
        Get-PlSigKey -Path $script:File | Should -Not -BeExactly $script:Keys[0]
        $null = @(Get-PlInventory -Only @('Policies'))
        $script:Verified | Should -Be 2
    }
    It 'forgets what it kept when a part of the inventory fails or the window stops it' {
        Mock Write-PlLog { return }
        Mock Get-PlInvPolicies { throw 'broken' }
        $null = @(Get-PlInventory -Only @('Policies'))
        $script:Pl.Cache.ContainsKey('InvPathFacts') | Should -BeFalse
        $script:Pl.Sync = @{ Cancel = $true }
        try { $null = @(Get-PlInventory -Only @('Policies')) } finally { $script:Pl.Sync = $null }
        $script:Pl.Cache.ContainsKey('InvPathFacts') | Should -BeFalse
    }
    It 'rates <Path>, signed as <Origin>, the same whether its facts are kept or not' -ForEach @(
        @{ Path = 'C:\Windows\System32\svchost.exe'; Origin = 'Windows' }, @{ Path = 'C:\ProgramData\svchost.exe'; Origin = 'Windows' }, @{ Path = 'C:\Users\Public\a.exe'; Origin = 'Unsigned' }
        @{ Path = 'C:\Users\a\AppData\Local\Temp\b.exe'; Origin = 'Invalid' }, @{ Path = 'C:\Program Files\x\x.exe'; Origin = 'ThirdParty' }, @{ Path = 'C:\Windows\notes.txt:evil.exe'; Origin = 'Unsigned' }
        @{ Path = '\\srv\share\x.exe'; Origin = 'Unknown' }, @{ Path = 'C:\Windows\System32\gone.dll'; Origin = 'Missing' }
    ) {
        $script:TestOrigin = $Origin
        Mock Get-PlSignatureInfo { $script:Looked++; [pscustomobject]@{ Origin = $script:TestOrigin; Signer = 'S'; Status = 'x'; Company = 'C' } }
        $one = { $i = New-PlInvItem -Kind 'Autorun' -Name 'n' -Path $Path -Command ('"' + $Path + '" /q') -Location 'HKCU'; Measure-PlInvItem -Item $i -Persistence; $i.Id = ''; (Complete-PlInvItem $i) | ConvertTo-Json -Depth 4 }
        $fresh = & $one
        $script:Pl.Cache['InvPathFacts'] = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
        $script:Looked = 0
        (& $one) | Should -BeExactly $fresh
        (& $one) | Should -BeExactly $fresh
        $script:Looked | Should -Be 1
    }
    It 'does not open a path on another computer to make its key' {
        # The same file by a name that a server could have. On Windows the administrative share of this PC, here a second slash.
        $p = '/' + $script:File
        if ($env:OS -eq 'Windows_NT') { $p = '\\127.0.0.1\' + $script:File.Substring(0, 1) + '$' + $script:File.Substring(2) }
        Get-PlSigKey -Path $p | Should -BeNullOrEmpty
        $script:Pl.Cache['InvSigKeys'] = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
        Get-PlSigKey -Path $p | Should -BeNullOrEmpty
        (Get-PlSignatureInfo -Path $p).Status | Should -BeExactly 'NotOpened'
        $script:Verified | Should -Be 0
    }
}

Describe 'The order of a scan' {
    BeforeEach {
        $script:WasAdmin = $script:Pl.IsAdmin
        $script:Ran = New-Object System.Collections.Generic.List[string]
        Mock Get-PlOsInfo { [pscustomobject]@{ ComputerName = 'TESTPC'; EditionId = 'Professional'; Build = 26100; Ubr = 1; PSEdition = 'Desktop' } }
        Mock Get-PlOtherUserSids { @() }
        Mock Start-PlDismPrefetch { return }
        Mock Start-PlScanAhead { return }
        Mock Get-PlInventory { $script:Ran.Add('Inventory'); New-PlInvItem -Kind 'Service' -Name 'x' }
        Mock Invoke-PlCheck { $script:Ran.Add([string]$Check.id); if ($null -ne $Inventory) { $script:Ran.Add('fed') }; New-PlResult -Check $Check }
        $script:All = @((Get-PlCatalog).checks)
        $script:Pre = @($script:All | Where-Object { [string](Get-PlField $_ 'stage' '') -ne 'Post' } | ForEach-Object { [string]$_.id })
        $script:Post = @($script:All | Where-Object { [string](Get-PlField $_ 'stage' '') -eq 'Post' } | ForEach-Object { [string]$_.id })
        $script:Wait = @($script:All | Where-Object { @($_.targets | Where-Object { $_.kind -eq 'Feature' }).Count -gt 0 -or [string](Get-PlField $_.applies 'requiresFn' '') -eq 'Test-PlRecallInstalled' -or $_.id -eq 'UPD-RECENT' } | ForEach-Object { [string]$_.id })
    }
    AfterEach { $script:Pl.IsAdmin = $script:WasAdmin; $script:Pl.Sync = $null }
    It 'reads the checks that wait for dism.exe or the updates after the inventory, each once, with the results in the order of the catalog' {
        $script:Pl.IsAdmin = $true
        $script:Wait.Count | Should -BeGreaterThan 8
        @($script:Wait | Where-Object { $script:Pre -notcontains $_ }).Count | Should -Be 0
        $scan = Invoke-PlScan
        (@($scan.Results) | ForEach-Object { $_.Id }) -join ',' | Should -BeExactly (($script:Pre + $script:Post) -join ',')
        $want = @($script:Pre | Where-Object { $script:Wait -notcontains $_ }) + 'Inventory' + $script:Wait + @($script:Post | ForEach-Object { $_; 'fed' })
        $script:Ran -join ',' | Should -BeExactly ($want -join ',')
    }
    It 'waits only for the updates without elevation, when no list is read' {
        $script:Pl.IsAdmin = $false
        $scan = Invoke-PlScan
        $script:Ran -join ',' | Should -BeExactly ((@($script:Pre | Where-Object { $_ -ne 'UPD-RECENT' }) + 'Inventory' + 'UPD-RECENT' + @($script:Post | ForEach-Object { $_; 'fed' })) -join ',')
        @($scan.Results).Count | Should -Be $script:All.Count
    }
    It 'reads no inventory when none is wanted, and gives the results of a few checks alone' {
        $script:Pl.IsAdmin = $true
        $scan = Invoke-PlScan -CheckIds @('NET-SMB1FEAT', 'CRED-LSAPPL', 'EXEC-WMIC')
        $script:Ran -notcontains 'Inventory' | Should -BeTrue
        @($scan.Results).Count | Should -Be 3
        $script:Ran[0] | Should -BeExactly 'CRED-LSAPPL'
        @((Invoke-PlScan -NoChecks -Collectors @('Services')).Results).Count | Should -Be 0
        $script:Ran.Clear()
        @((Invoke-PlScan -SkipInventory).Results).Count | Should -Be $script:All.Count
        $script:Ran -notcontains 'Inventory' | Should -BeTrue
        $script:Ran -notcontains 'fed' | Should -BeTrue
    }
    It 'counts what ran when the window stops it before the checks that wait' {
        $script:Pl.IsAdmin = $true
        $script:Pl.Sync = [hashtable]::Synchronized(@{ Cancel = $false; Queue = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue)) })
        Mock Get-PlInventory { $script:Pl.Sync.Cancel = $true; @() }
        Mock Write-PlLog { $script:Said = $Message } -ParameterFilter { $Message -like 'Scan stopped*' }
        Invoke-PlScan | Should -BeNullOrEmpty
        $script:Said | Should -BeLike ('Scan stopped in the window after {0} of {1} checks;*' -f ($script:Pre.Count - $script:Wait.Count), $script:All.Count)
    }
}

Describe 'What a scan starts before it needs it' {
    BeforeEach {
        $script:WasAdmin = $script:Pl.IsAdmin
        $script:Started = New-Object System.Collections.Generic.List[string]
        $script:Code = 0
        Mock Get-PlSystemTool { 'C:\Windows\System32\' + $Name }
        Mock Start-PlNative { $script:Started.Add(($FilePath + ' ' + ($Arguments -join ' '))); [pscustomobject]@{ Process = $null; Line = ($Arguments -join ' ') } }
        Mock Wait-PlNative { [pscustomobject]@{ ExitCode = $script:Code; Output = @('answer to ' + $Run.Line) } }
        Mock Write-PlLog { return }
        $script:Pl.Cache['Ahead'] = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    }
    AfterEach {
        $script:Pl.IsAdmin = $script:WasAdmin
        foreach ($k in @('Ahead', 'AheadSig', 'AheadHotFix')) { [void]$script:Pl.Cache.Remove($k) }
    }
    It 'gives the answer of a started tool to the first call with the same arguments, and only to that' {
        Start-PlAhead -FilePath 'C:\t.exe' -Arguments @('a', 'b')
        Start-PlAhead -FilePath 'C:\t.exe' -Arguments @('a', 'b')
        $script:Started.Count | Should -Be 1
        (Invoke-PlNative -FilePath 'C:\t.exe' -Arguments @('a b')).Output | Should -BeExactly 'answer to a b'
        $script:Started.Count | Should -Be 2 -Because 'one argument with a blank is not two arguments'
        (Invoke-PlNative -FilePath 'C:\t.exe' -Arguments @('a', 'b')).Output | Should -BeExactly 'answer to a b'
        $script:Started.Count | Should -Be 2
        $null = Invoke-PlNative -FilePath 'C:\t.exe' -Arguments @('a', 'b')
        $script:Started.Count | Should -Be 3
    }
    It 'runs a tool again that failed when it was started ahead, and one that could not be started' {
        Start-PlAhead -FilePath 'C:\t.exe' -Arguments @('a')
        $script:Code = 5
        (Invoke-PlNative -FilePath 'C:\t.exe' -Arguments @('a')).ExitCode | Should -Be 5
        $script:Started.Count | Should -Be 2
        Mock Start-PlNative { throw 'Tool not found' } -ParameterFilter { $FilePath -eq 'C:\gone.exe' }
        { Start-PlAhead -FilePath 'C:\gone.exe' -Arguments @('a') } | Should -Not -Throw
        { Invoke-PlNative -FilePath 'C:\gone.exe' -Arguments @('a') } | Should -Throw 'Tool not found'
    }
    It 'starts nothing outside a scan' {
        $script:Pl.Cache.Remove('Ahead')
        Start-PlAhead -FilePath 'C:\t.exe' -Arguments @('a')
        $script:Started.Count | Should -Be 0
    }
    It 'starts the very commands that the steps of the scan ask for later, elevated <Admin>' -ForEach @(@{ Admin = $true; Tools = 3 }, @{ Admin = $false; Tools = 2 }) {
        $script:Pl.IsAdmin = $Admin
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*CiTool.exe' }
        Mock Start-PlHotFixAhead { $script:Started.Add('updates') }
        Mock Start-PlSignatureAhead { $script:Started.Add('files of ' + ($Areas -join ' ')) }
        Start-PlScanAhead -Checks @((Get-PlCatalog).checks) -Areas @($script:PlInvFeeds.Keys)
        @($script:Started | Where-Object { $_ -eq 'updates' }).Count | Should -Be 1
        @($script:Started | Where-Object { $_ -eq ('files of ' + (@($script:PlInvFeeds.Keys) -join ' ')) }).Count | Should -Be 1
        $script:Started.Count | Should -Be ($Tools + 2)
        $script:Started.Clear()
        try { $null = @(Read-PlAppxPackages) } catch { $null = $_ }
        try { $null = Test-PlAppControl -Check $null -Inventory $null } catch { $null = $_ }
        if ($Admin) {
            foreach ($c in @((Get-PlCatalog).checks)) { foreach ($t in @($c.targets | Where-Object { $_.kind -eq 'Appx' })) { $null = Get-PlAppxState -Name $t.name } }
        }
        $script:Started -join '; ' | Should -BeNullOrEmpty
        $script:Pl.Cache['Ahead'].Count | Should -Be 0
        Clear-PlCache -Kind Appx
    }
    It 'starts nothing for checks and parts that do not need it' {
        $script:Pl.IsAdmin = $true
        Mock Start-PlHotFixAhead { $script:Started.Add('updates') }
        Start-PlScanAhead -Checks @((Get-PlCatalog).checks | Where-Object { $_.id -eq 'CRED-LSAPPL' }) -Areas @('Policies')
        $script:Started.Count | Should -Be 0
        $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeFalse
    }
    It 'reads the updates from the second runspace, and once more when that failed, with a limit on the time' {
        $script:Again = '[pscustomobject]@{ HotFixID = ''KB1''; InstalledOn = [datetime]''2026-01-01''; Description = ''Update'' }'
        Mock Start-PlHotFixAhead { $again = [powershell]::Create(); [void]$again.AddScript($script:Again); $script:Pl.Cache['AheadHotFix'] = @{ PS = $again; Handle = $again.BeginInvoke() } }
        $ps = [powershell]::Create(); [void]$ps.AddScript('[pscustomobject]@{ HotFixID = ''KB2''; InstalledOn = [datetime]''2026-02-02''; Description = ''Security Update'' }')
        $script:Pl.Cache['AheadHotFix'] = @{ PS = $ps; Handle = $ps.BeginInvoke() }
        (Get-PlHotFixes).HotFixID | Should -BeExactly 'KB2'
        (Get-PlHotFixes).HotFixID | Should -BeExactly 'KB1' -Because 'a read ahead is handed over once'
        $ps = [powershell]::Create(); [void]$ps.AddScript('throw ''no WMI''')
        $script:Pl.Cache['AheadHotFix'] = @{ PS = $ps; Handle = $ps.BeginInvoke() }
        (Get-PlHotFixes).HotFixID | Should -BeExactly 'KB1'
        Should -Invoke Write-PlLog -Times 1 -Exactly -ParameterFilter { $Message -like '*could not be read: no WMI' }
        $script:Again = 'throw ''no WMI'''
        { Get-PlHotFixes } | Should -Throw '*could not be read: no WMI*'
        # One that never answers: given up after the limit, and not started a second time.
        $script:Again = 'Start-Sleep -Seconds 60'
        $was = $script:PlCimTimeoutSec
        try {
            $script:PlCimTimeoutSec = 1
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            { Get-PlHotFixes } | Should -Throw '*within 1 seconds*'
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 20
            $script:PlCimTimeoutSec = 60
            Mock Test-PlStopRequested { $true }
            { Get-PlHotFixes } | Should -Throw '*the scan was stopped*'
        }
        finally { $script:PlCimTimeoutSec = $was }
    }
    It 'verifies the files of each part beside the scan, names each by the key the inventory uses, and opens none on another computer' {
        # The worker runs alone here, with functions in place of the cmdlets that only Windows has.
        $script:Rows = @{
            Win32_Process      = @('C:\p.exe', $null, 'C:\gone.exe')
            Win32_SystemDriver = @('C:\Windows\system32\drivers\d.sys', '\SystemRoot\System32\drivers\r.sys', 'system32\drivers\s.sys', '\??\C:\q.sys', '\\server\share\n.sys', '\??\UNC\server\share\u.sys', '//server/share/v.sys', 'C:\p.exe')
            Win32_Service      = @('"C:\a b\own.exe" -run', 'C:\plain.exe -k x', 'C:\Windows\System32\other.dll')
        }
        function Get-CimInstance {
            param($ClassName, $OperationTimeoutSec)
            foreach ($r in $script:Rows[$ClassName]) { [pscustomobject]@{ ExecutablePath = $r; PathName = $r; Name = 'N' } }
        }
        $text = $script:PlSigAheadWorker
        $text = $text.Replace("New-Object System.IO.FileInfo(`$p)", "Get-TestFile `$p").Replace('[Microsoft.Win32.RegistryKey]::OpenBaseKey(''LocalMachine'', ''Registry64'')', '$null')
        $text.Contains('Get-TestFile') | Should -BeTrue
        $script:Opened = New-Object System.Collections.Generic.List[string]
        function Get-TestFile {
            param($p)
            $script:Opened.Add($p)
            return [pscustomobject]@{ Exists = ($p -notlike '*gone*'); Length = 7; LastWriteTimeUtc = [datetime]::new(99) }
        }
        $root = $env:SystemRoot
        try {
            $env:SystemRoot = 'C:\Windows'
            $seen = [hashtable]::Synchronized(@{})
            $got = @(foreach ($a in @('Processes', 'Services', 'Drivers')) { & ([scriptblock]::Create($text)) -Area $a -Seen $seen -Verify 'param($Paths) ''info of '' + $Paths[0]' -TimeoutSec 5 })
        }
        finally { $env:SystemRoot = $root }
        ($got | ForEach-Object { $_.Key }) -join ' ' | Should -BeExactly 'c:\p.exe|7|99 c:\a b\own.exe|7|99 c:\plain.exe|7|99 c:\windows\system32\other.dll|7|99 c:\windows\system32\drivers\d.sys|7|99 c:\windows\system32\drivers\r.sys|7|99 c:\windows\system32\drivers\s.sys|7|99 c:\q.sys|7|99'
        $got[0].Info | Should -BeExactly 'info of C:\p.exe'
        @($script:Opened | Where-Object { $_ -match 'server' }).Count | Should -Be 0
    }
    It 'takes over what was verified ahead, waits for the part that asks, and verifies a file again that changed since' {
        $worker = $script:PlSigAheadWorker; $verify = $script:PlSigWorker; $wait = $script:PlSigAheadWaitMs
        $script:Pl.SigCache.Clear()
        $file = Join-Path $TestDrive 'changed.bin'
        [System.IO.File]::WriteAllText($file, 'old')
        $key = Get-PlSigKey -Path $file
        try {
            $script:PlSigWorker = $key
            # Processes hands over a file, waits and hands over a second; Services hangs after its first, before Drivers.
            $script:PlSigAheadWorker = 'param($Area, $Seen, $Verify, $TimeoutSec)
$i = [pscustomobject]@{ Status = ''Valid''; Subject = ''CN=T''; IsOs = $false; Company = ''old''; Failed = $false }
[pscustomobject]@{ Key = ($Area + ''1''); Info = $i }
if ($Area -eq ''Processes'') { Start-Sleep -Milliseconds 700; [pscustomobject]@{ Key = $Verify; Info = $i } }
if ($Area -eq ''Services'') { Start-Sleep -Seconds 60; [pscustomobject]@{ Key = ''late''; Info = $i } }'
            Start-PlScanAhead -Checks @() -Areas @('Processes', 'Services', 'Drivers', 'Tasks')
            @($script:Pl.Cache['AheadSig'].Jobs.Keys) -join ',' | Should -BeExactly 'Processes,Services,Drivers'
            $script:Pl.Cache['AheadSig'].Pool.GetMaxRunspaces() | Should -Be 1 -Because 'three took the time of the first checks on two processors'
            $script:Pl.SigCache.Count | Should -Be 0
            Invoke-PlSignaturePrefetch -Area 'Processes' -Paths @()
            $script:Pl.SigCache.ContainsKey('Processes1') | Should -BeTrue
            $script:Pl.SigCache[$key].Company | Should -BeExactly 'old'
            $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeTrue -Because 'the services are still verified'
            [System.IO.File]::WriteAllText($file, 'newer')
            $script:Pl.SigCache.ContainsKey((Get-PlSigKey -Path $file)) | Should -BeFalse
            $script:PlSigAheadWaitMs = 600
            (Measure-Command { Invoke-PlSignaturePrefetch -Area 'Services' -Paths @() }).TotalSeconds | Should -BeLessThan 5 -Because 'a file that hangs is not waited for'
            $script:Pl.SigCache.ContainsKey('Services1') | Should -BeTrue
            $script:Pl.SigCache.ContainsKey('late') | Should -BeFalse
            $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeFalse -Because 'the drivers wait behind the same file, and are not waited for again'
            $script:PlSigAheadWaitMs = 30000
            (Measure-Command { Invoke-PlSignaturePrefetch -Area 'Drivers' -Paths @() }).TotalSeconds | Should -BeLessThan 5
            $script:Pl.SigCache.ContainsKey('Drivers1') | Should -BeFalse
            (Measure-Command { Stop-PlScanAhead }).TotalSeconds | Should -BeLessThan 5
            $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeFalse
            foreach ($i in 1..201) { $script:Pl.SigCache["k$i"] = [pscustomobject]@{ Status = 'Valid' } }
            Start-PlScanAhead -Checks @() -Areas @('Drivers')
            $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeFalse -Because 'a second scan knows the files'
        }
        finally { $script:PlSigAheadWorker = $worker; $script:PlSigWorker = $verify; $script:PlSigAheadWaitMs = $wait; $script:Pl.SigCache.Clear() }
    }
    It 'waits no longer when the window asks to stop, and scans on without helpers when they cannot start' {
        $worker = $script:PlSigAheadWorker
        try {
            $script:PlSigAheadWorker = 'param($Area, $Seen, $Verify, $TimeoutSec) Start-Sleep 60'
            Start-PlSignatureAhead -Areas @('Services')
            $script:Pl.Sync = @{ Cancel = $true }
            (Measure-Command { Receive-PlSignatureAhead -Area 'Services' }).TotalSeconds | Should -BeLessThan 3
            Stop-PlSignatureAhead
            $script:Pl.Sync = $null
            $script:PlSigAheadWorker = 'param($Area, $Seen, $Verify, $TimeoutSec) $null'
            Start-PlSignatureAhead -Areas @('Services')
            Receive-PlSignatureAhead -Area 'Services'
            $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeFalse -Because 'the threads are freed as soon as the last has ended'
            Mock New-Object { throw 'no memory' } -ParameterFilter { $TypeName -like '*PSDataCollection*' }
            { Start-PlSignatureAhead -Areas @('Services') } | Should -Not -Throw
            $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeFalse
        }
        finally { $script:PlSigAheadWorker = $worker; $script:Pl.Sync = $null }
    }
    It 'ends what nobody asked for: the tool, the read and the verification' {
        $exe = (Get-Process -Id $PID).Path
        $psi = New-Object System.Diagnostics.ProcessStartInfo($exe, '-NoProfile -Command Start-Sleep 60')
        $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $id = $p.Id
        $script:Pl.Cache['Ahead']['x'] = [pscustomobject]@{ Process = $p }
        $ps = [powershell]::Create(); [void]$ps.AddScript('Start-Sleep 60')
        $script:Pl.Cache['AheadHotFix'] = @{ PS = $ps; Handle = $ps.BeginInvoke() }
        $worker = $script:PlSigAheadWorker
        try {
            $script:PlSigAheadWorker = 'param($Area, $Seen, $Verify, $TimeoutSec) Start-Sleep 60'
            Start-PlSignatureAhead -Areas @('Services')
            $script:Pl.Cache['AheadSig'] | Should -Not -BeNullOrEmpty
            (Measure-Command { Stop-PlScanAhead }).TotalSeconds | Should -BeLessThan 5
        }
        finally { $script:PlSigAheadWorker = $worker }
        foreach ($k in @('Ahead', 'AheadSig', 'AheadHotFix')) { $script:Pl.Cache.ContainsKey($k) | Should -BeFalse }
        $end = [datetime]::UtcNow.AddSeconds(10)
        while ([datetime]::UtcNow -lt $end -and @(Get-Process -Id $id -ErrorAction SilentlyContinue | Where-Object { -not $_.HasExited }).Count) { Start-Sleep -Milliseconds 100 }
        @(Get-Process -Id $id -ErrorAction SilentlyContinue | Where-Object { -not $_.HasExited }).Count | Should -Be 0
        { Stop-PlScanAhead } | Should -Not -Throw
    }
    It 'does not report the tools it started itself, and reports everything else under them' {
        $t = [datetime]'2026-12-01 10:00:00'
        $tool = { param($Id) [pscustomobject]@{ Process = [pscustomobject]@{ Id = $Id; StartTime = $t } } }
        $script:Pl.Cache['DismRun:Features'] = & $tool 200
        $script:Pl.Cache['Ahead']['x'] = & $tool 300
        $script:Pl.Cache['Ahead']['y'] = [pscustomobject]@{ Process = $null }
        $row = { param($Id, $Up, $Name, $Path, $Sec) [pscustomobject]@{ ProcessId = $Id; ParentProcessId = $Up; Name = $Name; ExecutablePath = $Path; CommandLine = $Name; CreationDate = $t.AddSeconds($Sec) } }
        $temp = 'C:\Users\bob\AppData\Local\Temp\0E6A\'
        $rows = @(
            (& $row 200 100 'Dism.exe' 'C:\Windows\System32\Dism.exe' 0)
            (& $row 201 200 'DismHost.exe' ($temp + 'DismHost.exe') 1)
            (& $row 202 200 'conhost.exe' 'C:\Windows\System32\conhost.exe' 1)
            (& $row 300 100 'powershell.exe' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' 0)
            (& $row 401 200 'DismHost.exe' ($temp + 'fake\DismHost.exe') 1)
            (& $row 402 200 'other.exe' ($temp + 'other.exe') 1)
            (& $row 403 200 'DismHost.exe' ($temp + 'DismHost.exe') -5)
            (& $row 404 999 'DismHost.exe' ($temp + 'DismHost.exe') 1)
            (& $row 405 200 'DismHost.exe' $null 1)
            (& $row 406 100 'Dism.exe' 'C:\Windows\System32\Dism.exe' 0)
        )
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = $(if ($Path -like '*fake*') { 'Unsigned' } else { 'Windows' }) } }
        (@((Get-PlOwnToolIds -Procs $rows).Keys) | Sort-Object) -join ',' | Should -BeExactly '200,201,202,300'
        foreach ($k in @('DismRun:Features', 'Ahead')) { $script:Pl.Cache.Remove($k) }
        (Get-PlOwnToolIds -Procs $rows).Count | Should -Be 0 -Because 'a tool whose answer was taken has ended'
    }
    It 'leaves them out of the list of processes' {
        Mock Get-CimInstance { @([pscustomobject]@{ ProcessId = 200; ParentProcessId = 100; Name = 'a.exe' }, [pscustomobject]@{ ProcessId = 201; ParentProcessId = 100; Name = 'b.exe' }) } -ParameterFilter { $ClassName -eq 'Win32_Process' }
        Mock Get-PlSelfProcessIds { @(100) }
        Mock Get-PlOwnToolIds { @{ 200 = $true } }
        $script:Pl.IsAdmin = $false
        @(Get-PlInvProcesses | ForEach-Object { $_.Name }) -join ',' | Should -BeExactly 'b.exe'
        [void]$script:Pl.Cache.Remove('ProcByPid')
    }
    It 'asks for the parts the scan reads, ends the rest however the scan ends, and scans on when the start fails' {
        Mock Get-PlOsInfo { [pscustomobject]@{ ComputerName = 'TESTPC'; EditionId = 'Professional'; Build = 26100; Ubr = 1; PSEdition = 'Desktop' } }
        Mock Get-PlOtherUserSids { @() }
        Mock Start-PlDismPrefetch { return }
        Mock Get-PlInventory { @() }
        Mock Invoke-PlCheck { New-PlResult -Check $Check }
        Mock Start-PlScanAhead { $script:Areas = @($Areas) -join ',' }
        Mock Stop-PlScanAhead { $script:Ended++ }
        $script:Ended = 0
        $null = Invoke-PlScan
        $script:Areas | Should -BeExactly (@($script:PlInvFeeds.Keys) -join ',')
        $null = Invoke-PlScan -SkipInventory
        $script:Areas | Should -BeExactly ''
        $null = Invoke-PlScan -NoChecks -Collectors @('Services', 'Tasks')
        $script:Areas | Should -BeExactly 'Services,Tasks'
        $null = Invoke-PlScan -CheckIds @('CRED-LSAPPL')
        $script:Areas | Should -BeExactly ''
        $script:Ended | Should -Be 4
        Mock Start-PlScanAhead { throw 'no memory' }
        @((Invoke-PlScan).Results).Count | Should -Be @((Get-PlCatalog).checks).Count
        Mock Get-PlInventory { throw 'broken' }
        { Invoke-PlScan } | Should -Throw 'broken'
        $script:Ended | Should -Be 6
    }
}

Describe 'A tool whose output has no end (1.33.0)' {
    BeforeAll {
        # A shell that ends at once and leaves a program behind that holds its output: for 15 seconds, or for two.
        $script:Shell = '/bin/sh'; $script:Long = @('-c', 'sleep 15 & echo now'); $script:Short = @('-c', '(sleep 2; echo late) & echo now; exit 3'); $script:Late = '^late$'
        if ($env:OS -eq 'Windows_NT') {
            $script:Shell = Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe'
            $script:Long = @('/c', 'start /b ping -n 16 127.0.0.1& echo now')
            $script:Short = @('/c', 'start /b ping -n 3 127.0.0.1& echo now& exit 3')
            $script:Late = '127\.0\.0\.1'
        }
    }
    It 'is given up after the time limit when a program the tool started keeps the output open' {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        { Invoke-PlNative -FilePath $script:Shell -Arguments $script:Long -TimeoutSec 1 } | Should -Throw '*ended with exit code 0, but a program it started kept its output open, so what it wrote could not be read within 1 s.'
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 12 -Because 'the program left behind runs for 15 seconds'
    }
    It 'is read to its end when that comes within the limit' {
        $r = Invoke-PlNative -FilePath $script:Shell -Arguments $script:Short -TimeoutSec 60
        $r.ExitCode | Should -Be 3
        @($r.Output | Where-Object { $_.Trim() -eq 'now' }).Count | Should -Be 1
        @($r.Output | Where-Object { $_ -match $script:Late }).Count | Should -BeGreaterThan 0
    }
    It 'is not what a tool that itself runs too long is stopped for' {
        $slow = @('-c', 'sleep 15'); if ($env:OS -eq 'Windows_NT') { $slow = @('/c', 'ping -n 16 127.0.0.1') }
        { Invoke-PlNative -FilePath $script:Shell -Arguments $slow -TimeoutSec 1 } | Should -Throw '*did not finish within 1 s and was stopped.'
    }
}

Describe 'The change journal is read a hundred entries at a time (1.33.0)' {
    BeforeAll {
        # Journal lines with the entries given, each a JSON text, chained as Palisade chains them.
        function script:New-TestJournal([string[]]$Entries) {
            $prev = $script:PlZeroHash
            foreach ($e in $Entries) {
                $h = Get-PlSha256Hex -Text ($prev + $e)
                '{"hash":"' + $h + '","prev":"' + $prev + '","entry":' + $e + '}'
                $prev = $h
            }
        }
        # What Test-PlJournalText answered before 1.33.0, when each entry had its own call of the parser.
        function script:Get-TestJournalAsBefore([string[]]$Lines) {
            $records = New-Object System.Collections.Generic.List[object]
            $prev = $script:PlZeroHash; $broken = $false; $firstBad = 0; $n = 0
            foreach ($raw in $Lines) {
                $n++; $line = ([string]$raw).Trim(); if (-not $line) { continue }
                $m = [regex]::Match($line, $script:PlJournalLineRe)
                if (-not $m.Success) { if (-not $broken) { $broken = $true; $firstBad = $n }; continue }
                $h = $m.Groups[1].Value; $p = $m.Groups[2].Value; $ej = $m.Groups[3].Value
                if (-not (($p -eq $prev) -and ((Get-PlSha256Hex -Text ($p + $ej)) -eq $h)) -and -not $broken) { $broken = $true; $firstBad = $n }
                $prev = $h
                try { $e = ConvertFrom-PlJson -Json $ej } catch { if (-not $broken) { $broken = $true; $firstBad = $n }; continue }
                $records.Add([pscustomobject]@{ Line = $n; Trusted = ((-not $broken) -and -not [bool][string](Get-PlField $e 'untrustedSource' '')); Entry = $e; Hash = $h })
            }
            return [pscustomobject]@{ Records = $records.ToArray(); ChainOk = (-not $broken); FirstBadLine = $firstBad; Count = $records.Count }
        }
        # Everything a value is: its type too, or a number and the text of it would look the same.
        function script:Get-TestShape($Value) {
            if ($null -eq $Value) { return 'null' }
            if ($Value -is [System.Management.Automation.PSCustomObject]) { return ('{' + (@(foreach ($p in $Value.PSObject.Properties) { $p.Name + '=' + (Get-TestShape $p.Value) }) -join ';') + '}') }
            if ($Value -is [array]) { return ('[' + (@(foreach ($x in $Value) { Get-TestShape $x }) -join ';') + ']') }
            if ($Value -is [datetime]) { return ('datetime:' + $Value.Ticks + $Value.Kind) }
            if ($Value -is [double]) { return ('Double:' + $Value.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)) }
            return ($Value.GetType().Name + ':' + [System.Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture))
        }
        function script:Get-TestJournalShape($Read) {
            return ('{0} {1} {2}' -f $Read.ChainOk, $Read.FirstBadLine, $Read.Count) + "`n" + (@(foreach ($r in $Read.Records) { '{0} {1} {2} {3}' -f $r.Line, $r.Trusted, $r.Hash, (Get-TestShape $r.Entry) }) -join "`n")
        }
        $deep = { param($n) ('{"a":' * $n) + '1' + ('}' * $n) }
        # Entries that come out of a parser in more than one way, and entries that are not one object.
        $script:Odd = @(
            '{"time":"2026-12-23T10:11:12.1234567Z","d":"2026-12-23","s":"\/Date(1700000000000)\/"}'
            '{"n":[9007199254740993,9223372036854775807,-2147483649,2147483648,2147483647,0.1,1e3,-0.0,1.10]}'
            '{"t":"tab\t nl\n q\" b\\ u\u00e9 \u0061 </script> \ud83d\ude00","e":"","x":null,"y":true,"z":false}'
            '{"one":[1],"none":[],"nest":[[1],[[]],{}],"o":{}}'
            '{}'
            (& $deep 60), (& $deep 64), (& $deep 70)
            '{"untrustedSource":"x","a":1}', '{"UntrustedSource":"x"}', '{"untrustedSource":""}'
            '{"a":1,"A":2}'
            '{"a":1} '
            '[1]', '[{"a":1}]', '[]', '"text"', 'null', '7', 'true'
            '{"a":1},{"b":2}', '{"a":1},', ',{"a":1}', '', '{"a":', '{"a":1}}', '{"a":"}', '{","b":1}', '{"a":1/*}', '{*/}', '{"a":1}/*', '*/{"b":1}', '{"a":1}//', "{'a':1}", '{a:1}'
        )
    }
    It 'gives the same records as one entry at a time, for every kind of entry, alone and between others' {
        $plain = '{"id":"i","time":"2026-01-01T00:00:00.0000000Z","before":{"Exists":false},"n":5}'
        foreach ($o in $script:Odd) {
            $lines = @(New-TestJournal @($plain, $o, $plain))
            (Get-TestJournalShape (Test-PlJournalText -Lines $lines)) | Should -BeExactly (Get-TestJournalShape (Get-TestJournalAsBefore $lines)) -Because $o
        }
        $lines = @(New-TestJournal $script:Odd)
        (Get-TestJournalShape (Test-PlJournalText -Lines $lines)) | Should -BeExactly (Get-TestJournalShape (Get-TestJournalAsBefore $lines))
        # Two that swallow each other, with one that is two: the number of entries is right again, and none may move.
        $lines = @(New-TestJournal @($plain, '{"a":"}', '{","b":1}', '{"c":1},{"d":2}', $plain))
        $r = Test-PlJournalText -Lines $lines
        (Get-TestJournalShape $r) | Should -BeExactly (Get-TestJournalShape (Get-TestJournalAsBefore $lines))
        (@($r.Records | ForEach-Object { $_.Line }) -join ',') | Should -BeExactly '1,5'
        $block = ConvertFrom-PlJournalBlock -Entries @('{"a":"}', '{","b":1}', '{"c":1},{"d":2}')
        $null -eq $block | Should -BeTrue
    }
    It 'reads every good line around a bad one, and trusts none after it' {
        $good = @(1..350 | ForEach-Object { '{"id":"' + $_ + '"}' })
        $good[149] = '{"id":'
        $lines = @(New-TestJournal $good)
        $r = Test-PlJournalText -Lines $lines
        $r.Count | Should -Be 349
        $r.ChainOk | Should -BeFalse
        $r.FirstBadLine | Should -Be 150
        (@($r.Records | ForEach-Object { [string]$_.Entry.id }) -join ',') | Should -BeExactly ((@(1..149) + @(151..350)) -join ',')
        @($r.Records | Where-Object { $_.Trusted }).Count | Should -Be 149
        # One changed character, in the text of an entry that is still good JSON.
        $lines = @(New-TestJournal @(1..350 | ForEach-Object { '{"id":"' + $_ + '"}' }))
        $lines[199] = $lines[199].Replace('{"id":"200"}', '{"id":"201"}')
        $r = Test-PlJournalText -Lines $lines
        $r.Count | Should -Be 350
        $r.FirstBadLine | Should -Be 200
        # Empty lines and line ends count as lines, and what is not a journal line breaks the chain where it is.
        $l = @(New-TestJournal @('{"a":1}', '{"a":2}'))
        $r = Test-PlJournalText -Lines @('', ($l[0] + "`r"), '  ', ('  ' + $l[1]), 'noise')
        (@($r.Records | ForEach-Object { '{0}:{1}' -f $_.Line, $_.Trusted }) -join ',') | Should -BeExactly '2:True,4:True'
        $r.FirstBadLine | Should -Be 5
        (Test-PlJournalText -Lines @()).ChainOk | Should -BeTrue
        (Test-PlJournalText -Lines @('')).Count | Should -Be 0
    }
    It 'calls the parser once for a hundred entries' {
        $script:RealParse = ${function:ConvertFrom-PlJson}
        Mock ConvertFrom-PlJson { & $script:RealParse -Json $Json }
        $r = Test-PlJournalText -Lines @(New-TestJournal @(1..250 | ForEach-Object { '{"id":"' + $_ + '","time":"2026-01-01T00:00:00Z"}' }))
        $r.Count | Should -Be 250
        $r.ChainOk | Should -BeTrue
        [string]$r.Records[249].Entry.id | Should -BeExactly '250'
        Should -Invoke ConvertFrom-PlJson -Times 3 -Exactly
    }
}

Describe 'The Windows modules in PowerShell 7' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
    BeforeEach {
        $script:Before = $env:PSModulePath
        $script:Names = $script:PlNativeModules
        $script:PlNativeModules = @('PlOne', 'PlTwo')
        $script:Notes = $script:Pl.StartupNotes.Count
        $script:Log = $script:Pl.LogPath
        $script:Pl.LogPath = $null
        $script:Listed = @()
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive 'mods/PlOne')
        $env:PSModulePath = @('', (Join-Path $TestDrive 'none'), (Join-Path $TestDrive 'mods')) -join [System.IO.Path]::PathSeparator
        Mock Import-Module { $null }
        Mock Get-Module { if ($ListAvailable -and $script:Listed -contains $Name) { [pscustomobject]@{ Name = $Name } } }
    }
    AfterEach {
        $env:PSModulePath = $script:Before
        $script:PlNativeModules = $script:Names
        $script:Pl.LogPath = $script:Log
        while ($script:Pl.StartupNotes.Count -gt $script:Notes) { $script:Pl.StartupNotes.RemoveAt($script:Pl.StartupNotes.Count - 1) }
    }
    It 'are loaded where their folder is, without listing the module' {
        Import-PlNativeModule
        Should -Invoke Import-Module -Times 1 -Exactly
        Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'PlOne' -and $SkipEditionCheck }
        Should -Invoke Get-Module -Times 0 -Exactly -ParameterFilter { $ListAvailable -and $Name -eq 'PlOne' }
    }
    It 'are listed as before when the folder is not found' {
        $script:Listed = @('PlTwo')
        Import-PlNativeModule
        Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'PlTwo' -and $SkipEditionCheck }
    }
    It 'give a note when one refuses to load, and none for a folder without a module' {
        Mock Import-Module { throw 'refused' }
        Import-PlNativeModule
        $script:Pl.StartupNotes.Count | Should -Be $script:Notes
        $script:Listed = @('PlOne')
        Import-PlNativeModule
        $script:Pl.StartupNotes.Count | Should -Be ($script:Notes + 1)
        $script:Pl.StartupNotes[$script:Notes] | Should -BeLike 'The PlOne module did not load in this PowerShell (refused)*'
    }
}

Describe 'What Windows says of the updates' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    It 'is the same from a second runspace' {
        $want = @(Get-HotFix | ForEach-Object { '{0} {1:yyyy-MM-dd} {2}' -f $_.HotFixID, $_.InstalledOn, $_.Description } | Sort-Object)
        Start-PlHotFixAhead
        $script:Pl.Cache.ContainsKey('AheadHotFix') | Should -BeTrue
        Mock Get-CimInstance { throw 'not called' }
        $got = @(Get-PlHotFixes | ForEach-Object { '{0} {1:yyyy-MM-dd} {2}' -f $_.HotFixID, $_.InstalledOn, $_.Description } | Sort-Object)
        $got -join '|' | Should -BeExactly ($want -join '|')
    }
}

Describe 'The files verified ahead' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    It 'are most of those that processes, services and drivers run, and have the answers of a single look' {
        $script:Pl.SigCache.Clear()
        # A PC under load (the other suites beside this one) can need more than the 5 seconds for one large file, after which the
        # thread is given up. That is right in a scan, and not what is asked here (1.35.0).
        $wait = $script:PlSigAheadWaitMs
        try {
            $script:PlSigAheadWaitMs = 60000
            Start-PlSignatureAhead -Areas @('Processes', 'Services', 'Drivers')
            foreach ($a in @('Processes', 'Services', 'Drivers')) { Receive-PlSignatureAhead -Area $a }
        }
        finally { $script:PlSigAheadWaitMs = $wait }
        $script:Pl.Cache.ContainsKey('AheadSig') | Should -BeFalse -Because 'all three have ended'
        $script:Pl.SigCache.Count | Should -BeGreaterThan 150
        $sys = @(Get-CimInstance -ClassName Win32_SystemDriver | ForEach-Object { Get-PlExecutablePath -Command ([string]$_.PathName) } | Where-Object { $_ -and (Get-PlSigKey -Path $_) } | Select-Object -Unique)
        $known = @($sys | Where-Object { $script:Pl.SigCache.ContainsKey((Get-PlSigKey -Path $_)) })
        ($known.Count / $sys.Count) | Should -BeGreaterThan 0.95
        # A standard user is not told the program of another account's process, but of this one.
        $me = [string](Get-Process -Id $PID).Path
        $script:Pl.SigCache.ContainsKey((Get-PlSigKey -Path $me)) | Should -BeTrue
        foreach ($p in @($known | Select-Object -First 5) + @($me)) {
            $k = Get-PlSigKey -Path $p
            $ahead = $script:Pl.SigCache[$k] | ConvertTo-Json
            $script:Pl.SigCache.Remove($k)
            Get-PlSignatureInfo -Path $p | ConvertTo-Json | Should -BeExactly $ahead
        }
    }
}

Describe 'The event logs' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    It 'says of a log without a file what asking the service says' {
        $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
        $rows = @(Get-PlEventLogTable)
        $rows.Count | Should -Be @($session.GetLogNames()).Count
        $bad = New-Object System.Collections.Generic.List[string]
        # A log that is written to meanwhile differs in its numbers, not in whether it has any.
        foreach ($r in @($rows | Where-Object { $null -eq $_.Records -and $null -eq $_.FileBytes } | Select-Object -First 400)) {
            $i = $null
            try { $i = $session.GetLogInformation($r.Name, [System.Diagnostics.Eventing.Reader.PathType]::LogName) } catch { continue }
            if ($null -ne $i.RecordCount -or $null -ne $i.FileSize) { $bad.Add($r.Name) }
        }
        @($bad) -join ', ' | Should -BeNullOrEmpty
        @($rows | Where-Object { $_.Name -eq 'System' })[0].Records | Should -BeGreaterThan 0
    }
}
