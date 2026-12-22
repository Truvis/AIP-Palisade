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
    foreach ($c in @('Get-AuthenticodeSignature', 'Get-WindowsOptionalFeature', 'Get-WindowsCapability', 'Get-CimInstance')) {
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
            $t = [regex]::Replace($t.Replace('://', '&#58;//'), '(?i)\b(www)\.', '$1&#46;')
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
        Mock Get-PlInventory { $script:Ran.Add('Inventory'); New-PlInvItem -Kind 'Service' -Name 'x' }
        Mock Invoke-PlCheck { $script:Ran.Add([string]$Check.id); if ($null -ne $Inventory) { $script:Ran.Add('fed') }; New-PlResult -Check $Check }
        $script:All = @((Get-PlCatalog).checks)
        $script:Pre = @($script:All | Where-Object { [string](Get-PlField $_ 'stage' '') -ne 'Post' } | ForEach-Object { [string]$_.id })
        $script:Post = @($script:All | Where-Object { [string](Get-PlField $_ 'stage' '') -eq 'Post' } | ForEach-Object { [string]$_.id })
        $script:Wait = @($script:All | Where-Object { @($_.targets | Where-Object { $_.kind -eq 'Feature' }).Count -gt 0 -or [string](Get-PlField $_.applies 'requiresFn' '') -eq 'Test-PlRecallInstalled' } | ForEach-Object { [string]$_.id })
    }
    AfterEach { $script:Pl.IsAdmin = $script:WasAdmin; $script:Pl.Sync = $null }
    It 'reads the checks that wait for dism.exe after the inventory, each once, with the results in the order of the catalog' {
        $script:Pl.IsAdmin = $true
        $script:Wait.Count | Should -BeGreaterThan 8
        @($script:Wait | Where-Object { $script:Pre -notcontains $_ }).Count | Should -Be 0
        $scan = Invoke-PlScan
        (@($scan.Results) | ForEach-Object { $_.Id }) -join ',' | Should -BeExactly (($script:Pre + $script:Post) -join ',')
        $want = @($script:Pre | Where-Object { $script:Wait -notcontains $_ }) + 'Inventory' + $script:Wait + @($script:Post | ForEach-Object { $_; 'fed' })
        $script:Ran -join ',' | Should -BeExactly ($want -join ',')
    }
    It 'keeps the order of the catalog without elevation, when no list is read' {
        $script:Pl.IsAdmin = $false
        $scan = Invoke-PlScan
        $script:Ran -join ',' | Should -BeExactly (($script:Pre + 'Inventory' + @($script:Post | ForEach-Object { $_; 'fed' })) -join ',')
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
