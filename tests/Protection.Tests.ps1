#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Pester 5 tests for what keeps an elevated Palisade from being used against its PC (1.32.0): the module path, the
    data folder, change files that hide what comes after them, and the installer. Build first (python3
    tools/build.py), then:
        Invoke-Pester -Path ./tests/Protection.Tests.ps1 -Output Detailed
    Runs anywhere PowerShell runs. Works in $TestDrive only and changes no setting.
#>

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
}

Describe 'Modules come from Windows and PowerShell only (1.32.0)' {
    BeforeAll {
        $script:Ps51 = 'C:\Windows\System32\WindowsPowerShell\v1.0'
        $script:Read = { param($path, $shell) Get-PlProtectedModulePath -Path $path -ShellHome $shell -ProgramFiles 'C:\Program Files' -SystemFolder 'C:\WINDOWS\system32' }
    }
    It 'leaves out the Documents of the user, which come first by default' {
        & $script:Read 'C:\Users\u\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules' $script:Ps51 |
            Should -BeExactly 'C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
    }
    It 'leaves out <Path>' -ForEach @(
        @{ Path = 'C:\Windows\Temp\m' }, @{ Path = 'C:\Windows\System32\spool\drivers\color' }, @{ Path = 'D:\Modules' }, @{ Path = '\\server\share\Modules' }
        @{ Path = 'C:\Program Files\Vendor\Modules' }, @{ Path = 'C:\Program Files\WindowsPowerShell\Modules\..\..\..\Users\u\m' }, @{ Path = '.\Modules' }
        @{ Path = '%USERPROFILE%\Modules' }
    ) {
        & $script:Read ($Path + ';C:\Windows\System32\WindowsPowerShell\v1.0\Modules') $script:Ps51 | Should -BeExactly 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
    }
    It 'keeps the folders of PowerShell 7, wherever it is installed, and the one of Windows PowerShell' {
        & $script:Read 'C:\Users\u\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;c:\program files\powershell\7\Modules;C:\Program Files\WindowsPowerShell\Modules' 'C:\Program Files\PowerShell\7' |
            Should -BeExactly 'C:\Program Files\PowerShell\Modules;c:\program files\powershell\7\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\WINDOWS\system32\WindowsPowerShell\v1.0\Modules'
    }
    It 'gives a path that works when there is none, and names each folder once' {
        & $script:Read '' $script:Ps51 | Should -BeExactly 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
        & $script:Read 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\;c:\windows\system32\windowspowershell\v1.0\modules; ;' ($script:Ps51 + '\') |
            Should -BeExactly 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
    }
    It 'is made without a cmdlet, which would be looked up through the path it replaces' {
        $body = (Get-Command Get-PlProtectedModulePath).ScriptBlock.Ast
        @($body.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)).Count | Should -Be 0
    }
    It 'leaves the module path of a session that loads only the engine alone' {
        $was = $env:PSModulePath
        try {
            $env:PSModulePath = 'C:\Users\u\Documents\Mine\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
            $null = & { . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly; $env:PSModulePath }
            $env:PSModulePath | Should -Match ([regex]::Escape('C:\Users\u\Documents\Mine\Modules'))
        }
        finally { $env:PSModulePath = $was }
    }
}

Describe 'The data folder holds nothing somebody else put there (1.32.0)' {
    BeforeEach {
        $script:Saved = @{}; foreach ($k in @('IsWindows', 'IsAdmin', 'DataDir', 'ReportDir', 'LogDir', 'TempDir', 'LogPath', 'JournalPath')) { $script:Saved[$k] = $script:Pl[$k] }
        $script:Root = Join-Path $TestDrive ('d' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '/Palisade')
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Root) -Force
        $script:Pl.IsWindows = $true; $script:Pl.IsAdmin = $true
        $script:SavedProgramData = $env:ProgramData
        $env:ProgramData = Split-Path -Parent $script:Root
        # A folder with this file in it is one a user made and owns.
        $script:Mark = 'owned-by-user'
        Mock Get-PlDataRoot { $script:Root }
        Mock Protect-PlDirectory { $null }
        Mock New-PlProtectedDirectory { $null = New-Item -ItemType Directory -Path $Path }
        Mock Write-PlLog { $null }
        Mock Write-Warning { $null }
        Mock Get-PlOwnerSid { if (Test-Path -LiteralPath (Join-Path $Path $script:Mark)) { 'S-1-5-21-1-2-3-1001' } else { 'S-1-5-32-544' } }
    }
    AfterEach { $env:ProgramData = $script:SavedProgramData; foreach ($k in @($script:Saved.Keys)) { $script:Pl[$k] = $script:Saved[$k] } }
    It 'creates the folder with its permissions, not before them' {
        Initialize-PlDataDir
        Should -Invoke New-PlProtectedDirectory -Times 1 -Exactly
        foreach ($sub in @('Reports', 'Logs', 'Temp')) { Join-Path $script:Root $sub | Should -Exist }
    }
    It 'moves <Name> aside when a user made it before, and leaves the rest' -ForEach @(@{ Name = 'Temp' }, @{ Name = 'Reports' }, @{ Name = 'Logs' }, @{ Name = 'Quarantine' }, @{ Name = 'Profiles' }) {
        foreach ($sub in @('Reports', 'Logs', 'Temp', 'Quarantine', 'Profiles')) { $null = New-Item -ItemType Directory -Path (Join-Path $script:Root $sub) -Force }
        Set-Content -LiteralPath (Join-Path (Join-Path $script:Root $Name) $script:Mark) -Value 'x'
        Initialize-PlDataDir
        @(Get-ChildItem -LiteralPath $script:Root -Directory | Where-Object { $_.Name -like '*.untrusted-*' }).Count | Should -Be 1
        @(Get-ChildItem -LiteralPath $script:Root -Directory -Filter ($Name + '.untrusted-*')).Count | Should -Be 1
        Join-Path (Join-Path $script:Root $Name) $script:Mark | Should -Not -Exist
    }
    It 'moves a link aside although the folder it points at has an owner it trusts, and touches nothing there' {
        $target = Join-Path $TestDrive ('t' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = New-Item -ItemType Directory -Path $target
        Set-Content -LiteralPath (Join-Path $target 'theirs.txt') -Value 'x'
        # A junction needs no rights on Windows, where a symbolic link does; elsewhere there is only the link.
        $type = 'SymbolicLink'; if ($env:OS -eq 'Windows_NT') { $type = 'Junction' }
        $null = New-Item -ItemType $type -Path $script:Root -Target $target
        Test-PlLinkedFolder -Path $script:Root | Should -BeTrue
        Test-PlLinkedFolder -Path $target | Should -BeFalse
        Initialize-PlDataDir
        Test-PlLinkedFolder -Path $script:Root | Should -BeFalse
        Join-Path $target 'theirs.txt' | Should -Exist
        @(Get-ChildItem -LiteralPath $target).Count | Should -Be 1 -Because 'no Reports, Logs or Temp may be made behind the link'
    }
    It 'stops when somebody takes the place while the folder is being made' {
        Mock New-PlProtectedDirectory { $null = New-Item -ItemType Directory -Path $Path; Set-Content -LiteralPath (Join-Path $Path $script:Mark) -Value 'x' }
        { Initialize-PlDataDir } | Should -Throw '*Another program put a folder of its own*'
        Should -Invoke Protect-PlDirectory -Times 0 -Exactly
    }
    It 'finds nothing to move in a folder it made itself, however often it starts' {
        Initialize-PlDataDir; Initialize-PlDataDir; Initialize-PlDataDir
        @(Get-ChildItem -LiteralPath (Split-Path -Parent $script:Root) -Recurse | Where-Object { $_.Name -like '*untrusted*' }).Count | Should -Be 0
        Should -Invoke New-PlProtectedDirectory -Times 1 -Exactly
        Test-PlLinkedFolder -Path (Join-Path $script:Root 'nothing-here') | Should -BeFalse
    }
    It 'is made on Windows with SYSTEM and Administrators alone, and owned by Administrators' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
        $acl = Get-PlAdminOnlyAcl
        $acl.AreAccessRulesProtected | Should -BeTrue
        @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object) -join '|' | Should -BeExactly 'S-1-5-18|S-1-5-32-544'
        [string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -BeExactly 'S-1-5-32-544'
    }
}

Describe 'Who else can use the data folder (1.33.0)' {
    BeforeAll {
        Initialize-PlState
        $script:Ann = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
        $script:Rule = { param($sid, $rights) New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), [System.Security.AccessControl.FileSystemRights]$rights, 'Allow') }
        if ($env:OS -ne 'Windows_NT') {
            # No CIM cmdlets there; a mock needs a command to stand in for.
            function script:Get-CimInstance { }
            function script:Invoke-CimMethod { param($InputObject, $MethodName, $OperationTimeoutSec) }
        }
        $script:Entries = { param($p) @(Get-PlForeignRules -Acl (Get-PlFileAccess -Path $p) | Where-Object { -not $_.Inherited } | ForEach-Object { '{0} {1}' -f $_.Sid, $_.Write }) }
    }
    BeforeEach {
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8))
        foreach ($sub in @('Reports', 'Quarantine')) { $null = New-Item -ItemType Directory -Path (Join-Path $script:Dir $sub) -Force }
        $script:Pl.DataDir = $script:Dir
        $script:File = Join-Path (Join-Path $script:Dir 'Reports') 'r.html'
        [System.IO.File]::WriteAllText($script:File, 'x')
    }
    AfterAll { $script:Pl.DataDir = $null; $script:Pl.TempDir = $null }
    It 'knows what is inside the folder and what only looks like it' {
        Test-PlInDataDir -Path $script:Dir | Should -BeTrue
        Test-PlInDataDir -Path $script:File | Should -BeTrue
        Test-PlInDataDir -Path ($script:Dir + '2') | Should -BeFalse
        Test-PlInDataDir -Path (Join-Path $script:Dir '../x.html') | Should -BeFalse
        Test-PlInDataDir -Path (Join-Path (Join-Path $script:Dir 'Reports') '../../x.html') | Should -BeFalse
        Test-PlInDataDir -Path '' | Should -BeFalse
    }
    It 'gives read access to a file of the folder only' {
        $out = Join-Path $TestDrive 'out.html'
        [System.IO.File]::WriteAllText($out, 'x')
        { Grant-PlFileRead -Path $out -Sids @($script:Ann) } | Should -Throw '*Not a file of the data folder*'
        { Grant-PlFileRead -Path (Split-Path -Parent $script:File) -Sids @($script:Ann) } | Should -Throw '*Not a file of the data folder*'
    }
    It 'lets one account read one report, which the next start takes back' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
        Grant-PlFileRead -Path $script:File -Sids @($script:Ann, 'S-1-1-0', 'S-1-5-32-545')
        & $script:Entries $script:File | Should -BeExactly ($script:Ann + ' False') -Because 'a group is never let in'
        @(& $script:Entries (Split-Path -Parent $script:File)).Count | Should -Be 0
        @(Repair-PlDataAccess -Root $script:Dir).Count | Should -Be 0 -Because 'nobody could change anything'
        @(& $script:Entries $script:File).Count | Should -Be 0
    }
    It 'takes back what "Continue" in File Explorer gave, and names who had it' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
        $q = Join-Path (Join-Path $script:Dir 'Quarantine') 'q.exe'
        [System.IO.File]::WriteAllText($q, 'x')
        foreach ($p in @($script:File, (Split-Path -Parent $script:File), $q)) {
            $acl = Get-PlFileAccess -Path $p
            $acl.AddAccessRule((& $script:Rule $script:Ann 'FullControl'))
            if ($p -eq $script:File) { $acl.AddAccessRule((& $script:Rule 'S-1-5-32-545' 'ReadAndExecute')) }
            Set-PlFileAccess -Path $p -Acl $acl
        }
        Repair-PlDataAccess -Root $script:Dir | Should -BeExactly $script:Ann
        & $script:Entries $script:File | Should -BeExactly 'S-1-5-32-545 False' -Because 'an entry of a group stays on a file, which can be a second name of a file of Windows'
        @(& $script:Entries (Split-Path -Parent $script:File)).Count | Should -Be 0
        & $script:Entries $q | Should -BeExactly ($script:Ann + ' True') -Because 'a file in Quarantine is put back with its permissions'
        @(Repair-PlDataAccess -Root $script:Dir).Count | Should -Be 0
    }
    It 'names who could change the folder itself' {
        Mock Get-PlFileAccess { throw 'not read' }
        Repair-PlDataAccess -Root $script:Dir -Before @([pscustomobject]@{ Sid = $script:Ann; Write = $true; Inherited = $false }, [pscustomobject]@{ Sid = 'S-1-5-32-545'; Write = $false; Inherited = $false }) | Should -BeExactly $script:Ann
        @($script:Pl.StartupNotes | Where-Object { $_ -like '*could not be checked: *not read*' }).Count | Should -BeGreaterThan 0
    }
    It 'gives DISM its own Temp folder when elevated, and leaves %TEMP% in a command line what it was' {
        $script:Pl.TempDir = Join-Path $script:Dir 'Reports'
        $own = $script:Pl.TempDir
        $was = $env:TEMP + '|' + $env:TMP
        $script:Pl.IsAdmin = $false
        Get-PlProtectedTemp | Should -BeExactly ''
        Invoke-PlInProtectedTemp { $env:TEMP + '|' + $env:TMP } | Should -BeExactly $was
        $script:Pl.IsAdmin = $true
        $n = 'seen by the call'
        Invoke-PlInProtectedTemp { $n + '|' + $env:TEMP + '|' + $env:TMP } | Should -BeExactly ($n + '|' + $own + '|' + $own)
        { Invoke-PlInProtectedTemp { throw 'dism failed' } } | Should -Throw 'dism failed'
        ($env:TEMP + '|' + $env:TMP) | Should -BeExactly $was
        # A tool in a process of its own gets it too, and what it writes comes back as before.
        $sh = [string](@(Get-Process -Id $PID)[0].Path)
        $r = Wait-PlNative -Run (Start-PlNative -FilePath $sh -Arguments @('-NoProfile', '-NonInteractive', '-Command', '$env:TEMP + ''|'' + $env:TMP'))
        $r.ExitCode | Should -Be 0
        $r.Output -join '' | Should -BeExactly ($own + '|' + $own)
        ($env:TEMP + '|' + $env:TMP) | Should -BeExactly $was
        $script:Pl.TempDir = Join-Path $script:Dir 'gone'
        Get-PlProtectedTemp | Should -BeExactly ''
    }
    It 'asks the desktop to open a file, and answers $false when there is none' {
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $shell = [pscustomobject]@{ }
        $shell | Add-Member -MemberType ScriptMethod -Name ShellExecute -Value { $script:Asked.Add(($args -join '|')) }
        Mock Write-PlLog { return }
        Mock Get-PlDesktopShell { $shell }
        Open-PlOnDesktop -File 'a.html' | Should -BeTrue
        Open-PlOnDesktop -File 'control.exe' -Arguments '/name X' | Should -BeTrue
        $script:Asked -join '; ' | Should -BeExactly 'a.html; control.exe|/name X'
        Mock Get-PlDesktopShell { $null }
        Open-PlOnDesktop -File 'a.html' | Should -BeFalse
        Mock Get-PlDesktopShell { throw 'no COM' }
        Open-PlOnDesktop -File 'a.html' | Should -BeFalse
        Should -Invoke Write-PlLog -Times 2 -Exactly
    }
    It 'names the person at the desktop, and never a service account' {
        Mock Get-CimInstance { [pscustomobject]@{ SessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId; Sid = $script:Ann }, [pscustomobject]@{ SessionId = 99; Sid = 'S-1-5-21-9-9-9-9' } }
        Mock Invoke-CimMethod { [pscustomobject]@{ ReturnValue = 0; Sid = $InputObject.Sid } } -RemoveParameterType 'InputObject'
        Mock Get-PlOsInfo { [pscustomobject]@{ CurrentUserSid = 'S-1-5-18' } }
        Get-PlDesktopUserSids | Should -BeExactly $script:Ann
        Mock Get-CimInstance { return }
        @(Get-PlDesktopUserSids).Count | Should -Be 0 -Because 'SYSTEM is nobody'
        Mock Get-PlOsInfo { [pscustomobject]@{ CurrentUserSid = $script:Ann } }
        Get-PlDesktopUserSids | Should -BeExactly $script:Ann
    }
}

Describe 'A change file that hides what comes after it starts unticked (1.32.0)' {
    BeforeAll {
        $script:Say = { param($t, $b, $d) Get-PlWeakeningNote -Target ([pscustomobject]$t) -Before ([pscustomobject]$b) -Desired ([pscustomobject]$d) -CheckId '' }
        # A subcategory no check of the catalog names, so nothing but the new rule can speak.
        $script:FreeAudit = [string](@(Get-PlAuditCatalog | Where-Object { $null -eq (Get-PlCatalogTargetEntry -Target ([pscustomobject]@{ kind = 'Audit'; guid = $_.Guid; sub = $_.Name })) })[0].Guid)
    }
    It 'says that an event log is switched off, and nothing when it is switched on or stays as it is' {
        $t = @{ kind = 'EventLog'; log = 'Microsoft-Windows-Sysmon/Operational'; prop = 'Enabled' }
        # Value, as Get-PlEventLogState returns it. Until 1.34.0 this test and the rule both used a field no state has.
        & $script:Say $t @{ Exists = $true; Value = $true } @{ Exists = $true; Value = $false } | Should -BeExactly 'Switches off an event log that records now.'
        & $script:Say $t @{ Exists = $true; Value = $false } @{ Exists = $true; Value = $true } | Should -BeExactly ''
        & $script:Say $t @{ Exists = $true; Value = $false } @{ Exists = $true; Value = $false } | Should -BeExactly ''
    }
    It 'says which audit events are lost from <B> to <D>' -ForEach @(
        @{ B = 3; D = 0; Text = 'Stops auditing the success and failure events of this subcategory.' }, @{ B = 3; D = 1; Text = 'Stops auditing the failure events of this subcategory.' }
        @{ B = 1; D = 2; Text = 'Stops auditing the success events of this subcategory.' }, @{ B = 0; D = 3; Text = '' }, @{ B = 1; D = 3; Text = '' }, @{ B = 2; D = 2; Text = '' }, @{ B = 0; D = 0; Text = '' }
    ) {
        & $script:Say @{ kind = 'Audit'; guid = $script:FreeAudit; sub = 'x' } @{ Exists = $true; Value = $B } @{ Exists = $true; Value = $D } | Should -BeExactly $Text
    }
    It 'takes a firewall rule that blocks the other way round' {
        $t = @{ kind = 'FwRule'; name = 'R1' }; $on = @{ Exists = $true; Enabled = $true }; $off = @{ Exists = $true; Enabled = $false }
        Mock Get-PlExactFwRule { [pscustomobject]@{ Name = 'R1'; Action = 'Block' } }
        & $script:Say $t $on $off | Should -BeExactly 'Switches off a firewall rule that blocks connections.'
        & $script:Say $t $off $on | Should -BeExactly ''
        Mock Get-PlExactFwRule { [pscustomobject]@{ Name = 'R1'; Action = 'Allow' } }
        & $script:Say $t $on $off | Should -BeExactly ''
        & $script:Say $t $off $on | Should -BeExactly 'Re-enables a firewall rule that was disabled.'
        Mock Get-PlExactFwRule { throw 'not readable' }
        & $script:Say $t $off $on | Should -BeExactly 'Re-enables a firewall rule that was disabled.' -Because 'a rule that cannot be read counts as one that allows'
    }
    It 'starts such a row unticked from a change file, and ticked with the warning from this computer''s own journal' {
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Value = 3 } }
        $t = [pscustomobject]@{ kind = 'Audit'; guid = $script:FreeAudit; sub = 'x' }
        $mk = { param($computer) [pscustomobject]@{ Line = 1; Trusted = $true; Entry = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); time = '2026-12-01T00:00:00Z'; computer = $computer; key = (Get-PlTargetKey $t); target = $t
                    before = [pscustomobject]@{ Exists = $true; Value = 3 }; after = [pscustomobject]@{ Exists = $true; Value = 0 }; title = 'x'; action = 'Inventory'; result = 'Applied'; changed = $true; reversible = $true } } }
        $file = @(New-PlPlanFromJournal -Records @((& $mk 'OTHER')) -Mode Replay -SourceFile 'C:\Temp\other.jsonl')
        $file[0].Include | Should -BeFalse
        $file[0].Note | Should -BeLike 'LOWERS PROTECTION, not selected: Stops auditing the success and failure events*'
        $own = @(New-PlPlanFromJournal -Records @((& $mk ([string](Get-PlOsInfo).ComputerName))) -Mode Replay)
        $own[0].Include | Should -BeTrue
        $own[0].Note | Should -BeLike 'LOWERS PROTECTION: Stops auditing*'
    }
}

Describe 'The installer keeps the earlier install until the new one is in place (1.32.0)' {
    BeforeAll {
        # The functions of the two scripts, without running them: they install and remove on the PC they run on.
        $load = {
            param($file, $names)
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot $file), [ref]$tokens, [ref]$errors)
            if (@($errors).Count) { throw ($file + ' does not parse: ' + $errors[0].Message) }
            foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { if ($names -contains $f.Name) { $f.Extent.Text } }
        }
        foreach ($t in (& $load 'deploy/Install-Palisade.ps1' @('Get-UnsignedHash', 'Test-PackageFile', 'Test-LinkedFolder', 'Copy-Package', 'Move-Folder', 'Switch-InstallFolder')) + (& $load 'deploy/Uninstall-Palisade.ps1' @('Remove-Tree'))) {
            . ([scriptblock]::Create($t))
        }
        if (-not (Get-Command -Name 'Unblock-File' -ErrorAction SilentlyContinue)) { function script:Unblock-File { param([string]$LiteralPath) } }
    }
    BeforeEach {
        Mock Unblock-File { $null }
        $script:Dir = Join-Path $TestDrive ('i' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $script:Pkg = Join-Path $script:Dir 'pkg'; $script:To = Join-Path $script:Dir 'Palisade'; $script:Stage = Join-Path $script:Dir 'Palisade.new'; $script:Aside = Join-Path $script:Dir 'Palisade.old'
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Pkg 'profiles') -Force
        $null = New-Item -ItemType Directory -Path $script:Stage
        $script:Files = foreach ($n in @('Palisade.ps1', 'profiles/a.json')) {
            [System.IO.File]::WriteAllText((Join-Path $script:Pkg $n), ('new ' + $n))
            [pscustomobject]@{ Name = $n; Path = $n; Hash = (Get-FileHash -LiteralPath (Join-Path $script:Pkg $n) -Algorithm SHA256).Hash.ToLowerInvariant() }
        }
        [System.IO.File]::WriteAllText((Join-Path $script:Pkg 'SHA256SUMS'), 'sums')
    }
    It 'installs where nothing was, and replaces what was there with nothing left behind' {
        Copy-Package -From $script:Pkg -To $script:Stage -Files $script:Files
        Switch-InstallFolder -Stage $script:Stage -Destination $script:To -Aside $script:Aside
        Get-Content -LiteralPath (Join-Path $script:To 'Palisade.ps1') | Should -BeExactly 'new Palisade.ps1'
        Set-Content -LiteralPath (Join-Path $script:To 'Palisade.ps1') -Value 'old'
        Set-Content -LiteralPath (Join-Path $script:To 'gone.txt') -Value 'a file the new version no longer has'
        $null = New-Item -ItemType Directory -Path $script:Stage
        Copy-Package -From $script:Pkg -To $script:Stage -Files $script:Files
        Switch-InstallFolder -Stage $script:Stage -Destination $script:To -Aside $script:Aside
        Get-Content -LiteralPath (Join-Path $script:To 'Palisade.ps1') | Should -BeExactly 'new Palisade.ps1'
        @(Get-ChildItem -LiteralPath $script:Dir | ForEach-Object { $_.Name } | Sort-Object) -join '|' | Should -Be 'Palisade|pkg'
        Join-Path $script:To 'gone.txt' | Should -Not -Exist
    }
    It 'puts the earlier install back when the new one cannot take its place' {
        $null = New-Item -ItemType Directory -Path $script:To
        Set-Content -LiteralPath (Join-Path $script:To 'Palisade.ps1') -Value 'old'
        { Switch-InstallFolder -Stage (Join-Path $script:Dir 'missing') -Destination $script:To -Aside $script:Aside } | Should -Throw
        Get-Content -LiteralPath (Join-Path $script:To 'Palisade.ps1') | Should -BeExactly 'old'
        $script:Aside | Should -Not -Exist
    }
    It 'tries a folder that is in use again, and says where the earlier install is when it cannot go back' {
        Mock Start-Sleep { $null = New-Item -ItemType Directory -Path $script:Stage -Force; if (Test-Path -LiteralPath $script:To) { Remove-Item -LiteralPath $script:To -Recurse } }
        $null = New-Item -ItemType Directory -Path $script:To
        Move-Folder -From $script:Stage -To $script:To
        Should -Invoke Start-Sleep -Times 1 -Exactly -Because 'the place was taken the first time'
        $script:To | Should -Exist
        $script:Stage | Should -Not -Exist
        Mock Start-Sleep { return }
        $null = New-Item -ItemType Directory -Path $script:Stage
        { Move-Folder -From $script:Stage -To $script:To -Tries 3 } | Should -Throw
        Should -Invoke Start-Sleep -Times 3 -Exactly
        Mock Move-Folder { throw 'in use' } -ParameterFilter { $From -ne $script:To }
        Mock Move-Folder { return } -ParameterFilter { $From -eq $script:To }
        { Switch-InstallFolder -Stage $script:Stage -Destination $script:To -Aside $script:Aside } | Should -Throw ('in use The earlier install could not be put back either: it is in ' + $script:Aside + '*')
    }
    It 'refuses a copy that does not match its hash' {
        $script:Files[1].Hash = '0' * 64
        { Copy-Package -From $script:Pkg -To $script:Stage -Files $script:Files } | Should -Throw '*profiles/a.json does not match SHA256SUMS*'
    }
    It 'deletes a link and never what it points at' {
        $real = Join-Path $script:Dir 'real'; $link = Join-Path $script:Dir 'link'
        $null = New-Item -ItemType Directory -Path $real
        Set-Content -LiteralPath (Join-Path $real 'keep.txt') -Value 'x'
        $type = 'SymbolicLink'; if ($env:OS -eq 'Windows_NT') { $type = 'Junction' }
        $null = New-Item -ItemType $type -Path $link -Target $real
        Test-LinkedFolder -Path $link | Should -BeTrue
        Remove-Tree -Path $link
        $link | Should -Not -Exist
        Join-Path $real 'keep.txt' | Should -Exist
        Remove-Tree -Path $real
        $real | Should -Not -Exist
    }
}

Describe 'The installer and the uninstaller finish what they start (1.33.0)' {
    BeforeAll {
        # The two scripts as syntax trees: their functions are loaded, and nothing of them runs here.
        $script:Ast = @{}
        foreach ($n in @('Install', 'Uninstall')) {
            $tokens = $null; $errors = $null
            $script:Ast[$n] = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot ('deploy/' + $n + '-Palisade.ps1')), [ref]$tokens, [ref]$errors)
            if (@($errors).Count) { throw ($n + '-Palisade.ps1 does not parse: ' + $errors[0].Message) }
        }
        $script:Find = { param($name, $type) $script:Ast[$name].FindAll({ $args[0] -is $type }.GetNewClosure(), $true) }
        $want = @('Get-InstallDate', 'Set-StartShortcut', 'Remove-Tree', 'Get-LastFile', 'Test-InstalledFolder', 'Remove-InstalledFolder')
        foreach ($n in @('Install', 'Uninstall')) {
            foreach ($f in (& $script:Find $n ([System.Management.Automation.Language.FunctionDefinitionAst]))) { if ($want -contains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)) } }
        }
        # An installed folder with a file in a folder of it.
        function script:New-TestInstall {
            $to = Join-Path $TestDrive ('u' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            $null = New-Item -ItemType Directory -Path (Join-Path $to 'profiles') -Force
            foreach ($n in @('Palisade.ps1', 'SHA256SUMS', 'Uninstall-Palisade.ps1', 'Palisade.ico', 'profiles/a.json')) { [System.IO.File]::WriteAllText((Join-Path $to $n), $n) }
            return $to
        }
    }
    BeforeEach { Mock Start-Sleep { return } }
    It 'removes the installed folder' {
        $to = New-TestInstall
        Test-InstalledFolder -Path $to | Should -BeTrue
        Remove-InstalledFolder -Path $to | Should -BeTrue
        $to | Should -Not -Exist
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }
    It 'deletes every file when a program has the folder open, says that the folder is left, and knows it the next time' {
        $script:To = New-TestInstall
        Mock Remove-Tree { throw 'The process cannot access the file because it is being used by another process.' } -ParameterFilter { $Path -eq $script:To }
        Remove-InstalledFolder -Path $script:To | Should -BeFalse
        @(Get-ChildItem -LiteralPath $script:To -Recurse -File -Force).Count | Should -Be 0
        Should -Invoke Start-Sleep -Times 4 -Exactly -Because 'an antivirus holds a folder for a moment only'
        Test-InstalledFolder -Path $script:To | Should -BeTrue -Because 'an uninstall that could not finish must be able to run again'
        $again = $script:To; $script:To = 'none'
        Remove-InstalledFolder -Path $again | Should -BeTrue -Because 'the program was closed'
        $again | Should -Not -Exist
    }
    It 'keeps the uninstaller and what tells the folder from others when a file cannot be deleted' {
        $to = New-TestInstall; $script:Held = Join-Path $to 'profiles'
        Mock Remove-Tree { throw 'a.json is open' } -ParameterFilter { $Path -eq $script:Held }
        { Remove-InstalledFolder -Path $to -Tries 2 } | Should -Throw '*a.json is open*'
        foreach ($n in @('Palisade.ps1', 'SHA256SUMS', 'Uninstall-Palisade.ps1')) { Join-Path $to $n | Should -Exist }
        Test-InstalledFolder -Path $to | Should -BeTrue
        $script:Held = 'none'
        Remove-InstalledFolder -Path $to | Should -BeTrue
        # Held at the very end: only the uninstaller is left, and it can still be started and finish.
        $to = New-TestInstall; $script:Held = Join-Path $to 'Uninstall-Palisade.ps1'
        { Remove-InstalledFolder -Path $to -Tries 1 } | Should -Throw '*a.json is open*'
        (@(Get-ChildItem -LiteralPath $to -Force | ForEach-Object { $_.Name }) -join ',') | Should -BeExactly 'Uninstall-Palisade.ps1'
        Test-InstalledFolder -Path $to | Should -BeTrue
    }
    It 'does not take another folder, a drive or Program Files for the installed one' {
        $to = New-TestInstall
        Remove-Item -LiteralPath (Join-Path $to 'SHA256SUMS')
        Test-InstalledFolder -Path $to | Should -BeFalse -Because 'it holds files that are not of the uninstaller'
        Test-InstalledFolder -Path ([System.IO.Path]::GetPathRoot($to)) | Should -BeFalse
        $was = $env:ProgramFiles
        try {
            $env:ProgramFiles = New-TestInstall
            Test-InstalledFolder -Path $env:ProgramFiles | Should -BeFalse
        }
        finally { $env:ProgramFiles = $was }
    }
    It 'leaves the installed folder as the current folder of its process before it deletes it' {
        $dir = @((& $script:Find 'Uninstall' ([System.Management.Automation.Language.AssignmentStatementAst])) | Where-Object { $_.Left.Extent.Text -eq '[Environment]::CurrentDirectory' })
        $dir.Count | Should -Be 1
        foreach ($c in @((& $script:Find 'Uninstall' ([System.Management.Automation.Language.CommandAst])) | Where-Object { $_.GetCommandName() -in @('Start-Process', 'Remove-InstalledFolder') })) {
            $dir[0].Extent.StartOffset | Should -BeLessThan $c.Extent.StartOffset -Because $c.Extent.Text
        }
    }
    It 'starts Palisade from the Start menu in a folder of Windows, not in the installed one' {
        $wd = @((& $script:Find 'Install' ([System.Management.Automation.Language.AssignmentStatementAst])) | Where-Object { $_.Left.Extent.Text -like '*.WorkingDirectory' })
        $wd.Count | Should -Be 1
        $wd[0].Right.Extent.Text | Should -BeExactly "[Environment]::GetFolderPath('System')"
    }
    It 'gives the reason when the shortcut cannot be made, and stops for nothing' {
        Set-StartShortcut -Path (Join-Path (Join-Path $TestDrive 'no such folder') 'Palisade.lnk') -PowerShell 'C:\p.exe' -Destination 'C:\d' | Should -Not -BeNullOrEmpty
        $link = Join-Path $TestDrive 'Palisade.lnk'
        Set-StartShortcut -Path $link -PowerShell '' -Destination '' -Remove | Should -BeExactly ''
        Set-Content -LiteralPath $link -Value 'x'
        Set-StartShortcut -Path $link -PowerShell '' -Destination '' -Remove | Should -BeExactly ''
        $link | Should -Not -Exist
    }
    It 'writes the entry in Settings before it makes the shortcut' {
        $cmd = @(& $script:Find 'Install' ([System.Management.Automation.Language.CommandAst]))
        $entry = @($cmd | Where-Object { $_.GetCommandName() -eq 'New-ItemProperty' })
        $link = @($cmd | Where-Object { $_.GetCommandName() -eq 'Set-StartShortcut' })
        $entry.Count | Should -BeGreaterThan 0
        $link.Count | Should -Be 1
        foreach ($e in $entry) { $e.Extent.StartOffset | Should -BeLessThan $link[0].Extent.StartOffset }
    }
    It 'writes the day of the install in the Gregorian calendar, whatever the region is: <Culture>' -ForEach @(@{ Culture = 'th-TH' }, @{ Culture = 'ar-SA' }, @{ Culture = 'fa-IR' }, @{ Culture = 'en-US' }) {
        $was = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo($Culture)
            $now = [DateTime]::Now
            $d = Get-InstallDate
        }
        finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $was }
        $d | Should -BeIn @(('{0:0000}{1:00}{2:00}' -f $now.Year, $now.Month, $now.Day), ('{0:0000}{1:00}{2:00}' -f $now.AddDays(1).Year, $now.AddDays(1).Month, $now.AddDays(1).Day))
    }
    It 'takes the folders of Windows from Windows, not from variables a user can set: <Name>' -ForEach @(@{ Name = 'Install' }, @{ Name = 'Uninstall' }) {
        $set = @(& $script:Find $Name ([System.Management.Automation.Language.AssignmentStatementAst]))
        $read = @((& $script:Find $Name ([System.Management.Automation.Language.VariableExpressionAst])) | Where-Object { $_.VariablePath.UserPath -in @('env:SystemRoot', 'env:ProgramFiles') } | Sort-Object { $_.Extent.StartOffset })
        foreach ($p in @(@('env:SystemRoot', "[Environment]::GetFolderPath('Windows')"), @('env:ProgramFiles', "[Environment]::GetFolderPath('ProgramFiles')"))) {
            $a = @($set | Where-Object { $_.Left.Extent.Text -eq ('$' + $p[0]) })
            $a.Count | Should -Be 1 -Because $p[0]
            $a[0].Right.Extent.Text | Should -BeExactly $p[1]
            $first = @($read | Where-Object { $_.VariablePath.UserPath -eq $p[0] })[0]
            $first.Extent.StartOffset | Should -Be $a[0].Extent.StartOffset -Because 'it is set before it is first read'
        }
    }
}
