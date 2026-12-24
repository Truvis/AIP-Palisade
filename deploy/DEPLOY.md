# Deploying Palisade

Palisade is one PowerShell file, and it runs from any folder. This package installs that file for every user of a PC, and lets a deployment tool do the same on many PCs. Releases from 1.26.2 on carry it as `Palisade-<version>.zip`, with its SHA-256 in the release notes and in the release's `SHA256SUMS`. `python tools/make_package.py --out <folder>` builds it from a checkout of the repository; the same commit gives the same ZIP, byte for byte.

| File | What it is |
|---|---|
| `Palisade.ps1` | The production build: comments and blank lines removed. This is the one to run. |
| `Palisade.Source.ps1` | The commented build: the same code, with every function documented. |
| `profiles/*.json` | The built-in profiles as files to copy and edit. `Palisade.ps1` holds them all. |
| `Palisade.ico` | The logo, for the Start menu shortcut. |
| `Install-Palisade.ps1` | Installs the package for every user of the PC. |
| `Uninstall-Palisade.ps1` | Removes it again. |
| `DEPLOY.md` | This file. |
| `LICENSE`, `THIRD-PARTY-NOTICES.md` | The MIT License, and the terms of what the script carries from others. |
| `SHA256SUMS` | The SHA-256 of every file above. The installer checks each one. |

## Check the package

Compare the SHA-256 of the ZIP with the one published with it, such as in the release notes, before you extract it:

```powershell
Get-FileHash .\Palisade-*.zip -Algorithm SHA256
```

`SHA256SUMS` inside the package shows that no file was changed or damaged after the package was built. It cannot show who built the package: only a hash published apart from it can. `Palisade.ps1` in the package is `dist/Palisade.ps1` of the commit it was built from, byte for byte. Built from the commit of a release, it has the hash in that release's `SHA256SUMS`.

A ZIP that a browser downloaded carries the mark of a download, and so do the files extracted from it. The installer removes that mark from the files it installs.

## Install on one PC

Extract the ZIP, open PowerShell as administrator in the extracted folder, and run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-Palisade.ps1
```

The installer:

1. checks every file against `SHA256SUMS`, and installs nothing if one is missing or does not match;
2. copies the package to a new folder next to `%ProgramFiles%\Palisade`, checks the copy, and then puts it in place of an earlier install, so an install that fails leaves the earlier one as it was. The folder is made with rights of its own: Administrators and SYSTEM may change it, Users may read and run it. Palisade runs elevated, so whoever can change its file can run code as an administrator;
3. adds **Palisade** to the Start menu of every user. The shortcut starts it in Windows PowerShell, and Palisade asks to restart elevated (a UAC prompt);
4. adds **Palisade** to Settings > Apps > Installed apps, with its version and the uninstaller.

Run from the installed folder itself, it checks the files there and puts the rights, the shortcut and the entry in Settings right again. A destination that is a link to another folder is refused.

It changes no setting of Windows, and it leaves Palisade's data folder (`%ProgramData%\Palisade`) as it is. `-Destination <folder>` installs elsewhere, into an empty folder that only administrators can change. `-NoShortcut` adds no shortcut.

| Exit code | Meaning |
|---|---|
| 0 | Installed. |
| 1 | A file is missing or does not match `SHA256SUMS`, the destination holds other files or is a link, or the files could not be copied or put in place. Nothing was installed, and an earlier install is as it was. Or the entry in Settings could not be written: the message then says that the files are in place, and the installer can be run again. |
| 3 | Not run as an administrator. |

From a 32-bit PowerShell on 64-bit Windows, which some deployment agents start, the installer hands over to the 64-bit Windows PowerShell. Palisade then lands in the 64-bit Program Files either way.

## Deploy with a management tool

A tool that runs a command as SYSTEM or as an administrator, such as Microsoft Intune or Configuration Manager, deploys the package with these settings:

| Setting | Value |
|---|---|
| Content | The extracted folder of the package |
| Install command | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-Palisade.ps1` |
| Uninstall command | `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Uninstall-Palisade.ps1` |
| Install for | The system (the device), not the user |
| Detection | Registry `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Palisade`, value `DisplayVersion` equal to the version, such as `1.28.0`. The file `%ProgramFiles%\Palisade\Palisade.ps1` is there for every version, so a rule on the file alone takes an older version for the new one and never installs an update |
| Return codes | 0 success; 1 and 3 failure |

The uninstall command works from the package folder too, because the uninstaller finds the install through its entry in Settings > Apps.

- **Intune:** make a Win32 app. Wrap the extracted folder with Microsoft's Win32 Content Prep Tool, `IntuneWinAppUtil.exe -c <folder> -s Install-Palisade.ps1 -o <output folder>`, and use the settings above.
- **Configuration Manager:** make an application with a Script Installer deployment type and the settings above. Set its logon requirement to "Whether or not a user is logged on": the default, "Only when a user is logged on", waits for someone to sign in.

## Scan or harden from the tool afterwards

Run as SYSTEM, Palisade is elevated and keeps its journal, reports and logs in `%ProgramData%\Palisade`, as in the window; `-OutputPath` sends the reports to another folder. For the per-user places where programs start, the user's folders and the user's root certificates, it reads those of the user signed in at the console. Per-user settings it judges and changes, from 1.29.0, for every person signed in, at the console or over Remote Desktop, each in their own registry, and a per-user setting in the journal is restored into the registry of its person while they are signed in. With nobody signed in at all the checks of per-user settings say that they do not apply and a profile changes only the settings of the PC. Before 1.28.0 such a run read and changed the settings of SYSTEM itself; 1.28.0 judged only the user at the console. Per-user hardening belongs in the user part of Group Policy or in user-scoped Intune settings, which reach every user who signs in.

Some tools start a 32-bit PowerShell: an Intune platform script or remediation does, unless "Run script in 64-bit PowerShell host" is Yes. A 32-bit PowerShell sees SysWOW64 where System32 is, and a scan there reported boot, driver and persistence findings that were not there. From 1.26.5 the command-line modes start again in the 64-bit Windows PowerShell, as the window does, say so with a warning, and end with its exit code.

These are command lines for the tool to run, written for the default install folder. A read-only scan that writes an HTML and a JSON report:

```bat
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Palisade\Palisade.ps1" -NoGui -ReportFormat Html,Json
```

Hardening with a profile: first the preview, which changes nothing, then the changes, with a restore point. Try it on a pilot PC before you deploy it:

```bat
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Palisade\Palisade.ps1" -Profile essential
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& 'C:\Program Files\Palisade\Palisade.ps1' -Profile essential -RestorePoint -Apply -Confirm:$false; exit $LASTEXITCODE"
```

An unattended change needs `-Confirm:$false`, or Palisade asks for a confirmation that nobody can give. Windows PowerShell 5.1 cannot take `-Confirm:$false` after `-File`: it stops with "Cannot convert 'System.String' to the type 'System.Management.Automation.SwitchParameter'". `-Command` takes it. Without `; exit $LASTEXITCODE` at the end, `-Command` ends with exit code 1 whatever Palisade returned. PowerShell 7 takes `-Confirm:$false` after `-File` as well: `pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Palisade\Palisade.ps1" -Profile essential -RestorePoint -Apply -Confirm:$false`.

In a PowerShell window, run the script itself instead, as `& 'C:\Program Files\Palisade\Palisade.ps1' -Profile essential -RestorePoint -Apply -Confirm:$false`. Typed there, the `$false` and `$LASTEXITCODE` of the line above would be filled in by that window before Windows PowerShell starts.

| Exit code | Meaning |
|---|---|
| 0 | Done, including a preview, nothing to apply, or No to the confirmation. |
| 1 | A usage or input error. |
| 2 | A change failed, did not take effect, was skipped or could not be written to the journal. |
| 3 | `-Apply` without administrator rights. |
| 4 | A scan with `-FailOn` found a failed check of that severity or above. |

Before you apply a profile from a tool:

- **Remote access.** In the window, a change that would end the Remote Desktop session Palisade runs in starts unticked. A run from a tool has no such session to protect. The Microsoft Security Baseline profile, for example, makes Windows ignore local firewall rules on networks of the Public profile (`MSB-10537`, `MSB-10538`). Where PCs are reached over Remote Desktop, leave those out with `-Exclude MSB-10537,MSB-10538`, and look through the preview for others.
- **Policy wins.** A value that Group Policy or Intune sets is written back by them. Palisade reports such a change as `NotEffective`, not as done.
- **Undo.** Every change goes to the journal in `%ProgramData%\Palisade`. `-Restore -Batch last -Apply -Confirm:$false`, in the `-Command` form above, puts back the last batch.

## Intune and Configuration Manager

These are Microsoft's defaults that matter for Palisade, as Microsoft's pages for Intune and Configuration Manager gave them in November 2026.

- **A platform script** (Devices > Scripts) must be less than 200 KB. `Palisade.ps1` is about 2.7 MB, so it cannot be one: install the package as a Win32 app, and make the script a short one that runs the installed copy, as the detection script below does. "Run this script using the logged on credentials" is Yes by default: set it to No to run as SYSTEM. "Enforce script signature check" is Yes by default: set it to No for a script you did not sign.
- **The 64-bit host.** Platform scripts and remediations run in the 32-bit PowerShell unless "Run script in 64-bit PowerShell" is Yes. From 1.26.5 Palisade starts again in the 64-bit Windows PowerShell by itself. In a 32-bit PowerShell, `%ProgramFiles%` is `C:\Program Files (x86)`: name the installed copy with `%ProgramW6432%`, which is the 64-bit Program Files in both.
- **Remediations** run the remediation script only when the detection script ends with exit code 1, and keep at most 2,048 characters of output. A scan with `-FailOn` ends with 4 when it finds what it should, and its last line names the failed checks. This detection script turns the 4 into the 1, writes that line, and ends with 2 when Palisade itself could not run, which does not start the remediation:

```powershell
# Detection script: exit 1, which runs the remediation, when a check of High or Critical severity fails
$ps = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $ps)) { $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe' }
$palisade = Join-Path $env:ProgramW6432 'Palisade\Palisade.ps1'
$out = @(& $ps -NoProfile -ExecutionPolicy Bypass -File $palisade -NoGui -FailOn High -ReportFormat Json 2>&1)
$code = $LASTEXITCODE
Write-Output ([string]($out | Select-Object -Last 1))
if ($code -eq 4) { exit 1 }
if ($code -ne 0) { exit 2 }
exit 0
```

  The remediation script applies a profile with the `-Command` line above. Remediations need Windows Enterprise E3 or E5, Education A3 or A5, or Virtual Desktop Access licences.
- **Configuration Manager** runs its own detection scripts and configuration items under the client setting "PowerShell execution policy", which is All Signed by default: an unsigned script there fails with 0x87D00327, "Script is not signed". The registry detection rule above is not a script. Its Script Installer counts every exit code other than 0, 1641, 3010 and 1618 as a failure.

## Remove

Use Settings > Apps > Installed apps > Palisade > Uninstall, or the uninstall command above. The uninstaller asks to restart elevated when it needs to. It removes the installed folder, the Start menu shortcut and the entry in Settings.

What Palisade changed on the PC stays as it is. To put a change back, use Restore in Palisade before you uninstall. The data folder `%ProgramData%\Palisade` stays too, with the journal that Restore needs. `-RemoveData` deletes it as well, and then the changes can no longer be put back from it.

Exit codes: 0 removed, or nothing was installed; 1 the folder is not one the installer made, or a file in it could not be deleted (run it again); 3 not run as an administrator. While a program runs in the folder, Windows does not delete it: the empty folder is left, and the output says so.

## Signed scripts

Palisade and the two scripts of the package are not signed. `-ExecutionPolicy Bypass` allows them for that one PowerShell process. Where Group Policy or Intune sets the execution policy to AllSigned, that policy wins over the parameter: sign `Palisade.ps1` and the two scripts with your organization's code-signing certificate before you deploy them.

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -eq 'CN=Your Code Signing'
Set-AuthenticodeSignature -FilePath .\Palisade.ps1, .\Install-Palisade.ps1, .\Uninstall-Palisade.ps1 -Certificate $cert -HashAlgorithm SHA256 -TimestampServer <your timestamp server>
```

- Leave `SHA256SUMS` as it is. A signature adds a block of comment lines to the end of the file, so the hash of the whole file changes. From 1.26.5 the installer checks a signed script without that block against `SHA256SUMS`, says who signed it, and warns when Windows does not trust the signature on that PC. `-About` and the About window give both hashes: the file's, and the one without the signature block, which is the hash in `SHA256SUMS` and the release notes.
- `-HashAlgorithm SHA256`: Windows PowerShell 5.1 signs with SHA-1 otherwise. A timestamp keeps the signature valid after the certificate expires.
- The signing certificate must be in Trusted Publishers on every PC, and its root in Trusted Root Certification Authorities. Otherwise PowerShell asks whether to run the file, and nobody can answer that in a deployment.
- Under AllSigned, run Palisade in Windows PowerShell 5.1. PowerShell 7 reads a few Windows modules through its compatibility layer, which writes helper files that are not signed; that this stops those reads under AllSigned is expected from Microsoft's documentation, not tested.

Send all bugs, feedback, comments and questions to truvis.thornton@truv.is.
