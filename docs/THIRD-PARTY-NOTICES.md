# Third-party notices

## HardeningKitty finding lists (Microsoft Security Baseline transcription)

`tools/msb_win11_25h2.json` is derived from `finding_list_msft_security_baseline_windows_11_25h2_machine.csv` and `finding_list_msft_security_baseline_windows_11_25h2_user.csv` in https://github.com/scipag/HardeningKitty (commit da0976073caad006c48b2478588c2f7fa572ab46). The underlying recommendations are Microsoft's Security Baseline for Windows 11, version 25H2.

```
MIT License

Copyright (c) 2020 scip ag

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## MITRE ATT&CK

`tools/attack_enterprise.json` lists technique IDs and names from Enterprise ATT&CK v20.1 (https://github.com/mitre-attack/attack-stix-data). ATT&CK is a registered trademark of The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation, under the ATT&CK Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

## Icons

Palisade's window draws its icons with the Segoe Fluent Icons font (Windows 11), falling back to Segoe MDL2 Assets (Windows 10). Both fonts ship with Windows; Palisade contains only their code points, not the fonts.

The pictures in `docs/screens` are mockups rendered on Linux, where neither font exists, so they draw the closest icons from Fluent UI System Icons (`@fluentui/svg-icons` 1.1.347, MIT licence according to its package.json, https://github.com/microsoft/fluentui-system-icons). Those icons are not part of Palisade.

## Microsoft documentation behind the side-effect notes

The "what it does" and "side effects" notes in `tools/effects_src.py` (and the catalog built from it) are
written for Palisade. Where a note is marked VERIFIED, its facts were checked against the Microsoft Learn or
Microsoft Support pages listed with it, but no text from those pages is reproduced; the pages are cited by URL only.

## API tables of the build checks (.NET, WPF, PowerShell)

Three tables under `tools/` hold names only: which types, members, cmdlets and parameters exist. The build checks Palisade's code against them (`tools/xamlcheck.py`, `tools/netcheck.py`, `tools/cmdletcheck.py`). They are part of the source package and of the build, not of `Palisade.ps1`. No source code and no documentation text is reproduced in them.

| Table | Read from | Licence of the source |
|---|---|---|
| `tools/wpf_api.json` | The WPF reference assemblies in https://github.com/dotnet/wpf, branch `release/3.0`, commit 6d6165997ba030733fd04ac2ff7fe70db0689eac (`PresentationCore.cs`, `PresentationFramework.cs`, `WindowsBase.cs`, `System.Xaml.cs`), with `tools/import_wpf_api.py` | MIT, Copyright (c) .NET Foundation and Contributors |
| `tools/net_api.json` | The .NET Standard 2.0 reference source in https://github.com/dotnet/standard, branch `release/2.0.0`, commit 52777e1 (`netstandard/ref`), and the Windows-only packages of https://github.com/dotnet/corefx, branch `release/3.1`, commit b86ce69, with `tools/import_net_api.py` | MIT, Copyright (c) .NET Foundation and Contributors |
| `tools/cmdlets_51.json` | The Windows PowerShell 5.1 reference in https://github.com/MicrosoftDocs/PowerShell-Docs, commit c142a568eefad9841eb4beb39b0265ffff9a182c (`reference/5.1`), with `tools/import_cmdlets.py`: the names of cmdlets, their parameters and aliases, and which parameters are switches | Creative Commons Attribution 4.0 International for the documentation (its `LICENSE.md`); changed by extracting those names only |

The MIT notice of the three .NET repositories:

```
The MIT License (MIT)

Copyright (c) .NET Foundation and Contributors

All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

The cmdlets of the Windows modules (NetSecurity, NetTCPIP, ScheduledTasks, Dism, Defender, AppLocker, ProcessMitigations, SmbShare and others) are not in that repository. `tools/cmdletcheck.py` lists the 33 that Palisade calls, with the Microsoft Learn page each was read from.

A notice for the script itself is shown in its About window and by `-About`: the baseline transcription, the ATT&CK terms and the icon fonts above.

Since 1.8.0 the WPF table also holds the names and types of the parts a control looks for in its template (61 parts of 26 controls), read from the same reference source. The control templates of the Light and Graphite themes in `src/78_theme.ps1` are Palisade's own. They use those part names and the bindings a control needs, which is the interface WPF publishes for templates; no template text of Microsoft's was copied.
