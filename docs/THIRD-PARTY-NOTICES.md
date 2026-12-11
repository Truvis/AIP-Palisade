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

## LOLDrivers (known vulnerable and malicious drivers)

`tools/loldrivers.json` is derived from https://www.loldrivers.io/api/drivers.csv of the LOLDrivers project, https://github.com/magicsword-io/LOLDrivers, with `tools/import_loldrivers.py`; the file records when it was read and the SHA-256 of the CSV. It keeps, of each driver, its id, a name, whether it is malicious or vulnerable, and the first 16 hexadecimal digits of the SHA-256 and the Authenticode SHA-256 of its known samples; the rest of the CSV is left out. The build packs these into `gen/rules.json`, and so into the script, where `PERS-VULNDRV` looks drivers up in them. LOLDrivers is released under the Apache License 2.0 (its repository has no NOTICE file):

```
                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```

## Sigma rules (named pipes of attack tools)

The pipe names and patterns of `PERS-PIPES` in `tools/rules_src.py` (and so in `gen/rules.json` and the script) come from four rules of the Sigma project, https://github.com/SigmaHQ/sigma, released under the Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/Detection-Rule-License. As that license asks, the authors of each rule are named here, and every item Palisade reports from a rule names the rule, its id, its authors and the license.

| Rule | Id | Authors | Rule file |
|---|---|---|---|
| CobaltStrike Named Pipe | `d5601f8c-b26f-4ab0-9035-69e11a8d4ad2` | Florian Roth (Nextron Systems), Wojciech Lesicki | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike.yml |
| Malicious Named Pipe Created | `fe3ac066-98bb-432a-b1e7-a5229cb39d4a` | Florian Roth (Nextron Systems), blueteam0ps, elhoim | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_susp_malicious_namedpipes.yml |
| CobaltStrike Named Pipe Pattern Regex | `0e7163d4-9e19-4fa7-9be6-000c61aad77a` | Florian Roth (Nextron Systems) | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike_re.yml |
| CobaltStrike Named Pipe Patterns | `85adeb13-4fc9-4e68-8a4a-c7cb2c336eb7` | Florian Roth (Nextron Systems), Christian Burkard (Nextron Systems) | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/pipe_created/pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml |

Palisade changed them: the names are matched against open pipes, not pipe creation events; every pattern is matched from the start of the pipe name; a pattern that ends in a few hexadecimal digits (`f4c3..`, `f53f..`) is anchored at its end too, and of "CobaltStrike Named Pipe Patterns" only the exact names `demoagent_11` and `demoagent_22` are used, so that a pipe with a random hexadecimal name of its own does not match by chance.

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
