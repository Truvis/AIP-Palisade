# Working on Palisade

Palisade is built and tested by more than one Claude Code session at a time, on more than one Windows machine.
A session only reaches the machine it runs on, so each test machine has a session of its own, and GitHub is
the only place they meet. These rules keep them from breaking each other's work or each other's pull requests.

## Who works where

| Machine | Session | Branches | Tests |
|---|---|---|---|
| Windows 11 PC | the Windows 11 session | `claude/win11-<topic>` | its own changes, and every pull request on Windows 11 |
| Windows 10 VM | the Windows 10 session | `claude/win10-<topic>` | its own changes, and every pull request on Windows 10 |

A session working on a feature rather than a machine uses `claude/<topic>`. It still has its pull request
tested on both machines before the merge.

A session commits only to branches it created. It reads another session's branch (fetch, build, test) and
answers on that branch's pull request. It never pushes to it.

## A change, from start to merge

1. Start from the latest `main`: `git fetch origin` and `git switch -c claude/<machine>-<topic> origin/main`.
2. Change the sources (`src/`, `tools/*_src.py`, `profiles/`, `tests/`, the documents), then build and test as
   the README says under "Build and test".
3. Push and open a **draft** pull request. Its description says what changed and has a "Tested on" section with
   what the session ran on its own machine: Windows edition, version and build, Windows PowerShell 5.1 or
   PowerShell 7, elevated or not, the Pester counts (passed, failed, skipped) and the build result.
4. The session on the other machine fetches the branch, builds it, runs the same tests and, where the change
   touches the window, opens it. It posts what it found as a **comment** on the pull request, with the same
   facts as step 3. It does not commit to the branch. If something fails, the comment says what and how to see
   it, and the author fixes it on its branch.
5. The pull request is merged when it has a passing result from **both** machines. Only the repository owner
   merges. No session merges its own pull request, or any other, and none enables auto-merge.
6. After a merge, every other open branch is rebased on the new `main` (see the next section).

Keep pull requests small and merge them soon: the longer two branches live apart, the more they conflict.

## Merge conflicts

**The pull request that is behind resolves the conflict, on its own branch.** What reached `main` first has
been tested on both machines, so it stays as it is, and the later change fits itself around it. The author of
the later change knows that change best, so it is the one to do it.

1. `git fetch origin` and `git rebase origin/main` on the branch that is behind.
2. **Generated files** (`dist/Palisade.ps1`, `dist/Palisade.Source.ps1`, `dist/profiles/`, `gen/*.json`,
   `docs/Palisade-RiskCatalog.md`, `docs/Palisade-RiskCatalog.csv`, `docs/WINDOWS10-APPLICABILITY.md`,
   `docs/WINDOWS11-APPLICABILITY.md`): never merge them by hand. Take the version
   from `main` (`git checkout --theirs` during a rebase), finish the rebase, then run `tools/build.py`, which
   writes all of them (the documents through `tools/export_catalog.py`), and commit what it writes.
3. **Sources** (`src/`, `tools/`, `tests/`, `profiles/`, the documents): keep what `main` has and add the
   branch's change to it. Do not undo or rewrite the other change to make the conflict go away.
4. If the conflict cannot be resolved without changing how the other session's merged code behaves, do not
   guess: ask on the pull request, naming the file, the lines and the choice, and wait for an answer.
5. Build, run the tests, and force-push the branch with `git push --force-with-lease`.
6. A resolved conflict is new code: the other machine tests the pull request again before it is merged.

If two sessions disagree, or both changes are right and cannot both stay, the repository owner decides.

## The version

One version per release, in four places that `tools/doccheck.py` (rule K5) keeps equal: `$script:PlVersion` and
the help in `src/00_header.ps1`, a section of the README and a heading in `docs/REVIEW.md`.

- A pull request that changes the script takes the next version and names it in its title, for example
  `1.16.0: ...`. Check the titles of the open pull requests first, so two do not take the same number.
- When a pull request with a higher number is merged first, the one behind keeps its number if it is still the
  next one, and takes a new one during its rebase if not.
- A pull request that only changes the documents or the tests takes no version.

## A release

A release is made when the repository owner asks for one, from `main` after the pull request of a version is
merged.

1. Tag that merge commit `v<version>`, for example `v1.26.1`, and publish a GitHub release of the tag titled
   `Palisade <version>`.
2. Attach `dist/Palisade.ps1`, `dist/Palisade.Source.ps1`, the deployment package and `SHA256SUMS`, the three
   hashes as `sha256sum` writes them. Take the two files from the tagged commit with `git show`, so they are
   the files of the repository byte for byte. Build the package from the tag with
   `python tools/make_package.py --out <folder> --ref v<version>`, which gives `Palisade-<version>.zip`; the
   same tag always gives the same ZIP.
3. The notes say what the version brought, give the SHA-256 hashes, and say on which test machines the
   version was tested, naming a machine that has not tested it yet.
4. Download the published release and check its files against `SHA256SUMS`.

## One script for every Windows

Palisade is one script for Windows 10 and Windows 11 in every edition. A difference between releases or
editions goes into the catalog or the code as a condition, never into a copy of the code:

- In `tools/catalog_src.py`, a check that exists only on some systems has `applies` with `minBuild`, `maxBuild`,
  `families` or `notFamilies` (Home, Pro, Enterprise and so on). A Windows default or an effective value that
  changed between releases goes in `defRules` or `effRules` with the same keys.
- In the code, ask the build number or the edition the engine already read. Do not compare product names or the
  text of a Windows page, which change with the language and the release.
- A Settings page, console or command that moved between releases is looked up by build in the same way, so
  both places stay right.
- A new check or a changed note carries its Microsoft source (`refs`) and says whether it is verified against
  that page or inferred (`basis`), as every other check does.

## Line endings and file names

`.gitattributes` turns off line-ending conversion: every file is stored byte for byte. Sources, tools and tests
use LF; the built scripts, the profile files and the risk catalog CSV use CRLF and are written by the build.
Do not let an editor or `core.autocrlf` change them, because that changes the SHA-256 of the released files.

## The test machines

- The Pester suites read the PC and change nothing on it, apart from the group tagged `Live`, which starts and
  ends a `ping.exe`. `-ExcludeTag Live` leaves it out.
- Applying a profile or a change to test it is done on a test machine with a checkpoint or restore point taken
  first, never on a PC someone depends on. A change that could end the session the test runs over (Remote
  Desktop, the public firewall profile) is reviewed, not applied, unless the test runs at the console.
- Reports, snapshots, journals and logs name the computer and its users. Keep them out of the repository:
  `.gitignore` covers the default names, and a file saved under another name stays outside the working tree.
  Screenshots for the README are taken with the computer and user names replaced, as the README describes.
