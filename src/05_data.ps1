#region ---------------------------------------------------------------- Embedded data
# The check catalog and heuristics are data, not code: they are diffable, exportable with
# -ListChecks, and validated outside PowerShell (tools/catalog_src.py, tests/test_rules.py).
$script:PlCatalogJson = @'
__CATALOG_JSON__
'@

$script:PlRulesJson = @'
__RULES_JSON__
'@

# Shipped profiles (profiles/*.json, validated by tools/profiles_src.py): [{ id, profile }, ...]
$script:PlProfilesJson = @'
__PROFILES_JSON__
'@

# Windows client servicing table. Dates are end of security updates (yyyy-MM-dd), from Microsoft's
# release-health and lifecycle pages (docs/WINDOWS-VERSIONS.md has the sources and the date each was read).
# HomePro covers Home, Pro, Pro Education and Pro for Workstations; EntEdu covers Enterprise, Education and
# IoT Enterprise (GA channel); Ltsc covers Enterprise LTSC/LTSB; IotLtsc, where it differs, covers IoT
# Enterprise LTSC, which Microsoft services for ten years. Every Windows 10 and 11 release is listed, so an
# old build is reported as out of support with its date and not as unknown.
# Update this table when Microsoft publishes new releases or lifecycle changes.
$script:PlReleaseTable = @(
    @{ Build = 10240; Name = 'Windows 10 1507 / LTSB 2015'; HomePro = '2017-05-09'; EntEdu = '2017-05-09'; Ltsc = '2025-10-14' }
    @{ Build = 10586; Name = 'Windows 10 1511'; HomePro = '2017-10-10'; EntEdu = '2017-10-10'; Ltsc = '' }
    @{ Build = 14393; Name = 'Windows 10 1607 / LTSB 2016'; HomePro = '2018-04-10'; EntEdu = '2019-04-09'; Ltsc = '2026-10-13' }
    @{ Build = 15063; Name = 'Windows 10 1703'; HomePro = '2018-10-09'; EntEdu = '2019-10-08'; Ltsc = '' }
    @{ Build = 16299; Name = 'Windows 10 1709'; HomePro = '2019-04-09'; EntEdu = '2020-10-13'; Ltsc = '' }
    @{ Build = 17134; Name = 'Windows 10 1803'; HomePro = '2019-11-12'; EntEdu = '2021-05-11'; Ltsc = '' }
    @{ Build = 17763; Name = 'Windows 10 1809 / LTSC 2019'; HomePro = '2020-11-10'; EntEdu = '2021-05-11'; Ltsc = '2029-01-09' }
    @{ Build = 18362; Name = 'Windows 10 1903'; HomePro = '2020-12-08'; EntEdu = '2020-12-08'; Ltsc = '' }
    @{ Build = 18363; Name = 'Windows 10 1909'; HomePro = '2021-05-11'; EntEdu = '2022-05-10'; Ltsc = '' }
    @{ Build = 19041; Name = 'Windows 10 2004'; HomePro = '2021-12-14'; EntEdu = '2021-12-14'; Ltsc = '' }
    @{ Build = 19042; Name = 'Windows 10 20H2'; HomePro = '2022-05-10'; EntEdu = '2023-05-09'; Ltsc = '' }
    @{ Build = 19043; Name = 'Windows 10 21H1'; HomePro = '2022-12-13'; EntEdu = '2022-12-13'; Ltsc = '' }
    @{ Build = 19044; Name = 'Windows 10 21H2 / LTSC 2021'; HomePro = '2023-06-13'; EntEdu = '2024-06-11'; Ltsc = '2027-01-12'; IotLtsc = '2032-01-13' }
    @{ Build = 19045; Name = 'Windows 10 22H2'; HomePro = '2025-10-14'; EntEdu = '2025-10-14'; Ltsc = ''; Esu = 'Consumer ESU through 2027-10-12; commercial ESU up to 2028-10-10' }
    @{ Build = 22000; Name = 'Windows 11 21H2'; HomePro = '2023-10-10'; EntEdu = '2024-10-08'; Ltsc = '' }
    @{ Build = 22621; Name = 'Windows 11 22H2'; HomePro = '2024-10-08'; EntEdu = '2025-10-14'; Ltsc = '' }
    @{ Build = 22631; Name = 'Windows 11 23H2'; HomePro = '2025-11-11'; EntEdu = '2026-11-10'; Ltsc = '' }
    @{ Build = 26100; Name = 'Windows 11 24H2 / LTSC 2024'; HomePro = '2026-10-13'; EntEdu = '2027-10-12'; Ltsc = '2029-10-09'; IotLtsc = '2034-10-10' }
    @{ Build = 26200; Name = 'Windows 11 25H2'; HomePro = '2027-10-12'; EntEdu = '2028-10-10'; Ltsc = '' }
    @{ Build = 26300; Name = 'Windows 11 26H2'; HomePro = '2028-10-10'; EntEdu = '2029-10-09'; Ltsc = '' }
    @{ Build = 28000; Name = 'Windows 11 26H1 (new silicon only)'; HomePro = '2028-03-14'; EntEdu = '2029-03-13'; Ltsc = '' }
)

# The colours of the window, by name. One row per name: the name, its colour in the Classic theme (the colours of
# version 1.7, with the stock Windows controls), in Light and in Graphite (Palisade's own controls), and the Windows system
# colour that stands in for it when a Windows contrast theme is on. A colour is #RRGGBB, or #AARRGGBB for the two
# tints that lie over a control while the pointer is on it. tools/themecheck.py reads this table and fails the build
# when a pair of colours that carries text or meaning falls below its WCAG 2.2 contrast in Light or Graphite.
$script:PlThemeNames = @('Classic', 'Light', 'Graphite', 'Contrast')
$script:PlThemeTable = @(
    'Win|#F4F4F4|#F3F3F2|#1E1F22|Window'
    'Header|#2E2E2E|#2B2B2B|#141517|Window'
    'HeaderFg|#DDDDDD|#E6E6E6|#D8DADD|WindowText'
    'Brand|#E87024|#F08236|#F08236|HotTrack'
    'Mark|#C75A12|#B4510E|#F08236|HotTrack'
    'Surface|#FFFFFF|#FFFFFF|#26282C|Window'
    'Alt|#FAFAFA|#F8F8F7|#2B2D32|Window'
    'Line|#E4E4E4|#DEDEDC|#3A3D43|WindowText'
    'Text|#000000|#1A1A1A|#E8E9EB|WindowText'
    'Muted|#555555|#595959|#A7ABB1|WindowText'
    'Accent|#E87024|#B4510E|#F08236|HotTrack'
    'PrimaryBg|#E87024|#E87024|#E87024|Highlight'
    'PrimaryFg|#FFFFFF|#1A1A1A|#1A1A1A|HighlightText'
    'PrimaryBorder|#C2591A|#9A440B|#F5A26B|HighlightText'
    'BtnBg|#DDDDDD|#FFFFFF|#33363B|Control'
    'BtnFg|#000000|#1A1A1A|#E8E9EB|ControlText'
    'BtnBorder|#707070|#767676|#7D828A|ControlText'
    'Sel|#0078D7|#FBE2D0|#5A3516|Highlight'
    'SelFg|#FFFFFF|#1A1A1A|#FFFFFF|HighlightText'
    'Fail|#B71C1C|#A31515|#FF8A80|WindowText'
    'High|#C62828|#A31515|#FF8A80|WindowText'
    'Warn|#A85F00|#8A4B00|#FFB74D|WindowText'
    'Pass|#1B5E20|#1B5E20|#81C784|WindowText'
    'NA|#8A8A8A|#666666|#9AA0A6|GrayText'
    'NeedsAdmin|#6A1B9A|#6A1B9A|#CE93D8|WindowText'
    'Error|#5D4037|#5D4037|#D7B8A8|WindowText'
    'Info|#0B5394|#0B5394|#8AB4F8|WindowText'
    'Untrusted|#FFF3E0|#FFF1DC|#3B2C14|Window'
    'Focus|#000000|#1A1A1A|#FFFFFF|Highlight'
    'FocusEdge|#FFFFFF|#FFFFFF|#1A1A1A|HighlightText'
    'Card|#FFFFFF|#F8F8F7|#2B2D32|Window'
    'Bar|#E6E6E6|#E9E9E8|#18191B|Window'
    'Split|#D6D6D6|#8A8A88|#7D828A|WindowText'
    'Thumb|#C1C1C1|#8A8A88|#7D828A|ControlText'
    'CloseBg|#C42B1C|#C42B1C|#C42B1C|Highlight'
    'CloseFg|#FFFFFF|#FFFFFF|#FFFFFF|HighlightText'
    'Hover|#00000000|#14000000|#1FFFFFFF|Transparent'
    'Pressed|#00000000|#29000000|#33FFFFFF|Transparent'
)
#endregion
