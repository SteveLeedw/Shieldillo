<p align="center">
  <img src="docs/images/logo.png" width="96" alt="Shieldillo logo">
</p>

<h1 align="center">Shieldillo</h1>

<p align="center">
  <b>The security check your antivirus doesn't do.</b><br>
  Shows what is risky on your Windows PC in plain language, fixes it with one button, and lets you undo every change.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011-0a2540" alt="Windows 10 / 11">
  <img src="https://img.shields.io/badge/status-pre--release-f5b301" alt="pre-release">
  <img src="https://img.shields.io/badge/language-C%23%20%C2%B7%20.NET%20Framework%204.8-512bd4" alt="C# · .NET Framework 4.8">
  <img src="https://img.shields.io/badge/UI-English%20%C2%B7%20%ED%95%9C%EA%B5%AD%EC%96%B4-2ea44f" alt="English · 한국어">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <a href="https://github.com/SteveLeedw/Shieldillo/actions/workflows/build.yml"><img src="https://github.com/SteveLeedw/Shieldillo/actions/workflows/build.yml/badge.svg" alt="build and self-tests"></a>
</p>

<p align="center">
  <a href="https://github.com/SteveLeedw/Shieldillo/releases"><b>Download</b></a> ·
  <a href="#before-you-download">Before you download</a> ·
  <a href="#how-it-is-built">How it is built</a> ·
  <a href="#build-it-yourself">Build it yourself</a> ·
  <a href="#feedback">Feedback</a> ·
  <a href="#한국어">한국어</a>
</p>

<p align="center">
  <img src="docs/images/demo.gif" width="760" alt="Shieldillo: quick scan with a score, review one by one, fix with one button, antivirus records in plain words (sample data)">
  <br><sub>Scan, review one by one, fix or skip. Screens shown with sample data.</sub>
</p>

Shieldillo is **not an antivirus**. Keep your antivirus on; Shieldillo works next to it. This is a **pre-release test build**, and we are looking for people to try it and tell us what was confusing. The full source is in this repository under the MIT license.

## Why use it

An antivirus blocks known malware. It does not tell you that Remote Desktop is open, that an unsigned program starts with Windows, or that a scan of your ID card is sitting in Downloads. Shieldillo covers that gap.

| | What you get |
|---|---|
| **One score, plain words** | Checks PC settings, startup entries, browser extensions and security programs, then lists what is dangerous and what needs attention. |
| **Review one by one** | Each finding explains what it is, what is recommended, and exactly what will change if you fix it. |
| **Fix and undo** | One button to fix. Every fix is recorded, and the Undo center puts things back. |
| **Personal data scan** | Finds ID numbers, card numbers and similar data inside documents. Numbers are shown masked and never stored. |
| **Move log** | Records where files containing personal data were copied or moved, such as USB drives and cloud-sync folders. |
| **Real-time watch** (optional) | Tells you about new startup entries and personal-data files on the move. It never blocks anything from running. |

<p align="center">
  <img src="docs/images/review.png" width="640" alt="Review one by one: what it is, what is recommended, what changes if you fix it (sample data)">
  <br><sub>Review one by one: every finding says what changes and how to undo it</sub>
</p>

## Quick start

1. Download `Shieldillo-0.19.2.zip` from [Releases](https://github.com/SteveLeedw/Shieldillo/releases).
2. Unzip it and run `Shieldillo.exe`. There is no installer.
3. Press **Quick scan** (1–3 minutes), then **Review one by one**.

Requirements: Windows 10 or 11. .NET Framework 4.8 is already part of Windows. Switch between English and 한국어 with the language button at the bottom of the left menu.

Prefer not to run a downloaded `.exe`? [Build it yourself](#build-it-yourself) from the source in about a minute.

## Before you download

**The executable is not code-signed yet**, so expect three things.

- Your browser may warn that the file "isn't commonly downloaded".
- On first run Windows shows "Windows protected your PC". Click **More info** → **Run anyway**.
- **Some antivirus engines flag it as malicious. This is a false positive.** On VirusTotal (2026-12-30, version 0.19.2), 15 of 63 engines flagged it, among them BitDefender, Avast, AVG and Avira. Microsoft Defender, AhnLab V3, Kaspersky, ESET, Symantec, Sophos, McAfee, TrendMicro, Malwarebytes and CrowdStrike did not. Reports to these vendors as false positives are under way.

<details>
<summary>Which engines flag it, and why</summary>

- Seven of the engines share the BitDefender engine (BitDefender, ALYac, Emsisoft, GData, VIPRE, eScan, Arcabit) and report the same generic name, `Gen:Variant.Yogi`. Avast and AVG report `Win32:MalwareX-gen`, Avira and WithSecure `TR/W32.MalwareX`. The others are Cynet, VBA32, Tamiza and CTX.
- Version 0.19.1 was flagged by 10 of 65 on 2026-12-29; the Avast and Avira verdicts are new with 0.19.2.
- These are "looks like this family" verdicts, not a match for a specific piece of malware. The likely reason: an unsigned program that reads Microsoft Defender settings and browser profiles looks suspicious to a generic model, and that is exactly what a security check tool has to do.
- VirusTotal reports: [0.19.2 exe (uploaded as .7z)](https://www.virustotal.com/gui/file/5788c1ee4abefbdcb58da2a4df14d2b9e7e43d9d68097d853ab10c064a31080b), [0.19.1 zip](https://www.virustotal.com/gui/file/786e5302057b87473a56c7f82de1cba77321ea825153ab47590c26a9e983254d)
- Every commit is built from this source on a GitHub Windows machine and scanned there on demand with Microsoft Defender using the day's signatures. See the [build runs](https://github.com/SteveLeedw/Shieldillo/actions/workflows/build.yml).
- The source is here, so you can read what the program does or build the `.exe` yourself.
- Code signing is on the roadmap.

</details>

**If your antivirus blocks or removes Shieldillo, do not force it.** Tell us which antivirus said what, with the ["my antivirus blocked it" form](https://github.com/SteveLeedw/Shieldillo/issues/new?template=antivirus.yml) or in the [survey](#feedback). That is a test result we need.

## What it does not do

- **Sends nothing by itself.** Feedback leaves your PC only when you paste and submit it yourself. The only code that talks to the internet is [`src/Windows/HashLookupHttp.cs`](src/Windows/HashLookupHttp.cs), an optional hash reputation lookup that is off by default and runs only when you press the button and confirm.
- **Read-only scans.** Nothing is changed unless you press a button.
- **No drivers, no hooks, no hidden scripts, no self-protection.**
- **No personal details in logs.** File names, folders, user name, PC name and found numbers are never written to the usage log or the feedback text.

## How it is built

About 30,900 lines of C# in 93 files, compiled with the C# compiler that ships with Windows. **No third-party libraries and no NuGet packages**, so the whole program is one `.exe` plus plain-text config files.

| Layer | Files | What lives there |
|---|---|---|
| `Core` | 35 | Pure logic with no Windows calls, so it can be tested anywhere: scoring rules, heuristics, personal-data patterns with checksum validation, document text extraction, the undo journal, incident grouping, the usage log, and the English/Korean string table (about 1,900 entries). |
| `Windows` | 16 | Everything that touches the OS: registry and startup entries, Authenticode signatures, Windows Security Center, event logs, browser profiles, hardening settings, elevation. |
| `Engine` | 8 | The workers that tie the two together: scanner, auditor, personal-data scanner, real-time guard, remedy and action center. |
| `App` | 34 | WinForms UI (12 pages, custom-drawn theme), command-line modes, and the built-in test suite. |

Design choices worth knowing:

- **611 built-in self-tests.** Run `Shieldillo.exe --selftest` to execute them on your own PC; the result is written to `selftest-result.txt` in the current folder (test names are in Korean). Fix-and-undo and move tracking have their own end-to-end tests (`--action-test`, `--track-test`).
- **Every fix saves the previous value to disk**, so the Undo center can restore it later, even after a restart.
- **Detection rules are plain text** in `config\detect-rules.txt`. You can read exactly what the scanner looks for, and edit it.
- **Personal data is validated, not just pattern-matched.** Card numbers must pass the Luhn check, Korean resident numbers their date and check-digit rules, and so on, to keep false positives down. Found values are masked before they reach the UI.
- **The UI checks itself.** `--ui-check` renders every page in both languages (optionally at a simulated display scale) and reports clipped text or overlapping controls.
- **The usage log is local and readable**: one line per event (`time|session|kind|name|values`), using only the program's own page and button names. Turn it off on the Environment page and the file is deleted.

### Where to start reading

| If you want to see… | Open |
|---|---|
| How a finding becomes a score | [`src/Core/AuditRules.cs`](src/Core/AuditRules.cs), [`src/Engine/Auditor.cs`](src/Engine/Auditor.cs) |
| What the file scanner looks for | [`bin/config/detect-rules.txt`](bin/config/detect-rules.txt), [`src/Core/Heuristics.cs`](src/Core/Heuristics.cs), [`src/Engine/Scanner.cs`](src/Engine/Scanner.cs) |
| How personal data is recognised and masked | [`src/Core/PiiRules.cs`](src/Core/PiiRules.cs), [`src/Core/DocText.cs`](src/Core/DocText.cs) |
| How a fix is applied and undone | [`src/Core/SettingFix.cs`](src/Core/SettingFix.cs), [`src/Engine/Remedy.cs`](src/Engine/Remedy.cs), [`src/Engine/ActionCenter.cs`](src/Engine/ActionCenter.cs) |
| What the real-time watch does | [`src/Engine/Guard.cs`](src/Engine/Guard.cs), [`src/Core/PiiTrack.cs`](src/Core/PiiTrack.cs) |
| What goes into the usage log and the feedback text | [`src/Core/UsageLog.cs`](src/Core/UsageLog.cs), [`src/Core/Feedback.cs`](src/Core/Feedback.cs) |
| The tests | [`src/App/SelfTest.cs`](src/App/SelfTest.cs) to `SelfTest9.cs` |
| The UI | [`src/App/MainForm.cs`](src/App/MainForm.cs) and the `MainForm.*.cs` pages, [`src/App/Theme.cs`](src/App/Theme.cs) |

Two things that may look odd at first:

- [`src/Core/DefaultRules.cs`](src/Core/DefaultRules.cs) holds the default detection rules as Base64. The readable text is [`bin/config/detect-rules.txt`](bin/config/detect-rules.txt). The rules name commands that malware uses, and if they sat in the `.exe` as plain text the scanner would flag its own file.
- Code comments and test names are in Korean. The UI strings are Korean in the code and are translated through the table in [`src/Core/I18n.Strings.cs`](src/Core/I18n.Strings.cs).

## Build it yourself

You need Windows 10 or 11 and nothing else. The C# compiler (`csc.exe`) that ships with .NET Framework 4.x is enough; Visual Studio is not required.

```bat
git clone https://github.com/SteveLeedw/Shieldillo.git
cd Shieldillo
build.cmd
```

`build.cmd` writes `bin\Shieldillo.exe` next to the `bin\config` folder. Then:

| Command | What it does |
|---|---|
| `run.cmd` | Builds if needed and starts the program |
| `selftest.cmd` | Builds, runs the built-in self-tests and opens the result |
| `action-test.cmd` | Undo-center test: quarantines and restores a harmless temp file, allows and un-allows, turns a made-up startup entry off and on |
| `track-test.cmd` | Move-tracking test with made-up documents in a work folder |
| `pii-test.cmd` | Scans the made-up documents in `pii-test` |
| `ui-check.cmd` | Renders every page in both languages and reports layout problems |

A build of your own will not have the same SHA-256 as the release file, because the compiler stamps each build.

To try the UI without touching your real settings and records: `bin\Shieldillo.exe --data C:\some\empty\folder`.

Contributions are welcome. Open an [issue](https://github.com/SteveLeedw/Shieldillo/issues) first for anything larger than a small fix. Version history is in [CHANGELOG.md](CHANGELOG.md).

## Roadmap

- Code signing, and following up the false-positive reports until the vendors clear them
- Administrator-rights fixes tested in a virtual machine (see below)
- Windows 10 and English-language Windows test passes
- Lower memory use during the first personal-data inventory

## What has and has not been verified

**Verified** (0.19.2 on a Windows 11 laptop running AhnLab V3; up to 0.18.0 also on a Windows 11 PC running Microsoft Defender)

- 611 self-tests pass; the fix-and-undo test (8 steps) and the move-tracking test (8 steps) pass.
- A fresh clone builds on a GitHub-hosted Windows machine with nothing installed for it, and the 611 self-tests pass there too. An on-demand Microsoft Defender scan of that build finds nothing.
- UI in Korean and English at 150% display scale (real screen) and 125% (simulated).
- Feedback path end to end (checked with 0.19.1): copy in the program → paste into the survey → submit → response recorded.

**Not verified**

- Fixing and undoing PC settings **with administrator rights**. **Please do not use "Restart as administrator" to apply fixes yet.**
- 0.19.x has not been run on an ordinary PC with Microsoft Defender's real-time protection on (only the on-demand scan above), nor at 100% display scale.
- Windows 10 and English-language Windows.
- On a PC with a very large number of documents, the first personal-data inventory can use more than 400 MB of memory.

## Feedback

In the program: **Environment** → **Send feedback** → **Open feedback page**. It copies the feedback text and opens the survey; paste with Ctrl+V and press Submit. No name or e-mail is collected, and you can read everything before it is sent.

- Survey: <https://docs.google.com/forms/d/e/1FAIpQLSekaUeVKZeDGUcIv5c9K5LXKr9vdCxCl1HUH3oD--QGx9Bgtg/viewform>
- Could not even run it? Go straight to the survey and say so.
- First impressions and questions: [Discussions](https://github.com/SteveLeedw/Shieldillo/discussions).
- Bugs, wrong findings and ideas: [Issues](https://github.com/SteveLeedw/Shieldillo/issues/new/choose). Korean or English.
- Want to help with the code? See [CONTRIBUTING.md](CONTRIBUTING.md).

If Shieldillo was useful, a ⭐ helps other people find it.

## File hashes

| File | SHA-256 |
|---|---|
| `Shieldillo.exe` (0.19.2) | `f434bf61184dadbb664d585757c429bbe557f1aaab0731f03f0a9002fe7083c3` |
| `Shieldillo-0.19.2.zip` | `38e9f2b5bea932cf25fc1a2cbed89daf365de2bda21391bffc59b53698cea520` |
| `Shieldillo.exe` (0.19.1) | `170f30514c3302194d8131409e54b3a66b8d0d6a62a904f4f57f647e36fcf0d6` |
| `Shieldillo-0.19.1.zip` | `786e5302057b87473a56c7f82de1cba77321ea825153ab47590c26a9e983254d` |

## License

[MIT](LICENSE). The bundled Pretendard font is under the SIL Open Font License 1.1; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

---

## 한국어

**백신이 해 주지 않는 보안 점검.** PC에서 무엇이 위험한지 쉬운 말로 보여 주고, 버튼 하나로 고치고, 고친 것은 언제든 되돌립니다.

Shieldillo는 **백신이 아닙니다.** 백신은 켜 두고 함께 쓰는 도구입니다. 지금은 써 볼 분을 찾는 **시험판(Pre-release)** 입니다. 소스 전체가 이 저장소에 MIT 라이선스로 공개되어 있습니다.

<p align="center">
  <img src="docs/images/overview-ko.png" width="760" alt="점검 화면: 종합 점수와 발견한 항목 목록(예시 데이터)">
  <br><sub>점검 화면 (예시 데이터)</sub>
</p>

### 왜 쓰나

백신은 알려진 악성코드를 막습니다. 하지만 원격 데스크톱이 열려 있다거나, 서명 없는 프로그램이 Windows와 함께 시작된다거나, 신분증 사본이 다운로드 폴더에 있다는 것은 알려 주지 않습니다. Shieldillo는 그 빈자리를 봅니다.

| | 해 주는 일 |
|---|---|
| **점수 하나, 쉬운 말** | PC 설정, 자동 실행, 브라우저 확장, 보안 프로그램을 살펴보고 위험한 것과 주의할 것을 보여 줍니다. |
| **하나씩 살펴보기** | 항목마다 무엇인지, 무엇을 권하는지, 고치면 정확히 무엇이 바뀌는지 설명합니다. |
| **조치와 되돌리기** | 버튼 하나로 고칩니다. 고친 것은 모두 기록하고, '조치·복구' 화면에서 되돌립니다. |
| **개인정보 검사** | 문서 속 주민등록번호·카드 번호 같은 것을 찾습니다. 번호는 가려서 보여 주고 저장하지 않습니다. |
| **이동 기록** | 개인정보가 든 파일이 USB나 클라우드 동기화 폴더 등 어디로 복사되고 옮겨졌는지 기록합니다. |
| **실시간 감시**(선택) | 새로 생긴 자동 실행, 개인정보 파일의 이동을 알려 줍니다. 실행을 가로막지는 않습니다. |

### 바로 써 보기

1. [Releases](https://github.com/SteveLeedw/Shieldillo/releases)에서 `Shieldillo-0.19.2.zip`을 받습니다.
2. 압축을 풀고 `Shieldillo.exe`를 실행합니다. 설치는 없습니다.
3. **[빠른 검사]**(1~3분)를 누른 뒤 **[하나씩 살펴보기]** 를 누릅니다.

Windows 10·11에서 동작합니다. .NET Framework 4.8은 Windows에 이미 들어 있습니다. 압축을 풀면 나오는 `처음 받으신 분께.txt`에 해 볼 것 세 가지와 의견 보내는 법이 있습니다.

받은 `.exe`를 실행하기 꺼려지면 소스로 [직접 빌드](#직접-빌드하기)할 수 있습니다. 1분쯤 걸립니다.

### 받기 전에 알아 둘 것

**아직 코드 서명이 없습니다.** 그래서 세 가지 일이 생길 수 있습니다.

- 브라우저가 "일반적으로 다운로드되지 않는 파일"이라고 경고합니다.
- 처음 실행할 때 "Windows의 PC 보호" 창이 뜹니다. [추가 정보] → [실행]을 누르면 열립니다.
- **일부 백신이 악성으로 잘못 판정합니다.** 2026-12-30 VirusTotal 검사(0.19.2)에서 63곳 중 15곳이 판정했고, 그중에 BitDefender, 알약, Avast, AVG, Avira가 있습니다. Microsoft Defender, AhnLab V3, Kaspersky, ESET, Symantec, Sophos, McAfee, TrendMicro, Malwarebytes, CrowdStrike는 판정하지 않았습니다. 백신 회사에 오탐 신고를 진행하고 있습니다.

<details>
<summary>어느 백신이, 왜 잡나</summary>

- 7곳은 BitDefender 엔진을 함께 쓰는 곳(BitDefender, **알약**, Emsisoft, GData, VIPRE, eScan, Arcabit)이고 같은 포괄 이름 `Gen:Variant.Yogi`로 잡습니다. Avast와 AVG는 `Win32:MalwareX-gen`, Avira와 WithSecure는 `TR/W32.MalwareX`로 잡습니다. 나머지는 Cynet, VBA32, Tamiza, CTX입니다.
- 0.19.1은 2026-12-29에 65곳 중 10곳이었습니다. Avast와 Avira 쪽 판정은 0.19.2에서 새로 나왔습니다.
- 특정 악성코드와 일치한다는 뜻이 아니라 "이런 부류와 닮았다"는 판정입니다. 서명 없는 프로그램이 Defender 설정과 브라우저 프로필을 들여다보기 때문으로 보입니다. 보안 점검 도구가 해야 하는 일 그대로입니다.
- VirusTotal 결과: [0.19.2 실행 파일(.7z로 올림)](https://www.virustotal.com/gui/file/5788c1ee4abefbdcb58da2a4df14d2b9e7e43d9d68097d853ab10c064a31080b), [0.19.1 ZIP](https://www.virustotal.com/gui/file/786e5302057b87473a56c7f82de1cba77321ea825153ab47590c26a9e983254d)
- 커밋할 때마다 GitHub의 Windows 서버가 이 소스로 빌드하고, 그날 정의 파일로 갱신한 Microsoft Defender로 검사합니다. [빌드 기록](https://github.com/SteveLeedw/Shieldillo/actions/workflows/build.yml)에서 볼 수 있습니다.
- 소스가 공개되어 있으니 무엇을 하는 프로그램인지 직접 읽어 보거나 `.exe`를 직접 빌드할 수 있습니다.
- 코드 서명은 뒤에 할 일로 잡아 두었습니다.

</details>

**백신이 막거나 지우면 억지로 풀지 마세요.** 어떤 백신이 뭐라고 했는지만 ["백신이 막음" 양식](https://github.com/SteveLeedw/Shieldillo/issues/new?template=antivirus.yml)이나 [설문지](#의견-보내기)에 적어 주시면 됩니다. 그것도 꼭 필요한 시험 결과입니다.

### 하지 않는 것

- **스스로 보내는 것이 없습니다.** 의견은 쓰는 분이 직접 붙여 넣고 제출할 때만 나갑니다. 인터넷과 통신하는 코드는 [`src/Windows/HashLookupHttp.cs`](src/Windows/HashLookupHttp.cs) 하나뿐이고, 기본으로 꺼져 있는 선택 기능(해시 평판 조회)이라 버튼을 누르고 승인할 때만 동작합니다.
- **검사는 읽기만 합니다.** 무언가를 바꾸는 일은 버튼을 눌렀을 때만 일어납니다.
- **드라이버 설치, 다른 프로그램에 끼어들기, 창을 숨긴 스크립트 실행, 자기 보호를 하지 않습니다.**
- **기록에 개인 정보가 없습니다.** 파일 이름, 폴더, 사용자 이름, PC 이름, 찾은 번호를 사용 기록이나 의견 글에 넣지 않습니다.

### 어떻게 만들었나

C# 코드 약 30,900줄, 파일 93개입니다. Windows에 들어 있는 C# 컴파일러로 빌드하고, **외부 라이브러리와 NuGet 패키지를 쓰지 않습니다.** 그래서 프로그램 전체가 `.exe` 하나와 텍스트 설정 파일뿐입니다.

| 층 | 파일 | 들어 있는 것 |
|---|---|---|
| `Core` | 35 | Windows를 부르지 않는 순수한 로직. 점수 규칙, 휴리스틱, 검증 번호까지 확인하는 개인정보 규칙, 문서 글자 추출, 되돌리기 기록, 사건 묶기, 사용 기록, 한국어·영어 문구 표(약 1,900개). |
| `Windows` | 16 | 운영체제를 만지는 부분. 레지스트리와 자동 실행, 디지털 서명 확인, Windows 보안 센터, 이벤트 로그, 브라우저 프로필, 보안 설정, 권한 상승. |
| `Engine` | 8 | 둘을 엮어 일하는 부분. 검사기, 점검기, 개인정보 검사기, 실시간 감시, 조치와 복구. |
| `App` | 34 | 화면 12개(직접 그린 테마), 명령줄 모드, 내장 시험. |

알아 둘 만한 설계:

- **자가 진단 611개가 들어 있습니다.** `Shieldillo.exe --selftest`로 내 PC에서 직접 돌려 볼 수 있습니다(결과는 실행한 폴더의 `selftest-result.txt`). 조치·복구와 이동 추적은 끝에서 끝까지 해 보는 시험이 따로 있습니다(`--action-test`, `--track-test`).
- **고칠 때마다 원래 값을 파일에 적어 둡니다.** 그래서 다시 켠 뒤에도 '조치·복구'에서 되돌릴 수 있습니다.
- **탐지 규칙은 텍스트 파일입니다**(`config\detect-rules.txt`). 무엇을 찾는지 그대로 읽을 수 있고 고칠 수도 있습니다.
- **개인정보는 모양만 보지 않고 검증합니다.** 카드 번호는 Luhn 검사, 주민등록번호는 날짜와 검증 번호 규칙까지 맞아야 잡아서 오탐을 줄입니다. 찾은 값은 화면에 가기 전에 가립니다.
- **화면도 스스로 점검합니다.** `--ui-check`가 모든 화면을 두 언어로(원하면 다른 배율인 것처럼) 그려 보고 잘린 글자나 겹친 단추를 알려 줍니다.
- **사용 기록은 이 PC에만 있고 읽을 수 있습니다.** 한 줄에 사건 하나(`시각|순번|종류|이름|값`)이고, 이 프로그램의 화면·단추 이름만 씁니다. '환경' 화면에서 끄면 파일도 지웁니다.

어디부터 읽으면 좋은지는 위의 [Where to start reading](#where-to-start-reading) 표에 있습니다. 코드의 주석과 시험 이름은 한국어입니다.

`src/Core/DefaultRules.cs`는 기본 탐지 규칙을 Base64로 담은 파일입니다. 읽을 수 있는 글은 `bin/config/detect-rules.txt`에 있습니다. 규칙에는 악성코드가 쓰는 명령 이름이 들어 있어서, `.exe`에 그대로 넣으면 이 프로그램이 자기 파일을 의심 파일로 잡기 때문입니다.

### 직접 빌드하기

Windows 10·11만 있으면 됩니다. .NET Framework 4.x에 들어 있는 C# 컴파일러(`csc.exe`)로 빌드하므로 Visual Studio가 필요 없습니다.

```bat
git clone https://github.com/SteveLeedw/Shieldillo.git
cd Shieldillo
build.cmd
```

`bin\Shieldillo.exe`가 만들어집니다. `run.cmd`는 실행, `selftest.cmd`는 자가 진단, `action-test.cmd`·`track-test.cmd`·`pii-test.cmd`·`ui-check.cmd`는 각 시험을 돌립니다. 직접 빌드한 파일의 SHA-256은 배포 파일과 같지 않습니다(컴파일러가 빌드마다 표시를 남깁니다).

평소 설정과 기록을 건드리지 않고 화면을 써 보려면 `bin\Shieldillo.exe --data C:\빈\폴더`로 실행합니다. 판별 변경 내용은 [CHANGELOG.md](CHANGELOG.md)에 있습니다.

### 확인한 것과 확인하지 못한 것

**확인한 것** (0.19.2는 V3가 켜진 Windows 11 노트북에서. Defender가 켜진 Windows 11 PC에서는 0.18.0까지)

- 자가 진단 611개 통과, 조치·복구 시험 8단계, 이동 추적 시험 8단계.
- GitHub의 Windows 서버에서 소스를 새로 받아 빌드되고, 거기서도 자가 진단 611개가 통과합니다. 그 빌드를 Microsoft Defender로 검사하면 탐지가 없습니다.
- 화면: 한국어·영어, 배율 150%(실제 화면)와 125%(그 배율인 것처럼 만든 창).
- 의견 보내기(0.19.1로 확인): 프로그램에서 복사 → 설문지에 붙여 넣기 → 제출 → 응답 기록까지.

**확인하지 못한 것**

- **관리자 권한으로** PC 설정을 고치고 되돌리기. **'관리자 권한으로 다시 실행'을 눌러 설정을 고치는 것은 아직 권하지 않습니다.**
- 0.19.x를 Defender 실시간 보호가 켜진 보통 PC에서 돌려 보지 못했습니다(위의 검사는 파일을 직접 검사한 것입니다). 배율 100% 화면도 0.19.x로는 확인하지 못했습니다.
- Windows 10, 영어 Windows.
- 문서가 아주 많은 PC에서 처음 '알아 두기'를 할 때 메모리를 400MB 넘게 쓰는 일이 있습니다.

### 의견 보내기

프로그램의 '환경' → [의견 보내기] → [의견 페이지 열기]를 누르면 의견 글을 복사해 두고 설문지를 엽니다. 붙여 넣기 칸에 Ctrl+V 하고 [제출]을 누르면 끝입니다. 이름과 이메일은 받지 않고, 보내기 전에 내용을 전부 읽어 볼 수 있습니다.

- 설문지: <https://docs.google.com/forms/d/e/1FAIpQLSekaUeVKZeDGUcIv5c9K5LXKr9vdCxCl1HUH3oD--QGx9Bgtg/viewform>
- 프로그램을 실행조차 못 했다면 설문지로 바로 가서 그 내용만 적어 주셔도 됩니다.
- 써 본 느낌과 질문은 [Discussions](https://github.com/SteveLeedw/Shieldillo/discussions)에 편하게 적어 주세요.
- 버그, 잘못 잡은 것, 제안은 [Issues](https://github.com/SteveLeedw/Shieldillo/issues/new/choose)에 양식이 있습니다.

도움이 됐다면 ⭐ 하나가 다른 분들이 찾는 데 도움이 됩니다.

### 라이선스

[MIT](LICENSE). 함께 들어 있는 Pretendard 글꼴은 SIL Open Font License 1.1입니다([THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)).
