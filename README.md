# Shieldillo

**백신이 아니라, 백신과 함께 쓰는 Windows 보안 점검 도구입니다.** 지금은 써 볼 분을 찾는 **시험판(Pre-release)** 입니다.

> English summary is at the bottom.

## 무엇을 하나

- **점검과 점수**: PC 설정, 자동 실행, 브라우저 확장, 설치된 보안 프로그램을 살펴보고 위험·주의 항목과 점수를 보여 줍니다.
- **조치와 되돌리기**: 고칠 수 있는 항목은 버튼으로 고치고, '조치·복구' 화면에서 한곳에서 되돌립니다.
- **개인정보 검사**: 문서 속 주민등록번호·카드 번호 같은 것을 찾습니다. 번호는 가려서 보여 주고 저장하지 않습니다.
- **이동 기록**: 개인정보가 든 파일이 어디로 복사되고 옮겨졌는지 기록합니다.
- **실시간 감시**(선택): 켜 두면 새로 생긴 자동 실행, 개인정보 파일의 이동 등을 알려 줍니다. 실행을 가로막는 기능은 없습니다.
- 한국어와 영어 화면.

## 받기

[Releases](https://github.com/SteveLeedw/Shieldillo/releases)에서 `Shieldillo-0.19.1.zip`을 받아 압축을 풀고 `Shieldillo.exe`를 실행합니다. 설치는 없습니다. Windows 10/11, .NET Framework 4.8(Windows에 기본으로 들어 있음).

압축을 풀면 `처음 받으신 분께.txt`가 있습니다. 해 볼 것 세 가지와 의견 보내는 법이 적혀 있습니다.

## 받기 전에 알아 둘 것

**코드 서명이 없습니다.** 그래서 다음 일이 생길 수 있습니다.

- 브라우저가 "일반적으로 다운로드되지 않는 파일"이라고 경고합니다.
- 처음 실행할 때 "Windows의 PC 보호" 창이 뜹니다. [추가 정보] → [실행]을 눌러야 열립니다.
- **일부 백신이 악성으로 잘못 판정합니다.** 2026-12-29에 VirusTotal로 검사한 결과입니다.
  - 악성으로 판정: 65곳 중 9~10곳. BitDefender 엔진을 쓰는 7곳(BitDefender, **알약**, Emsisoft, GData, VIPRE, eScan, Arcabit)이 같은 이름(`Gen:Variant.Yogi`)으로 잡고, 그 밖에 VBA32, Tamiza, CTX.
  - 판정하지 않음: Microsoft Defender, AhnLab V3, Kaspersky, ESET, Symantec, Sophos, Avast, AVG, McAfee, TrendMicro, Malwarebytes 등.
  - [VirusTotal 결과 보기](https://www.virustotal.com/gui/file/786e5302057b87473a56c7f82de1cba77321ea825153ab47590c26a9e983254d)
- 모두 특정 악성코드가 아니라 "이런 부류와 닮았다"는 포괄 판정입니다. 서명 없는 프로그램이 Defender 설정과 브라우저 프로필을 들여다보기 때문으로 보입니다. 보안 점검 도구가 하는 일 그대로입니다.

**백신이 막거나 지우면 억지로 풀지 마세요.** 어떤 백신이 뭐라고 했는지만 아래 설문지에 적어 주시면 됩니다. 그것도 꼭 필요한 시험 결과입니다.

## 하지 않는 것

- 네트워크로 아무것도 보내지 않습니다. 의견은 쓰는 분이 직접 붙여 넣고 제출할 때만 나갑니다.
- 검사는 읽기만 합니다. 무언가를 바꾸는 일은 버튼을 눌렀을 때만 일어납니다.
- 드라이버 설치, 다른 프로그램에 끼어들기, 창을 숨긴 스크립트 실행, 자기 보호를 하지 않습니다.
- 파일 이름, 폴더, 사용자 이름, PC 이름, 찾은 번호를 기록이나 의견 글에 넣지 않습니다.

## 의견 보내기

프로그램의 '환경' → [의견 보내기] → [의견 페이지 열기]를 누르면 의견 글을 복사해 두고 설문지를 엽니다. 붙여 넣기 칸에 Ctrl+V 하고 [제출]을 누르면 끝입니다. 이름과 이메일은 받지 않습니다.

- 설문지: <https://docs.google.com/forms/d/e/1FAIpQLSekaUeVKZeDGUcIv5c9K5LXKr9vdCxCl1HUH3oD--QGx9Bgtg/viewform>
- 프로그램을 실행조차 못 했다면 위 주소로 바로 가서 그 내용만 적어 주셔도 됩니다.
- 버그는 이 저장소의 [Issues](https://github.com/SteveLeedw/Shieldillo/issues)에 올려도 됩니다.

## 확인한 것과 확인하지 못한 것

**확인한 것** (0.19.1은 V3가 켜진 Windows 11 노트북에서. Defender가 켜진 Windows 11 PC에서는 0.18.0까지)

- 자가 진단 611개 통과, 조치·복구 시험 8단계, 이동 추적 시험 8단계.
- 화면: 한국어·영어, 배율 150%(실제 화면)와 125%(그 배율인 것처럼 만든 창).
- 의견 보내기: 프로그램에서 복사 → 설문지에 붙여 넣기 → 제출 → 응답 기록까지.

**확인하지 못한 것**

- 관리자 권한으로 PC 설정을 고치고 되돌리기. 관리자 권한으로 시험하지 못했습니다. **'관리자 권한으로 다시 실행'을 눌러 설정을 고치는 것은 권하지 않습니다.**
- 0.19.1을 Defender가 켜진 PC에서 돌려 보지 못했습니다. 배율 100% 화면도 이 판으로는 확인하지 못했습니다.
- Windows 10, 영어 Windows.
- 문서가 아주 많은 PC에서 처음 '알아 두기'를 할 때 메모리를 400MB 넘게 쓰는 일이 있습니다.

## 파일 지문

`Shieldillo.exe` (0.19.1) SHA-256
`170f30514c3302194d8131409e54b3a66b8d0d6a62a904f4f57f647e36fcf0d6`

`Shieldillo-0.19.1.zip` SHA-256
`786e5302057b87473a56c7f82de1cba77321ea825153ab47590c26a9e983254d`

## 소스

소스는 아직 공개하지 않았습니다. C#(.NET Framework 4.8, WinForms)로 만들었고, 외부 라이브러리를 쓰지 않습니다.

---

## English summary

Shieldillo is a **Windows security check tool to use alongside your antivirus — it is not an antivirus**. This is a **pre-release test build**.

- Checks PC settings, startup entries, browser extensions and security programs; shows a score; fixes what it can and lets you undo from one place.
- Scans documents for personal data (numbers are masked and never stored) and logs where such files are copied or moved.
- Korean and English UI. No installer: unzip and run `Shieldillo.exe` (Windows 10/11).

**Before you download**

- The executable is **not code-signed**. Your browser and Windows SmartScreen will warn you.
- **Some antivirus engines flag it (false positive).** On VirusTotal (2026-12-29) 9–10 of 65 engines flagged it with generic names — seven of them share the BitDefender engine (`Gen:Variant.Yogi`). Microsoft Defender, AhnLab V3, Kaspersky, ESET, Symantec, Sophos and others did not. If your antivirus blocks or removes it, do not force it — just tell us which antivirus said what.
- Fixing PC settings **with administrator rights has not been tested**. Please do not use "Restart as administrator" to apply fixes yet.

**What it does not do**: it sends nothing over the network by itself, scans are read-only, and it installs no drivers, hooks or hidden scripts.

**Feedback**: Environment → "Send feedback" → "Open feedback page", paste with Ctrl+V and submit. No name or e-mail is collected. Bugs can also go to [Issues](https://github.com/SteveLeedw/Shieldillo/issues).
