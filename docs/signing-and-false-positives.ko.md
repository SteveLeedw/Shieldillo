# 서명과 오탐 신고 안내 (Shieldillo 0.11.0)

코드 서명과 오탐 신고는 **배포하는 사람의 이름**으로 해야 하는 일이라 프로그램이 대신 해 줄 수 없습니다. 이 문서는 그때 그대로 쓸 수 있는 순서와 문안입니다.

## 1. 코드 서명

### 무엇에 서명하나

- **`bin\Shieldillo.exe` 하나입니다.** 지금 배포물에서 실행되는 파일은 이것뿐입니다(글꼴과 아이콘은 exe 안에 들어 있고, `config` 폴더의 규칙 파일은 글 파일이라 서명 대상이 아닙니다).
- 나중에 설치 프로그램(setup.exe·msi)을 만들면 **설치 프로그램과 그 안의 exe 둘 다** 서명합니다. 겉만 서명하면 설치된 exe는 서명이 없는 채로 남습니다.
- 서명은 파일의 지문에 붙으므로 **빌드할 때마다 다시** 해야 합니다. 한 글자만 고쳐도 이전 서명은 쓸 수 없습니다.
- 소스 ZIP, 읽어보기, `.cmd` 파일은 서명하지 않습니다. ZIP은 받는 사람이 확인할 수 있게 SHA-256을 함께 적어 둡니다.
- 서명에 들어가는 이름은 인증서를 받은 사람(또는 회사)의 법적 이름입니다. 프로그램 이름 'Shieldillo'가 아니라 게시자 이름이 Windows 경고 창에 나옵니다.

서명이 없으면 내려받은 사람마다 "Windows의 PC 보호"(SmartScreen) 창을 보게 되고, 백신의 추정 탐지에도 더 잘 걸립니다.

| 방법 | 누가 받을 수 있나 | 특징 |
|---|---|---|
| Microsoft Artifact Signing (이전 이름 Trusted Signing), Public Trust | 개인 개발자는 미국·캐나다 거주자. 조직은 미국·캐나다·EU·영국·한국 등 | 인증서를 직접 보관하지 않음. Azure 구독이 필요하고 월 요금이 나감. 신원 확인(신분증)이 있음 |
| OV 코드 서명 인증서 (DigiCert, Sectigo, SSL.com 등) | 개인·법인 | 하드웨어 토큰이나 클라우드 HSM에 보관. 연 단위 구매 |
| EV 코드 서명 인증서 | 법인 | 심사가 가장 엄격함 |

- 개인 자격은 Azure 결제 계정의 유형이 '개인(Individual)'이어야 하고, 인증서에는 결제 계정의 법적 이름과 주소가 들어갑니다. 신청 전에 그 정보가 맞는지 확인해야 합니다.
- 요금과 자격 조건은 바뀌므로 신청 직전에 Microsoft 문서(learn.microsoft.com/azure/artifact-signing)에서 다시 확인하세요.

### 빌드에 서명 붙이기

1. Windows SDK를 설치합니다(`signtool.exe`가 들어 있습니다).
2. `sign.example.cmd`를 `sign.cmd`로 복사하고 자기 인증서에 맞게 고칩니다.
3. `build.cmd`를 실행하면 빌드 뒤에 `sign.cmd`가 불리고, `build-log.txt`에 `[SIGN OK]` 또는 `[SIGN FAILED]`가 적힙니다.
4. `signtool verify /pa /v bin\Shieldillo.exe`로 확인합니다. 타임스탬프(`/tr`, `/td SHA256`)를 꼭 붙여야 인증서가 만료된 뒤에도 서명이 유효합니다.

서명한 뒤에는 exe의 해시가 바뀌므로 `읽어보기.txt`의 SHA-256과 오탐 신고도 서명한 파일 기준으로 다시 해야 합니다. **서명 → 해시 기록 → 오탐 신고** 순서가 맞습니다.

## 2. 오탐 신고

VirusTotal은 여러 백신의 결과를 모아 보여 줄 뿐이라 VirusTotal에 요청해서 결과를 지울 수는 없습니다. 탐지한 백신 회사마다 따로 신고해야 합니다.

1. 배포할 exe(서명했다면 서명한 파일)를 VirusTotal에 올려 탐지한 엔진 이름과 진단명을 적어 둡니다.
2. 엔진별 신고 창구는 VirusTotal의 공식 목록에서 찾습니다: https://docs.virustotal.com/docs/false-positive-contacts
   - Microsoft Defender는 https://www.microsoft.com/wdsi/filesubmission 에서 'Software developer'로 제출합니다.
   - AhnLab V3는 안랩 홈페이지(ahnlab.com)에 로그인한 뒤 고객지원의 위협 문의에서 파일을 제출합니다(영문 메뉴 기준 Support > Threat Inquiry > Submit Suspicious Files. 한국어 메뉴 이름은 직접 확인하지 못했습니다).
3. 아래 문안에 파일 해시, VirusTotal 주소, 진단명을 채워 보냅니다. 파일을 첨부하라고 하면 exe와 소스 ZIP을 함께 보냅니다.
4. 처리되면 VirusTotal에서 '다시 분석'을 눌러 결과가 빠졌는지 확인합니다. 새 버전을 낼 때마다 해시가 바뀌므로 다시 해야 할 수 있습니다(서명이 있으면 훨씬 덜합니다).

### 신고 문안 (영문)

```
Subject: False positive report - Shieldillo <version> (<detection name>)

Hello,

Your product detects our program as "<detection name>". We believe this is a false positive and ask you to review it.

Program:      Shieldillo <version> - a Windows security check tool (reads security settings, startup entries,
              browser extensions and event logs; fixes settings only when the user presses a button)
File:         Shieldillo.exe
SHA-256:      <sha256 of the exe>
VirusTotal:   <link to the VirusTotal report>
Built with:   C# / .NET Framework 4.8 (WinForms), compiled with csc.exe. Not packed or obfuscated.

Why it may look suspicious:
 - It reads autorun registry keys, running processes, scheduled tasks and services, like a system inspection tool.
 - It contains detection rule strings (names of attack techniques and command patterns) that it searches for.
 - It can move files into its own quarantine folder and change eight security settings, only on user request,
   and every change can be undone from the program.

What it does not do:
 - No hidden or encoded PowerShell, no injection, no persistence, no self-update, no download of code.
 - No network traffic by default. An optional feature, off by default, sends only SHA-256 values of suspicious
   files to CIRCL hashlookup after the user confirms.

The full source code is available on request / attached.

Thank you,
<name> <contact>
```

### 신고 문안 (국문, 안랩용)

```
제목: 오진 신고 - Shieldillo <버전> (<진단명>)

V3에서 저희 프로그램을 "<진단명>"으로 진단합니다. 오진으로 판단되어 검토를 요청드립니다.

- 프로그램: Shieldillo <버전> (Windows 보안 점검 도구. PC 보안 설정, 자동 실행, 브라우저 확장, 이벤트 로그를 읽어 보여 주고, 사용자가 버튼을 누를 때만 설정을 고칩니다.)
- 파일: Shieldillo.exe / SHA-256: <해시>
- 제작: C# / .NET Framework 4.8, 패킹·난독화 없음
- 의심받을 수 있는 이유: 자동 실행 레지스트리·프로세스·서비스를 읽고, 탐지 규칙 문자열(공격 기법 이름, 명령 패턴)을 포함하며, 사용자 요청 시 파일을 격리하고 보안 설정 8개를 바꿉니다(모두 되돌리기 가능).
- 하지 않는 일: 숨긴 PowerShell, 인젝션, 자동 실행 등록, 자동 업데이트, 코드 내려받기 없음. 기본 상태에서 네트워크 통신 없음(선택 기능을 켜고 승인하면 의심 파일의 SHA-256만 CIRCL hashlookup에 조회).

소스 코드를 첨부합니다.
```

## 3. 조치 시험 (Windows Sandbox)

`drill.cmd`를 두 번 누르면 Windows Sandbox가 열리고, 그 안에서 조치 8개를 실제로 시험한 뒤 스스로 닫힙니다. 결과는 `drill-out\drill-result.txt`에 남습니다.

- Windows Sandbox가 꺼져 있으면 `drill.cmd`가 켜는 방법을 알려 주고 끝납니다.
  켜는 곳: 제어판 → 프로그램 → Windows 기능 켜기/끄기 → 'Windows Sandbox' 체크 → 다시 시작. (Windows 10/11 Pro·Enterprise·Education에서만 됩니다.)
- 시험은 Sandbox 안에서만 돌아갑니다. 실제 PC에서 `Shieldillo.exe --fix-drill`을 직접 실행하면 아무것도 바꾸지 않고 거부합니다.
- 새 버전을 낼 때마다 한 번 돌려서 '통과 24 · 실패 0'을 확인한 뒤 배포합니다.
