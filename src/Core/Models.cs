// 데이터 모양: 점검 결과, 설치된 프로그램, 서비스 항목.
// 이 프로젝트는 Windows에 기본 포함된 C# 5 컴파일러로 빌드하므로 C# 5 문법만 씁니다.
using System;
using System.Collections.Generic;

namespace SecurityCheck.Core
{
    public enum Verdict { Safe = 0, Caution = 1, Danger = 2 }

    public enum SignatureStatus
    {
        NotChecked = 0,   // 실행 파일이 아니라서 확인하지 않음
        Valid = 1,        // 파일에 들어 있는 서명이 유효
        ValidCatalog = 2, // Windows 카탈로그 서명이 유효
        Unsigned = 3,     // 서명 없음
        Tampered = 4,     // 서명은 있으나 파일 내용이 서명 이후 바뀜
        Untrusted = 5,    // 서명은 있으나 신뢰할 수 없음(만료, 신뢰되지 않은 루트 등)
        Error = 6         // 확인 실패
    }

    public enum AvStatus
    {
        NotRun = 0,       // 검사하지 않음
        Clean = 1,        // 검사했고 탐지 없음
        Detected = 2,     // 탐지됨
        Unavailable = 3,  // 이 PC에서 쓸 수 없음
        Skipped = 4,      // 크기 제한 등으로 건너뜀
        Error = 5         // 검사 중 오류
    }

    public static class Labels
    {
        public static string Of(Verdict v)
        {
            if (v == Verdict.Danger) return I18n.T("위험");
            if (v == Verdict.Caution) return I18n.T("주의");
            return I18n.T("안전");
        }

        public static string Of(SignatureStatus s)
        {
            switch (s)
            {
                case SignatureStatus.Valid: return I18n.T("유효");
                case SignatureStatus.ValidCatalog: return I18n.T("유효(카탈로그)");
                case SignatureStatus.Unsigned: return I18n.T("없음");
                case SignatureStatus.Tampered: return I18n.T("손상");
                case SignatureStatus.Untrusted: return I18n.T("신뢰 불가");
                case SignatureStatus.Error: return I18n.T("확인 불가");
                default: return "-";
            }
        }

        public static string Of(AvStatus s)
        {
            switch (s)
            {
                case AvStatus.Clean: return I18n.T("탐지 없음");
                case AvStatus.Detected: return I18n.T("탐지");
                case AvStatus.Unavailable: return I18n.T("사용 불가");
                case AvStatus.Skipped: return I18n.T("건너뜀");
                case AvStatus.Error: return I18n.T("오류");
                default: return I18n.T("검사 안 함");
            }
        }
    }

    /// <summary>파일 하나에 대한 점검 결과.</summary>
    public class FileCheckResult
    {
        public string Path;
        public long Size;
        public string Sha256;            // 계산 실패 시 null
        public bool IsExecutableType;
        public SignatureStatus Signature;
        public string Signer;            // 서명자 이름. 없으면 null
        public bool SignerTrusted;
        public string SignatureDetail;   // 오류 코드 등
        public AvStatus Defender;
        public string DefenderDetail;    // 탐지 이름 또는 오류 설명
        public AvStatus Amsi;
        public string AmsiDetail;
        public bool SuspiciousLocation;
        public bool DoubleExtension;
        /// <summary>자체 분석(내용·이름·규칙)에서 나온 신호. 각 신호가 점수를 더합니다.</summary>
        public List<HeuristicHit> Heuristics = new List<HeuristicHit>();
        public bool HashBlocked;         // 차단 목록(blocked-hashes.txt)에 있는 해시
        public bool FromInternet;        // 인터넷에서 받은 파일 표시(Zone.Identifier)가 있음
        public string InternetSource;    // 받은 주소(있을 때만)
        public int Score;
        public Verdict Verdict;
        public List<string> Reasons = new List<string>();
        public string Error;             // 파일을 읽지 못한 경우

        /// <summary>백신 검사(Defender 또는 AMSI)가 하나라도 실제로 수행됐는지.</summary>
        public bool AvChecked
        {
            get
            {
                return Defender == AvStatus.Clean || Defender == AvStatus.Detected
                    || Amsi == AvStatus.Clean || Amsi == AvStatus.Detected;
            }
        }

        public string VerdictText
        {
            get
            {
                string t = Labels.Of(Verdict);
                if (Verdict == Verdict.Safe && !AvChecked) t += I18n.T(" (백신 미검사)");
                return t;
            }
        }
    }

    public class ServiceEntry
    {
        public string Name;
        public string DisplayName;
        public string ImagePath;
        public bool IsDriver;
        public override string ToString()
        {
            return (IsDriver ? I18n.T("드라이버 ") : I18n.T("서비스 ")) + Name;
        }
    }

    public class InstalledProgram
    {
        public string Name;
        public string Publisher;
        public string Version;
        public string InstallLocation;
        public bool LocationGuessed;     // 레지스트리에 설치 경로가 없어 아이콘·제거 명령 경로에서 추정한 경우
        public string InstallDate;       // yyyy-MM-dd 또는 "확인 불가"
        public string UninstallString;
        public string QuietUninstallString;
        public string RegistryKey;
        public bool IsSecurityProgram;
        public List<ServiceEntry> Services = new List<ServiceEntry>();
    }

    /// <summary>자체 분석에서 나온 신호 하나.</summary>
    public class HeuristicHit
    {
        public string Name;
        public int Points;
        public string Detail;
        public HeuristicHit() { }
        public HeuristicHit(string name, int points, string detail) { Name = name; Points = points; Detail = detail; }
        public override string ToString()
        {
            return Name + (string.IsNullOrEmpty(Detail) ? "" : " [" + Detail + "]") + " (+" + Points + ")";
        }
    }

    // ---------- 자동 실행 지점 ----------

    public enum AutorunKind { RunKey = 0, StartupFolder = 1, ScheduledTask = 2, Service = 3, Driver = 4, SystemHook = 5 }

    /// <summary>Windows가 시작되거나 로그온할 때 자동으로 실행되는 항목 하나.</summary>
    public class AutorunEntry
    {
        public AutorunKind Kind;
        public string Location;          // 예: HKCU\...\Run, 시작프로그램 폴더, 작업 스케줄러 경로
        public string Name;
        public string Command;           // 등록된 명령 그대로
        public string TargetPath;        // 실제로 실행되는 파일(해석한 결과). 없으면 ""
        public string Author;            // 예약 작업의 작성자
        public string Info = "";         // 참고 정보(예약 작업의 실행 시점 등)
        public bool Enabled = true;
        public bool CanToggle;           // 이 프로그램에서 켜고 끌 수 있는 항목인지
        public string ToggleHive;        // "HKCU" 또는 "HKLM"
        public string ToggleKey;         // StartupApproved 아래 키 이름(Run, Run32, StartupFolder)
        public string ToggleValue;       // 값 이름
        public bool TargetMissing;
        public FileCheckResult File;     // 대상 파일 점검 결과. 대상이 없으면 null
        public List<HeuristicHit> Hits = new List<HeuristicHit>();
        public int Score;
        public Verdict Verdict;
        public List<string> Reasons = new List<string>();
        public bool IsNew;               // 저장해 둔 기준 목록에 없던 항목

        public string Id
        {
            // 위치 이름은 화면 언어에 따라 달라지므로, 저장·비교에 쓰는 식별자에는 언어와 무관한 모양을 넣습니다.
            get { return ((int)Kind) + "|" + I18n.Canon(Location ?? "") + "|" + (Name ?? "") + "|" + (Command ?? ""); }
        }

        public string KindText
        {
            get
            {
                switch (Kind)
                {
                    case AutorunKind.RunKey: return I18n.T("레지스트리 Run");
                    case AutorunKind.StartupFolder: return I18n.T("시작프로그램 폴더");
                    case AutorunKind.ScheduledTask: return I18n.T("예약 작업");
                    case AutorunKind.Service: return I18n.T("서비스");
                    case AutorunKind.Driver: return I18n.T("드라이버");
                    default: return I18n.T("시스템 설정");
                }
            }
        }

        public string Signer
        {
            get { return File == null ? "" : (File.Signer ?? ""); }
        }

        public bool MicrosoftSigned
        {
            get
            {
                if (File == null) return false;
                bool valid = File.Signature == SignatureStatus.Valid || File.Signature == SignatureStatus.ValidCatalog;
                return valid && File.Signer != null && File.Signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    // ---------- PC 취약점·설정 점검 ----------

    public enum CheckStatus { Good = 0, Info = 1, Caution = 2, Bad = 3, Unknown = 4 }

    public class HardeningItem
    {
        public string Id;
        public string Area;              // 예: 계정, 네트워크, 업데이트
        public string Title;
        public CheckStatus Status;
        public string Detail;            // 이 PC에서 실제로 읽은 값
        public string Advice;            // 권장 조치
        /// <summary>쉬운 말 풀이 여러 줄(있을 때만). 목록에는 넣지 않고 상세 창에서 보여 줍니다.</summary>
        public string Plain;
        public string OpenCommand;       // 관련 설정 화면을 여는 명령(ms-settings:… 등). 없으면 null
        public int Weight;               // 종합 점수에서 깎는 정도

        public static string StatusText(CheckStatus s)
        {
            switch (s)
            {
                case CheckStatus.Good: return I18n.T("양호");
                case CheckStatus.Info: return I18n.T("참고");
                case CheckStatus.Caution: return I18n.T("주의");
                case CheckStatus.Bad: return I18n.T("취약");
                default: return I18n.T("확인 불가");
            }
        }
    }

    // ---------- 브라우저 ----------

    public class BrowserExtension
    {
        public string Browser;
        public string Profile;
        public string Id;
        public string Name;
        public string Version;
        public bool? Enabled;            // null = 확인 불가
        public int Location = -1;        // Chromium의 설치 경로 구분값. -1 = 확인 불가
        public bool? FromStore;
        public string UpdateUrl;
        public List<string> Permissions = new List<string>();
        public bool AllSites;            // 모든 사이트의 내용을 읽고 바꿀 수 있는지
        public string PermissionLevel = I18n.T("낮음");
        public string Path;
        public int Score;
        public Verdict Verdict;
        public List<string> Reasons = new List<string>();
    }

    public class BrowserFinding
    {
        public string Browser;
        public string Profile;
        public string Title;
        public CheckStatus Status;
        public string Detail;
        public string Advice;
    }

    // ---------- 성능 ----------

    /// <summary>프로세스 하나의 사용량. 값을 알 수 없으면 -1.</summary>
    public class ProcSample
    {
        public int Pid;
        public string Name;
        public string Path;
        public double CpuPercent = -1;   // 전체 CPU 대비 %
        public long MemBytes = -1;
        public double GpuPercent = -1;
        public long GpuMemBytes = -1;
        public long IoBytesPerSec = -1;
    }

    /// <summary>같은 프로그램의 프로세스를 묶은 것.</summary>
    public class ProcGroup
    {
        public string Name;
        public string Path;
        public int Count;
        public List<int> Pids = new List<int>();
        public double CpuPercent;
        public long MemBytes;
        public double GpuPercent;
        public long GpuMemBytes;
        public long IoBytesPerSec;
        public bool CpuKnown, GpuKnown;
        public FileCheckResult File;     // 실행 파일 점검 결과(경로를 알 때만)
        public string Note = "";         // 판단(예: 채굴 의심)
        public Verdict Verdict;
        public double Impact;            // 정렬용 부담 점수
    }

    public class SystemPerf
    {
        public double CpuPercent = -1;
        public long MemTotal, MemUsed;
        public double GpuPercent = -1;
        public string GpuName = "";
        public string CpuName = "";
        public int LogicalCores;
        public double UptimeHours = -1;
        public int ProcessCount;
        public List<string> Drives = new List<string>();   // "C: 전체 476GB, 남음 52GB (11%)"
        public double LowestFreePercent = -1;
        public string LowestFreeDrive = "";
        public string GpuNote = "";      // GPU 값을 못 읽었을 때 이유
        public string CpuSource = "";    // 측정 방법
    }
}
