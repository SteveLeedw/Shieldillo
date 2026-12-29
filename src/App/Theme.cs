// Shieldillo의 모양: 색, 아이콘, 그리고 화면을 이루는 작은 부품들(왼쪽 메뉴 버튼, 머리 영역, 진행 막대).
// 색은 아이콘에서 가져왔습니다 — 방패의 짙은 남색, 태양의 금색, 테두리의 은색.
using System;
using SecurityCheck.Core;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SecurityCheck.App
{
    delegate void ParentPainter(Control parent, PaintEventArgs e);

    static class Theme
    {
        // 방패의 남색
        // 아이콘에서 뽑은 색: 방패 안쪽의 짙은 남색, 아르마딜로 등딱지의 금색, 테두리의 은색.
        public static readonly Color NavyDeep = Color.FromArgb(3, 14, 34);
        public static readonly Color Navy = Color.FromArgb(7, 28, 60);
        public static readonly Color NavyLight = Color.FromArgb(14, 50, 98);
        public static readonly Color Steel = Color.FromArgb(146, 162, 186);

        public static readonly Color Gold = Color.FromArgb(242, 182, 38);
        public static readonly Color GoldLight = Color.FromArgb(252, 214, 96);
        public static readonly Color GoldDark = Color.FromArgb(190, 118, 4);

        public static readonly Color Silver = Color.FromArgb(210, 216, 226);
        /// <summary>남색 바탕 위의 작은 글씨(묶음 제목, 버전).</summary>
        public static readonly Color Dim = Color.FromArgb(112, 132, 164);

        public static readonly Color Page = Color.FromArgb(241, 244, 249);
        public static readonly Color Card = Color.White;
        public static readonly Color Line = Color.FromArgb(204, 211, 222);
        public static readonly Color Ink = Color.FromArgb(16, 28, 48);
        public static readonly Color InkSoft = Color.FromArgb(84, 96, 116);

        public static readonly Color GoodOnNavy = Color.FromArgb(126, 222, 168);
        public static readonly Color BadOnNavy = Color.FromArgb(255, 150, 140);

        // 판정 이름표
        public static readonly Color DangerInk = Color.FromArgb(176, 38, 28);
        public static readonly Color DangerBack = Color.FromArgb(252, 226, 223);
        public static readonly Color WarnInk = Color.FromArgb(140, 84, 0);
        public static readonly Color WarnBack = Color.FromArgb(253, 236, 190);
        public static readonly Color GoodInk = Color.FromArgb(20, 108, 70);
        public static readonly Color GoodBack = Color.FromArgb(218, 242, 229);
        public static readonly Color NoteInk = Color.FromArgb(62, 82, 112);
        public static readonly Color NoteBack = Color.FromArgb(226, 232, 243);

        // 목록
        public static readonly Color HeaderBack = Color.FromArgb(231, 236, 245);
        public static readonly Color RowLine = Color.FromArgb(233, 237, 245);
        public static readonly Color RowSelected = Color.FromArgb(208, 222, 246);
        public static readonly Color RowSelectedIdle = Color.FromArgb(225, 231, 242);
        public static readonly Color RowDanger = Color.FromArgb(255, 244, 243);
        public static readonly Color RowWarn = Color.FromArgb(255, 251, 236);
        public static readonly Color RowNote = Color.FromArgb(246, 248, 252);
        public static readonly Color RowNew = Color.FromArgb(236, 244, 255);

        // 카드 왼쪽의 판정 색 띠
        public static readonly Color DangerAccent = Color.FromArgb(214, 69, 56);
        public static readonly Color GoodAccent = Color.FromArgb(46, 160, 104);

        /// <summary>화면 배율(100%면 1). 창을 만들 때 한 번 정합니다.</summary>
        public static float Scale = 1f;
        /// <summary>글자 크기에 곱하는 값. 평소 1. 배율 흉내(--scale) 때만 1보다 큽니다.</summary>
        public static float FontSim = 1f;

        /// <summary>체크 상자 하나를 그립니다. 켜지면 남색 바탕에 금색 표시.</summary>
        public static void DrawCheck(Graphics g, Rectangle r, bool on, bool enabled, bool hot)
        {
            SmoothingMode old = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            RectangleF box = new RectangleF(r.X + 0.5f, r.Y + 0.5f, r.Width - 1f, r.Height - 1f);
            using (GraphicsPath path = Round(box, r.Width * 0.26f))
            {
                if (on)
                {
                    using (LinearGradientBrush b = new LinearGradientBrush(new RectangleF(r.X, r.Y - 1, r.Width, r.Height + 2), enabled ? NavyLight : Steel, enabled ? Navy : Steel, LinearGradientMode.Vertical)) g.FillPath(b, path);
                    using (Pen pen = new Pen(enabled ? Navy : Steel)) g.DrawPath(pen, path);
                    using (Pen mark = new Pen(enabled ? GoldLight : Color.White, Math.Max(1.6f, r.Width * 0.13f)))
                    {
                        mark.StartCap = LineCap.Round; mark.EndCap = LineCap.Round; mark.LineJoin = LineJoin.Round;
                        g.DrawLines(mark, new PointF[] {
                            new PointF(r.X + r.Width * 0.25f, r.Y + r.Height * 0.52f),
                            new PointF(r.X + r.Width * 0.43f, r.Y + r.Height * 0.70f),
                            new PointF(r.X + r.Width * 0.76f, r.Y + r.Height * 0.32f) });
                    }
                }
                else
                {
                    using (SolidBrush b = new SolidBrush(enabled ? Card : Color.FromArgb(236, 239, 245))) g.FillPath(b, path);
                    using (Pen pen = new Pen(hot && enabled ? NavyLight : Color.FromArgb(160, 170, 188), hot && enabled ? 1.4f : 1f)) g.DrawPath(pen, path);
                }
            }
            g.SmoothingMode = old;
        }

        /// <summary>금속 느낌의 금색 붓: 가운데가 밝고 양 끝이 어둡습니다.</summary>
        public static LinearGradientBrush GoldMetal(RectangleF r, bool horizontal)
        {
            LinearGradientBrush b = new LinearGradientBrush(r, GoldDark, GoldDark, horizontal ? LinearGradientMode.Horizontal : LinearGradientMode.Vertical);
            ColorBlend blend = new ColorBlend();
            blend.Colors = new Color[] { GoldDark, Gold, GoldLight, Gold, GoldDark };
            blend.Positions = new float[] { 0f, 0.22f, 0.5f, 0.78f, 1f };
            b.InterpolationColors = blend;
            return b;
        }

        static void Kind(Button b, int kind)
        {
            SButton s = b as SButton;
            if (s != null) { s.Kind = kind; s.Invalidate(); }
            b.FlatStyle = FlatStyle.Flat;
            b.UseVisualStyleBackColor = false;
            b.FlatAppearance.BorderSize = 1;
            b.Cursor = Cursors.Hand;
        }

        /// <summary>보통 버튼: 흰 바탕에 가는 테두리.</summary>
        public static void Plain(Button b) { Kind(b, SButton.PlainKind); b.BackColor = Card; b.ForeColor = Ink; }

        /// <summary>가장 중요한 버튼: 금색.</summary>
        public static void Primary(Button b) { Kind(b, SButton.GoldKind); b.BackColor = Gold; b.ForeColor = NavyDeep; }

        /// <summary>남색 바탕 위의 버튼: 은색 테두리만.</summary>
        public static void OnNavy(Button b) { Kind(b, SButton.OnNavyKind); b.BackColor = NavyLight; b.ForeColor = Color.White; }

        /// <summary>덜 중요한 동작: 테두리 없이 글자만. 마우스를 올리면 옅은 바탕이 깔립니다.</summary>
        public static void Ghost(Button b) { Kind(b, SButton.GhostKind); b.BackColor = Page; b.ForeColor = NavyLight; }

        /// <summary>밝은 화면에서 그 화면의 주된 동작: 남색.</summary>
        public static void Accent(Button b) { Kind(b, SButton.NavyKind); b.BackColor = Navy; b.ForeColor = Color.White; }

        public static void List(ListView v)
        {
            v.GridLines = false;
            v.BorderStyle = BorderStyle.FixedSingle;
            v.BackColor = Card;
            v.ForeColor = Ink;
        }

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        public static bool OnWindows
        {
            get { return Environment.OSVersion.Platform == PlatformID.Win32NT && Type.GetType("Mono.Runtime") == null; }
        }

        /// <summary>
        /// 창의 제목 표시줄을 방패의 남색으로 칠합니다. Windows 11에서만 되고, 그 밖에서는 아무 일도 하지 않습니다.
        /// </summary>
        public static void TitleBar(Form f)
        {
            if (!OnWindows) return;
            EventHandler apply = delegate
            {
                try
                {
                    int on = 1, back = ColorTranslator.ToWin32(NavyDeep), ink = ColorTranslator.ToWin32(Color.White);
                    DwmSetWindowAttribute(f.Handle, 20, ref on, 4);     // 어두운 제목 표시줄(단추 그림이 밝게)
                    DwmSetWindowAttribute(f.Handle, 35, ref back, 4);   // 제목 표시줄 색
                    DwmSetWindowAttribute(f.Handle, 36, ref ink, 4);    // 제목 글자색
                    DwmSetWindowAttribute(f.Handle, 34, ref back, 4);   // 창 테두리 색
                }
                catch { }
            };
            if (f.IsHandleCreated) apply(f, EventArgs.Empty);
            f.HandleCreated += apply;
        }

        /// <summary>모서리가 둥근 사각형.</summary>
        public static GraphicsPath Round(RectangleF r, float radius)
        {
            GraphicsPath p = new GraphicsPath();
            float d = Math.Max(1f, Math.Min(radius * 2f, Math.Min(r.Width, r.Height)));
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        /// <summary>둥근 모서리 바깥이 부모의 바탕과 이어지도록, 부모의 바탕을 이 컨트롤 자리에 그립니다.</summary>
        public static void PaintParentBack(Control c, PaintEventArgs e, ParentPainter parentBackground)
        {
            if (c.Parent == null) { e.Graphics.Clear(Page); return; }
            GraphicsState state = e.Graphics.Save();
            try
            {
                e.Graphics.TranslateTransform(-c.Left, -c.Top);
                using (PaintEventArgs pe = new PaintEventArgs(e.Graphics, new Rectangle(c.Left, c.Top, c.Width, c.Height))) parentBackground(c.Parent, pe);
            }
            catch { e.Graphics.Clear(c.Parent.BackColor); }
            finally { e.Graphics.Restore(state); }
        }

        /// <summary>판정 글자의 느낌: 1 위험, 2 주의, 3 양호, 4 참고, 0 해당 없음.</summary>
        public static int ToneOf(string text)
        {
            if (string.IsNullOrEmpty(text)) return 0;
            if (Tone(text, "위험") || Tone(text, "취약")) return 1;
            if (Tone(text, "주의")) return 2;
            if (Tone(text, "양호") || Tone(text, "안전") || Tone(text, "해결")) return 3;
            if (Tone(text, "참고") || Tone(text, "확인 불가")) return 4;
            return 0;
        }

        /// <summary>판정 글자는 한국어로 저장된 것과 영어로 만들어진 것이 섞일 수 있어 두 가지를 다 알아봅니다.</summary>
        static bool Tone(string text, string korean)
        {
            return text.StartsWith(korean, StringComparison.Ordinal) || text.StartsWith(I18n.En(korean), StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 화면 글꼴. 실행 파일에 넣어 둔 Pretendard(SIL OFL 1.1)를 이 프로그램 안에서만 씁니다(PC에 설치하지 않음).
    /// 읽지 못하면 Windows의 기본 화면 글꼴(맑은 고딕)로 돌아갑니다.
    /// </summary>
    static class Fonts
    {
        static System.Drawing.Text.PrivateFontCollection collection;
        static FontFamily family;
        static bool tried;
        public static string Problem = "";

        [DllImport("gdi32.dll")]
        static extern IntPtr AddFontMemResourceEx(IntPtr font, uint size, IntPtr reserved, ref uint count);

        /// <summary>넣어 둔 글꼴. 쓸 수 없으면 null.</summary>
        public static FontFamily Family
        {
            get
            {
                if (tried) return family;
                tried = true;
                if (!Theme.OnWindows)
                {
                    // Windows가 아닌 곳(개발용 미리 보기)에서는 그 시스템에 설치된 같은 글꼴이 있을 때만 씁니다.
                    try { FontFamily f = new FontFamily("Pretendard"); using (Font probe = new Font(f, 9f)) { int h = probe.Height; } family = f; }
                    catch (Exception e) { family = null; Problem = e.Message; }
                    return family;
                }
                try
                {
                    collection = new System.Drawing.Text.PrivateFontCollection();
                    foreach (string name in new string[] { "Pretendard-Regular.ttf", "Pretendard-Bold.ttf" })
                    {
                        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
                        {
                            if (s == null) { Problem = name + I18n.T(" 없음"); continue; }
                            byte[] data = new byte[s.Length];
                            int read = 0;
                            while (read < data.Length) { int n = s.Read(data, read, data.Length - read); if (n <= 0) break; read += n; }
                            // 글꼴이 쓰이는 동안 이 메모리가 살아 있어야 하므로 풀어 주지 않습니다.
                            IntPtr mem = Marshal.AllocCoTaskMem(data.Length);
                            Marshal.Copy(data, 0, mem, data.Length);
                            collection.AddMemoryFont(mem, data.Length);
                            if (Theme.OnWindows)
                            {
                                // 그리기 방식이 둘(GDI+, GDI)이라 양쪽에 모두 알려야 글상자·목록에서도 같은 글꼴이 나옵니다.
                                uint count = 0;
                                AddFontMemResourceEx(mem, (uint)data.Length, IntPtr.Zero, ref count);
                            }
                        }
                    }
                    foreach (FontFamily f in collection.Families)
                        if (f.Name.StartsWith("Pretendard", StringComparison.OrdinalIgnoreCase) && f.IsStyleAvailable(FontStyle.Regular)) { family = f; break; }
                    if (family == null && Problem.Length == 0) Problem = I18n.T("글꼴을 읽었지만 쓸 수 있는 모양이 없음");
                    // 실제로 글꼴을 만들어 높이를 재 봅니다. 여기서 실패하면 기본 글꼴로 돌아갑니다.
                    if (family != null) using (Font probe = new Font(family, 9f)) { int h = probe.Height; if (h <= 0) family = null; }
                }
                catch (Exception e) { family = null; Problem = e.GetType().Name + ": " + e.Message; }
                return family;
            }
        }

        /// <summary>
        /// 화면의 기본 글꼴. 넣어 둔 글꼴은 글자를 작게 다듬는 정보(힌팅)가 없어서, 배율 100%처럼 글자가 12~13픽셀로
        /// 그려지는 화면에서는 맑은 고딕보다 흐립니다(--fonttest로 비교). 그래서 배율 120% 이상에서만 씁니다.
        /// </summary>
        public static Font Ui(float points)
        {
            points *= Theme.FontSim;
            FontFamily f = Theme.Scale >= 1.2f || !Theme.OnWindows ? Family : null;
            if (f != null)
            {
                try { return new Font(f, points, FontStyle.Regular, GraphicsUnit.Point); } catch { }
            }
            Font sys = SystemFonts.MessageBoxFont;
            return new Font(sys.FontFamily, points, FontStyle.Regular, GraphicsUnit.Point);
        }
    }

    /// <summary>실행 파일에 함께 넣은 아이콘과 방패 그림.</summary>
    static class Assets
    {
        static Stream Open(string name)
        {
            return Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
        }

        /// <summary>창·작업 표시줄용 아이콘. 읽지 못하면 null.</summary>
        public static Icon AppIcon()
        {
            try { using (Stream s = Open("Shieldillo.ico")) return s == null ? null : new Icon(s); }
            catch { return null; }
        }

        /// <summary>트레이용 작은 아이콘. 읽지 못하면 null.</summary>
        public static Icon SmallIcon()
        {
            try { using (Stream s = Open("Shieldillo.ico")) return s == null ? null : new Icon(s, SystemInformation.SmallIconSize); }
            catch { return null; }
        }

        /// <summary>방패 그림을 px 크기로 곱게 줄인 것. 읽지 못하면 null.</summary>
        public static Bitmap Logo(int px)
        {
            try
            {
                using (Stream s = Open("logo.png"))
                {
                    if (s == null) return null;
                    using (Bitmap src = new Bitmap(s))
                    {
                        Bitmap dst = new Bitmap(px, px);
                        using (Graphics g = Graphics.FromImage(dst))
                        {
                            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                            g.DrawImage(src, new Rectangle(0, 0, px, px));
                        }
                        return dst;
                    }
                }
            }
            catch { return null; }
        }
    }

    /// <summary>
    /// 남색 바탕(왼쪽 메뉴, 첫 화면의 머리 영역). 아이콘의 느낌을 옮긴 세 가지 장식을 고를 수 있습니다:
    /// 아르마딜로 등딱지의 띠(Bands), 방패 테두리의 은색 선(Rim), 방패 위쪽의 빛(Sheen).
    /// 글자 뒤에 깔리는 장식이라 모두 아주 옅게 그립니다.
    /// </summary>
    class GradientPanel : Panel
    {
        public const int BandsNone = 0, BandsRight = 1, BandsBottom = 2;
        public Color ColorTop = Theme.Navy, ColorBottom = Theme.NavyDeep;
        /// <summary>아래쪽에 긋는 금색 선의 두께. 0이면 긋지 않습니다.</summary>
        public int GoldLine;
        /// <summary>모서리를 둥글게 깎는 반지름. 0이면 네모.</summary>
        public int Radius;
        /// <summary>띠 장식의 자리. BandsRight는 오른쪽 가운데(점수 고리 둘레), BandsBottom은 왼쪽 아래 구석.</summary>
        public int Bands;
        /// <summary>BandsRight일 때 띠의 중심이 오른쪽 끝에서 떨어진 거리(픽셀).</summary>
        public int BandInset;
        /// <summary>가장 안쪽 띠의 반지름, 띠의 두께, 띠 사이 틈(픽셀).</summary>
        public int BandStart = 70, BandWidth = 16, BandGap = 5;
        public bool Rim, Sheen;
        /// <summary>오른쪽 끝에 긋는 가는 은색 선(왼쪽 메뉴와 본문의 경계).</summary>
        public bool EdgeRight;

        public GradientPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        void PaintInside(Graphics g, Rectangle r)
        {
            using (LinearGradientBrush b = new LinearGradientBrush(r, ColorTop, ColorBottom, LinearGradientMode.Vertical)) g.FillRectangle(b, r);
            if (Sheen)
            {
                // 방패 위쪽에 비치는 빛: 왼쪽 위가 살짝 밝습니다.
                RectangleF glow = new RectangleF(-r.Width * 0.15f, -r.Height * 1.1f, r.Width * 0.95f, r.Height * 1.9f);
                try
                {
                    using (GraphicsPath gp = new GraphicsPath())
                    {
                        gp.AddEllipse(glow);
                        using (PathGradientBrush pb = new PathGradientBrush(gp))
                        {
                            pb.CenterColor = Color.FromArgb(46, 120, 170, 255);
                            pb.SurroundColors = new Color[] { Color.FromArgb(0, 120, 170, 255) };
                            g.FillPath(pb, gp);
                        }
                    }
                }
                catch { }
            }
            if (Bands != BandsNone && BandWidth > 0)
            {
                float cx = Bands == BandsRight ? r.Width - BandInset : r.Width * 0.08f;
                float cy = Bands == BandsRight ? r.Height / 2f : r.Height + BandStart * 0.35f;
                int count = Bands == BandsRight ? 6 : 5;
                for (int i = 0; i < count; i++)
                {
                    float radius = BandStart + i * (BandWidth + BandGap) + BandWidth / 2f;
                    int alpha = Bands == BandsRight ? 30 - i * 4 : 24 - i * 4;
                    if (alpha <= 0) break;
                    using (Pen pen = new Pen(Color.FromArgb(alpha, Theme.Gold), BandWidth))
                        g.DrawEllipse(pen, cx - radius, cy - radius, radius * 2, radius * 2);
                }
            }
            if (GoldLine > 0)
                using (LinearGradientBrush gold = Theme.GoldMetal(new RectangleF(0, r.Height - GoldLine, Math.Max(1, r.Width), GoldLine), true))
                    g.FillRectangle(gold, 0, r.Height - GoldLine, r.Width, GoldLine);
            if (EdgeRight)
                using (Pen edge = new Pen(Color.FromArgb(56, Theme.Silver))) g.DrawLine(edge, r.Width - 1, 0, r.Width - 1, r.Height);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Rectangle r = ClientRectangle;
            if (r.Width <= 0 || r.Height <= 0) return;
            Graphics g = e.Graphics;
            SmoothingMode old = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            if (Radius <= 0)
            {
                PaintInside(g, r);
                g.SmoothingMode = old;
                return;
            }
            using (SolidBrush back = new SolidBrush(Parent == null ? Theme.Page : Parent.BackColor)) g.FillRectangle(back, r);
            float scale = g.DpiX / 96f;
            using (GraphicsPath path = Theme.Round(new RectangleF(0.5f, 0.5f, r.Width - 1.5f, r.Height - 1.5f), Radius))
            {
                Region clip = g.Clip;
                g.SetClip(path, CombineMode.Intersect);
                PaintInside(g, r);
                g.Clip = clip;
                if (Rim)
                {
                    // 방패의 은색 테두리: 왼쪽 위는 밝고 오른쪽 아래는 어둡습니다.
                    using (LinearGradientBrush rim = new LinearGradientBrush(r, Color.FromArgb(230, 176, 188, 208), Color.FromArgb(150, 84, 98, 124), 50f))
                    using (Pen pen = new Pen(rim, Math.Max(1f, 1.4f * scale)))
                        g.DrawPath(pen, path);
                }
                else
                    using (LinearGradientBrush fill = new LinearGradientBrush(r, ColorTop, ColorBottom, LinearGradientMode.Vertical))
                    using (Pen pen = new Pen(fill)) g.DrawPath(pen, path);
            }
            g.SmoothingMode = old;
        }
    }

    /// <summary>왼쪽 메뉴 위의 이름. 앞부분(Shield)은 흰색, 뒷부분(illo)은 금색으로 씁니다.</summary>
    class WordMark : Control
    {
        public string Lead = "", Tail = "";

        public WordMark()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            TabStop = false;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
            using (StringFormat fmt = (StringFormat)StringFormat.GenericTypographic.Clone())
            using (SolidBrush white = new SolidBrush(Color.White))
            using (SolidBrush gold = new SolidBrush(Theme.Gold))
            {
                fmt.FormatFlags |= StringFormatFlags.MeasureTrailingSpaces | StringFormatFlags.NoWrap;
                SizeF a = g.MeasureString(Lead, Font, 10000, fmt), b = g.MeasureString(Tail, Font, 10000, fmt);
                float x = (Width - a.Width - b.Width) / 2f, y = (Height - Math.Max(a.Height, b.Height)) / 2f;
                g.DrawString(Lead, Font, white, x, y, fmt);
                g.DrawString(Tail, Font, gold, x + a.Width, y, fmt);
            }
        }
    }

    /// <summary>왼쪽 메뉴의 항목 하나.</summary>
    class NavButton : Control
    {
        public string Glyph = "";       // 아이콘 글꼴의 글자(글꼴이 없으면 그리지 않음)
        public Font GlyphFont;
        /// <summary>이름 오른쪽에 작은 숫자 표시(0이면 없음). 예: 미조치 사건 수.</summary>
        public int Count;
        bool selected, hover;

        public bool Selected
        {
            get { return selected; }
            set { if (selected != value) { selected = value; Invalidate(); } }
        }

        public NavButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            Cursor = Cursors.Hand;
            TabStop = false;
        }

        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            if (Width < 24 || Height < 8) return;
            float scale = g.DpiX / 96f;
            // 고른 항목은 등딱지의 띠처럼 둥근 금빛 판으로 표시합니다.
            RectangleF plate = new RectangleF(8f * scale, 2f * scale, Width - 16f * scale, Height - 4f * scale);
            if (selected || hover)
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (GraphicsPath path = Theme.Round(plate, 6f * scale))
                {
                    if (selected)
                    {
                        using (LinearGradientBrush b = new LinearGradientBrush(plate, Color.FromArgb(78, Theme.Gold), Color.FromArgb(20, 255, 255, 255), LinearGradientMode.Horizontal)) g.FillPath(b, path);
                        using (Pen pen = new Pen(Color.FromArgb(70, Theme.GoldLight))) g.DrawPath(pen, path);
                        RectangleF bar = new RectangleF(plate.X + 4f * scale, plate.Y + 6f * scale, Math.Max(2f, 3f * scale), plate.Height - 12f * scale);
                        using (GraphicsPath bp = Theme.Round(bar, bar.Width / 2f))
                        using (SolidBrush gold = new SolidBrush(Theme.GoldLight)) g.FillPath(gold, bp);
                    }
                    else
                        using (SolidBrush b = new SolidBrush(Color.FromArgb(22, 255, 255, 255))) g.FillPath(b, path);
                }
                g.SmoothingMode = SmoothingMode.Default;
            }

            Color ink = selected ? Color.White : hover ? Color.White : Theme.Silver;
            int left = (int)(Height * 0.66f);
            using (SolidBrush b = new SolidBrush(selected ? Theme.GoldLight : Theme.Steel))
            using (StringFormat mid = new StringFormat())
            {
                mid.LineAlignment = StringAlignment.Center;
                mid.Alignment = StringAlignment.Center;
                if (GlyphFont != null && Glyph.Length > 0)
                    g.DrawString(Glyph, GlyphFont, b, new RectangleF(left - Height / 4f, 0, Height * 0.9f, Height), mid);
            }
            using (SolidBrush b = new SolidBrush(ink))
            using (StringFormat fmt = new StringFormat())
            {
                fmt.LineAlignment = StringAlignment.Center;
                fmt.FormatFlags = StringFormatFlags.NoWrap;
                int textLeft = GlyphFont != null ? left + (int)(Height * 0.72f) : left;
                g.DrawString(Text, Font, b, new RectangleF(textLeft, 0, Width - textLeft, Height), fmt);
            }
            if (Count > 0)
            {
                string n = Count > 99 ? "99+" : Count.ToString();
                float h = Math.Min(Height - 8f * scale, 16f * scale), w = Math.Max(h, g.MeasureString(n, Font).Width + 4f * scale);
                RectangleF pill = new RectangleF(Width - 18f * scale - w, (Height - h) / 2f, w, h);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (GraphicsPath pp = Theme.Round(pill, h / 2f))
                using (SolidBrush fill = new SolidBrush(Theme.Gold)) g.FillPath(fill, pp);
                g.SmoothingMode = SmoothingMode.Default;
                using (SolidBrush ink2 = new SolidBrush(Theme.Navy))
                using (StringFormat c = new StringFormat())
                {
                    c.Alignment = StringAlignment.Center; c.LineAlignment = StringAlignment.Center;
                    g.DrawString(n, Font, ink2, pill, c);
                }
            }
        }
    }

    /// <summary>금색 진행 막대. Marquee가 true면 얼마나 남았는지 모르는 동안 좌우로 움직입니다.</summary>
    class ShieldBar : Control
    {
        int maximum = 1, value;
        bool marquee;
        int phase;
        readonly Timer timer = new Timer();

        public ShieldBar()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            timer.Interval = 30;
            timer.Tick += delegate { phase = (phase + 2) % 140; Invalidate(); };
        }

        public int Maximum
        {
            get { return maximum; }
            set { maximum = Math.Max(1, value); if (this.value > maximum) this.value = maximum; Invalidate(); }
        }

        public int Value
        {
            get { return value; }
            set { this.value = Math.Max(0, Math.Min(maximum, value)); Invalidate(); }
        }

        public bool Marquee
        {
            get { return marquee; }
            set { marquee = value; timer.Enabled = value; Invalidate(); }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) timer.Dispose();
            base.Dispose(disposing);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            g.Clear(Parent == null ? Theme.Page : Parent.BackColor);
            if (r.Width <= 2 || r.Height <= 1) return;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath path = Theme.Round(new RectangleF(0, 0, r.Width - 1, r.Height - 1), r.Height / 2f))
            {
                using (SolidBrush track = new SolidBrush(Color.FromArgb(214, 220, 232))) g.FillPath(track, path);
                g.SetClip(path, CombineMode.Intersect);
                int w = 0, x = 0;
                if (marquee) { w = Math.Max(20, r.Width / 5); x = (int)((r.Width + w) * (phase / 140f)) - w; }
                else if (value > 0) w = Math.Max(r.Height, (int)((long)r.Width * value / maximum));
                if (w > 0)
                    using (GraphicsPath fillPath = Theme.Round(new RectangleF(x, 0, w, r.Height - 1), r.Height / 2f))
                    using (LinearGradientBrush fill = new LinearGradientBrush(new Rectangle(0, 0, r.Width, r.Height + 1), Theme.GoldLight, Theme.Gold, LinearGradientMode.Vertical))
                        g.FillPath(fill, fillPath);
                g.ResetClip();
            }
        }
    }

    /// <summary>윗줄의 탭 이름표를 숨긴 탭 묶음. 화면 전환은 왼쪽 메뉴가 합니다.</summary>
    class PageHost : TabControl
    {
        const int TCM_ADJUSTRECT = 0x1328;

        public PageHost()
        {
            Appearance = TabAppearance.FlatButtons;
            ItemSize = new Size(0, 1);
            SizeMode = TabSizeMode.Fixed;
            TabStop = false;
        }

        protected override void WndProc(ref Message m)
        {
            // 이 메시지에 "여백 없음"으로 답하면 이름표 줄과 테두리가 그려지지 않습니다.
            if (m.Msg == TCM_ADJUSTRECT && !DesignMode) { m.Result = (IntPtr)1; return; }
            base.WndProc(ref m);
        }
    }

    /// <summary>모서리가 둥근 버튼. 종류에 따라 흰색·금색·남색으로 그립니다.</summary>
    class SButton : Button
    {
        public const int PlainKind = 0, GoldKind = 1, OnNavyKind = 2, NavyKind = 3, GhostKind = 4;
        public int Kind;
        /// <summary>남색 바탕 위에 놓인 버튼이면 true. 꺼졌을 때의 색이 달라집니다.</summary>
        public bool OnDark;
        bool hover, down;

        public SButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            FlatStyle = FlatStyle.Flat;
        }

        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; down = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { if (e.Button == MouseButtons.Left) { down = true; Invalidate(); } base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.PaintParentBack(this, e, InvokePaintBackground);
            float scale = g.DpiX / 96f;
            RectangleF r = new RectangleF(0.5f, 0.5f, Width - 1f, Height - 1f);
            if (r.Width < 2 || r.Height < 2) return;

            Color top, bottom, border, ink;
            if (Kind == GoldKind)
            {
                top = down ? Color.FromArgb(226, 160, 24) : hover ? Color.FromArgb(255, 224, 124) : Theme.GoldLight;
                bottom = down ? Color.FromArgb(208, 138, 12) : hover ? Color.FromArgb(244, 186, 44) : Color.FromArgb(236, 168, 26);
                border = Theme.GoldDark; ink = Theme.NavyDeep;
            }
            else if (Kind == OnNavyKind)
            {
                top = down ? Color.FromArgb(8, 34, 72) : hover ? Color.FromArgb(34, 82, 140) : Color.FromArgb(22, 64, 116);
                bottom = down ? Color.FromArgb(8, 34, 72) : hover ? Color.FromArgb(22, 62, 112) : Color.FromArgb(14, 46, 90);
                border = hover ? Theme.Silver : Theme.Steel; ink = Color.White;
            }
            else if (Kind == NavyKind)
            {
                top = down ? Theme.NavyDeep : hover ? Color.FromArgb(24, 70, 130) : Theme.NavyLight;
                bottom = down ? Theme.NavyDeep : hover ? Color.FromArgb(12, 44, 88) : Theme.Navy;
                border = Theme.NavyDeep; ink = Color.White;
            }
            else if (Kind == GhostKind)
            {
                top = bottom = down ? Color.FromArgb(210, 220, 238) : Color.FromArgb(224, 231, 244);
                border = top; ink = hover || down ? Theme.Navy : Theme.NavyLight;
            }
            else
            {
                top = down ? Color.FromArgb(222, 230, 242) : Theme.Card;
                bottom = down ? Color.FromArgb(222, 230, 242) : hover ? Color.FromArgb(232, 238, 248) : Color.FromArgb(244, 246, 250);
                border = hover ? Theme.Gold : Theme.Line; ink = Theme.Ink;
            }
            if (!Enabled)
            {
                if (Kind == OnNavyKind || OnDark) { top = bottom = Color.FromArgb(12, 38, 76); border = Color.FromArgb(48, 72, 110); ink = Color.FromArgb(104, 124, 158); }
                else { top = bottom = Color.FromArgb(236, 239, 245); border = Color.FromArgb(214, 220, 230); ink = Color.FromArgb(150, 158, 174); }
            }

            g.SmoothingMode = SmoothingMode.AntiAlias;
            bool bare = Kind == GhostKind && (!Enabled || (!hover && !down));    // 글자만 보이는 상태
            if (Kind == GhostKind && !Enabled) ink = Color.FromArgb(150, 158, 174);
            if (!bare)
                using (GraphicsPath path = Theme.Round(r, 6f * scale))
                {
                    using (LinearGradientBrush b = new LinearGradientBrush(new RectangleF(0, 0, Width, Height + 1), top, bottom, LinearGradientMode.Vertical)) g.FillPath(b, path);
                    using (Pen pen = new Pen(border)) g.DrawPath(pen, path);
                }
            // 금색 버튼 윗변의 밝은 선: 금속판에 빛이 닿은 느낌
            if (Kind == GoldKind && Enabled && !down && Width > 20 * scale)
                using (Pen shine = new Pen(Color.FromArgb(120, 255, 255, 255)))
                    g.DrawLine(shine, 6f * scale, 1.5f, Width - 6f * scale, 1.5f);
            if (Focused && ShowFocusCues && Enabled)
                using (GraphicsPath inner = Theme.Round(new RectangleF(2.5f, 2.5f, Width - 5f, Height - 5f), 4.5f * scale))
                using (Pen pen = new Pen(Kind == PlainKind ? Theme.Steel : Color.FromArgb(150, 255, 255, 255)))
                    g.DrawPath(pen, inner);
            g.SmoothingMode = SmoothingMode.Default;
            TextRenderer.DrawText(g, Text, Font, ClientRectangle, ink,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }
    }

    /// <summary>직접 그리는 체크 상자. 켜면 남색 바탕에 금색 표시가 들어옵니다.</summary>
    class SCheck : CheckBox
    {
        bool hover;

        public SCheck()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Cursor = Cursors.Hand;
        }

        int Box { get { return Math.Max(13, (int)(16 * Theme.Scale)); } }

        public override Size GetPreferredSize(Size proposedSize)
        {
            Size t = TextRenderer.MeasureText(Text ?? "", Font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
            return new Size(Box + (int)(8 * Theme.Scale) + t.Width + 2, Math.Max(Box + 4, t.Height + (int)(6 * Theme.Scale)));
        }

        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnCheckedChanged(EventArgs e) { Invalidate(); base.OnCheckedChanged(e); }
        protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.PaintParentBack(this, e, InvokePaintBackground);
            int box = Box;
            Rectangle r = new Rectangle(1, (Height - box) / 2, box, box);
            Theme.DrawCheck(g, r, Checked, Enabled, hover || (Focused && ShowFocusCues));
            int left = r.Right + (int)(7 * Theme.Scale);
            TextRenderer.DrawText(g, Text, Font, new Rectangle(left, 0, Math.Max(0, Width - left), Height), Enabled ? Theme.Ink : Color.FromArgb(150, 158, 174),
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
        }
    }

    /// <summary>모서리가 둥근 흰 판. 글상자나 설명을 담습니다.</summary>
    class CardPanel : Panel
    {
        public CardPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Card;
            int p = (int)(12 * Theme.Scale);
            Padding = new Padding(p, (int)(10 * Theme.Scale), (int)(6 * Theme.Scale), (int)(10 * Theme.Scale));
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            using (SolidBrush back = new SolidBrush(Parent == null ? Theme.Page : Parent.BackColor)) g.FillRectangle(back, ClientRectangle);
            if (Width < 4 || Height < 4) return;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath path = Theme.Round(new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f), 8f * Theme.Scale))
            {
                using (SolidBrush b = new SolidBrush(Theme.Card)) g.FillPath(b, path);
                using (Pen pen = new Pen(Theme.Line)) g.DrawPath(pen, path);
            }
            g.SmoothingMode = SmoothingMode.Default;
        }
    }

    /// <summary>버튼 줄에서 주된 동작과 보조 동작 사이에 두는 가는 세로선.</summary>
    class BarGap : Control
    {
        public BarGap()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
            TabStop = false;
            Size = new Size((int)(13 * Theme.Scale), (int)(26 * Theme.Scale));
            Margin = new Padding(0, (int)(5 * Theme.Scale), (int)(4 * Theme.Scale), 0);
        }

        protected override void OnParentChanged(EventArgs e)
        {
            base.OnParentChanged(e);
            if (Parent != null) Parent.Layout += delegate { Invalidate(); };
        }

        /// <summary>같은 줄에서 앞뒤에 버튼이 있을 때만 선을 그립니다. 줄이 바뀌어 줄 끝이나 줄 처음에 혼자 남으면 그리지 않습니다.</summary>
        bool Between()
        {
            if (Parent == null) return true;
            int i = Parent.Controls.IndexOf(this);
            if (i <= 0 || i >= Parent.Controls.Count - 1) return false;
            Control before = Parent.Controls[i - 1], after = Parent.Controls[i + 1];
            return before.Bottom > Top && before.Top < Bottom && after.Bottom > Top && after.Top < Bottom;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(Parent == null ? Theme.Page : Parent.BackColor);
            if (!Between()) return;
            using (Pen pen = new Pen(Theme.Line)) e.Graphics.DrawLine(pen, Width / 2, 3, Width / 2, Height - 3);
        }
    }

    /// <summary>화면 맨 위의 제목과 한 줄 설명.</summary>
    class PageHeader : Control
    {
        public string Description = "";
        readonly Font titleFont;

        public PageHeader(Font baseFont)
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Font = baseFont;
            titleFont = new Font(baseFont.FontFamily, baseFont.Size + 6f * Theme.FontSim, FontStyle.Bold);
            Height = titleFont.Height + baseFont.Height + (int)(baseFont.Height * 1.5f);
            TabStop = false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) titleFont.Dispose();
            base.Dispose(disposing);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.Clear(Parent == null ? Theme.Page : Parent.BackColor);
            float scale = g.DpiX / 96f;
            int top = (int)(Font.Height * 0.55f);
            int bar = Math.Max(3, (int)(4 * scale));
            int textLeft = bar + (int)(10 * scale);
            // 제목 왼쪽의 금색 막대: 아이콘의 등딱지 색
            g.SmoothingMode = SmoothingMode.AntiAlias;
            RectangleF mark = new RectangleF(0, top + 2, bar, titleFont.Height + Font.Height - 2);
            using (GraphicsPath mp = Theme.Round(mark, bar / 2f))
            using (LinearGradientBrush gold = new LinearGradientBrush(new RectangleF(0, mark.Y - 1, bar, mark.Height + 2), Theme.GoldLight, Theme.GoldDark, LinearGradientMode.Vertical))
                g.FillPath(gold, mp);
            g.SmoothingMode = SmoothingMode.Default;
            TextFormatFlags flags = TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding;
            TextRenderer.DrawText(g, Text, titleFont, new Rectangle(textLeft, top, Width - textLeft, titleFont.Height), Theme.Navy, flags);
            // 설명이 한 줄에 다 들어가지 않으면 두 줄까지 내려 씁니다(좁은 창, 영어 화면에서 끝이 잘리지 않게).
            int lines = DescriptionLines();
            TextFormatFlags wrap = TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding;
            TextRenderer.DrawText(g, Description, Font, new Rectangle(textLeft + 1, top + titleFont.Height + 1, Width - textLeft - 1, Font.Height * lines + 2), Theme.InkSoft, lines > 1 ? wrap : flags);
        }

        int baseHeight;

        /// <summary>설명 글의 왼쪽 여백(금색 막대와 간격). 그릴 때와 같은 값입니다.</summary>
        int TextLeft()
        {
            float scale = Theme.Scale;
            return Math.Max(3, (int)(4 * scale)) + (int)(10 * scale) + 1;
        }

        /// <summary>지금 너비에서 설명이 몇 줄인가(1 또는 2). 세 줄이 넘는 설명은 두 줄에서 줄입니다.</summary>
        public int DescriptionLines()
        {
            if (string.IsNullOrEmpty(Description) || Width <= 0) return 1;
            int width = Math.Max(40, Width - TextLeft());
            Size one = TextRenderer.MeasureText(Description, Font, new Size(int.MaxValue, Font.Height), TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
            return one.Width <= width ? 1 : 2;
        }

        /// <summary>두 줄로도 다 들어가지 않는가(화면 점검용).</summary>
        public bool DescriptionCut()
        {
            if (string.IsNullOrEmpty(Description) || Width <= 0) return false;
            int width = Math.Max(40, Width - TextLeft());
            Size need = TextRenderer.MeasureText(Description, Font, new Size(width, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
            return need.Height > Font.Height * 2 + 2;
        }

        protected override void OnSizeChanged(EventArgs e)
        {
            base.OnSizeChanged(e);
            FitHeight();
        }

        /// <summary>설명이 두 줄이면 그만큼 키를 늘립니다.</summary>
        public void FitHeight()
        {
            if (baseHeight == 0) baseHeight = titleFont.Height + Font.Height + (int)(Font.Height * 1.5f);
            int want = baseHeight + (DescriptionLines() - 1) * Font.Height;
            if (Height != want) Height = want;
        }
    }

    /// <summary>종합 점수를 보여 주는 고리. Score가 0보다 작으면 아직 점수가 없다는 뜻입니다.</summary>
    class ScoreRing : Control
    {
        int score = -1;
        Color tone = Theme.Gold;
        bool spinning;
        int phase;
        readonly Timer timer = new Timer();

        public ScoreRing()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            TabStop = false;
            timer.Interval = 40;
            timer.Tick += delegate { phase = (phase + 8) % 360; Invalidate(); };
        }

        public void Show(int value, Color color)
        {
            score = Math.Max(-1, Math.Min(100, value));
            tone = color;
            Spinning = false;
            Invalidate();
        }

        /// <summary>검사하는 동안 고리의 한 조각이 돕니다.</summary>
        public bool Spinning
        {
            get { return spinning; }
            set { spinning = value; timer.Enabled = value; Invalidate(); }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) timer.Dispose();
            base.Dispose(disposing);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
            int size = Math.Min(Width, Height);
            float w = Math.Max(4f, size / 14f);
            RectangleF r = new RectangleF((Width - size) / 2f + w, (Height - size) / 2f + w, size - 2 * w, size - 2 * w);
            if (r.Width < 8) return;
            // 고리를 등딱지의 판처럼 여러 조각으로 나눠 그립니다. 점수만큼의 조각에 색이 들어옵니다.
            const int plates = 40;
            float step = 360f / plates, gap = 2.6f;
            int filled = score <= 0 ? 0 : Math.Max(1, (int)Math.Round(score * plates / 100.0));
            int head = phase * plates / 360;
            Color track = Color.FromArgb(40, 255, 255, 255);
            for (int i = 0; i < plates; i++)
            {
                Color c = track;
                if (spinning)
                {
                    int behind = (head - i + plates) % plates;
                    if (behind < 9) c = Color.FromArgb(255 - behind * 24, Theme.Gold);
                }
                else if (i < filled) c = tone;
                using (Pen plate = new Pen(c, w)) g.DrawArc(plate, r, -90f + i * step + gap / 2f, step - gap);
            }
            // 안쪽의 가는 은색 테: 방패 테두리의 느낌
            float inset = w * 0.95f;
            using (Pen rim = new Pen(Color.FromArgb(54, Theme.Silver), Math.Max(1f, size / 110f)))
                g.DrawEllipse(rim, r.X + inset, r.Y + inset, r.Width - 2 * inset, r.Height - 2 * inset);
            string big = spinning ? "…" : score < 0 ? "–" : score.ToString();
            using (Font number = new Font(Font.FontFamily, size * 0.24f, FontStyle.Bold, GraphicsUnit.Pixel))
            using (Font small = new Font(Font.FontFamily, Math.Max(9f, size * 0.105f), FontStyle.Regular, GraphicsUnit.Pixel))
            using (SolidBrush ink = new SolidBrush(score < 0 || spinning ? Theme.Silver : Color.White))
            using (SolidBrush soft = new SolidBrush(Theme.Steel))
            using (StringFormat mid = new StringFormat())
            {
                mid.Alignment = StringAlignment.Center;
                mid.LineAlignment = StringAlignment.Center;
                float cy = r.Y + r.Height / 2f;
                g.DrawString(big, number, ink, new RectangleF(r.X, cy - r.Height * 0.36f, r.Width, r.Height * 0.5f), mid);
                g.DrawString(Lang.T("종합 점수"), small, soft, new RectangleF(r.X, cy + r.Height * 0.10f, r.Width, r.Height * 0.24f), mid);
            }
        }
    }

    /// <summary>
    /// 결과 목록. 머리줄·행·선택 색을 직접 그리고, '판정'·'상태' 칸은 색 이름표로 보여 줍니다.
    /// 체크 상자의 동작(누르면 바뀜)은 Windows의 것을 그대로 쓰고 모양만 그립니다.
    /// </summary>
    class SList : ListView
    {
        Font headerFont, badgeFont;
        HeaderFill headerFill;
        ImageList rowHeight;

        public SList()
        {
            OwnerDraw = true;
            DoubleBuffered = true;
        }

        /// <summary>행의 높이(픽셀). 보이지 않는 그림 목록의 높이로 정합니다.</summary>
        public void SetRowHeight(int px)
        {
            if (rowHeight == null) { rowHeight = new ImageList(); rowHeight.ColorDepth = ColorDepth.Depth32Bit; }
            rowHeight.ImageSize = new Size(1, Math.Max(16, Math.Min(256, px)));
            SmallImageList = rowHeight;
        }

        protected override void OnFontChanged(EventArgs e)
        {
            base.OnFontChanged(e);
            if (headerFont != null) { headerFont.Dispose(); headerFont = null; }
            if (badgeFont != null) { badgeFont.Dispose(); badgeFont = null; }
            badgeWidth = 0;
            if (CardMode) ApplyCardHeight();
        }

        // ---------- 카드 모양 ----------
        // 표의 칸을 옆으로 늘어놓는 대신, 한 항목을 두세 줄짜리 카드 하나로 보여 줍니다.
        // 칸의 글자는 그대로 두고(다른 코드가 칸 번호로 읽습니다) 그리는 방법만 바꿉니다.

        public bool CardMode;
        int cBadge = -1, cTitle, cNote = -1, cardLines = 2, badgeWidth;
        int[] cSub = new int[0], cRight = new int[0];
        bool fitting, wasEmpty = true;
        ListViewItem hoverItem;
        /// <summary>목록이 비었을 때 가운데에 보여 줄 제목과 설명.</summary>
        public string EmptyTitle = "", EmptyHint = "";

        /// <summary>
        /// 카드 모양으로 바꿉니다. badge: 판정 이름표 칸(-1이면 없음), title: 굵게 쓸 칸,
        /// sub: 둘째 줄에 이어 쓸 칸들, right: 오른쪽에 쓸 칸들(첫 칸은 이름표 모양), note: 셋째 줄 칸(-1이면 두 줄).
        /// </summary>
        public void Cards(int badge, int title, int[] sub, int[] right, int note)
        {
            CardMode = true;
            cBadge = badge; cTitle = title; cNote = note;
            cSub = sub ?? new int[0];
            cRight = right ?? new int[0];
            cardLines = note >= 0 ? 3 : 2;
            HeaderStyle = ColumnHeaderStyle.None;
            BorderStyle = BorderStyle.None;
            BackColor = Theme.Page;
            ShowItemToolTips = false;
            ApplyCardHeight();
            FitCard();
        }

        void ApplyCardHeight()
        {
            int h = HeaderFont.Height + (Font.Height + (int)(2 * Theme.Scale)) * (cardLines - 1) + (int)(22 * Theme.Scale);
            SetRowHeight(h);
        }

        /// <summary>첫 칸을 목록 너비에 맞추고 나머지 칸은 접습니다. 카드 하나가 한 줄 전체를 씁니다.</summary>
        void FitCard()
        {
            if (!CardMode || fitting || Columns.Count == 0) return;
            fitting = true;
            try
            {
                int w = CardWidth();
                if (Columns[0].Width != w) Columns[0].Width = w;
                for (int i = 1; i < Columns.Count; i++) if (Columns[i].Width != 0) Columns[i].Width = 0;
            }
            catch { }
            finally { fitting = false; }
        }

        protected override void OnClientSizeChanged(EventArgs e) { base.OnClientSizeChanged(e); FitCard(); }

        [StructLayout(LayoutKind.Sequential)]
        struct ClientRect { public int Left, Top, Right, Bottom; }

        [DllImport("user32.dll")]
        static extern bool GetClientRect(IntPtr window, out ClientRect rect);

        /// <summary>카드 한 줄의 너비. 안쪽 너비에 딱 맞추면 Windows가 가로 스크롤 막대를 띄우므로 몇 픽셀 줄입니다.</summary>
        int CardWidth() { return Math.Max(60, ClientW() - Math.Max(4, (int)(5 * Theme.Scale))); }

        /// <summary>지금 보이는 안쪽 너비. 세로 스크롤 막대가 생기면 줄어드는데, Windows가 그때 크기 변경을 알려 주지 않아 직접 묻습니다.</summary>
        int ClientW()
        {
            if (Theme.OnWindows && IsHandleCreated)
            {
                try { ClientRect r; if (GetClientRect(Handle, out r) && r.Right > r.Left) return r.Right - r.Left; } catch { }
            }
            return ClientSize.Width;
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (hoverItem != null) { ListViewItem old = hoverItem; hoverItem = null; try { Invalidate(old.Bounds); } catch { } }
        }

        static string Cell(ListViewItem item, int index)
        {
            return index >= 0 && index < item.SubItems.Count ? item.SubItems[index].Text ?? "" : "";
        }

        const TextFormatFlags OneLine = TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis;

        void DrawCard(Graphics g, ListViewItem item, Rectangle r)
        {
            float s = g.DpiX / 96f;
            using (SolidBrush b = new SolidBrush(BackColor)) g.FillRectangle(b, r);
            int x = r.Left + (int)(2 * s);
            if (CheckBoxes)
            {
                int box = Math.Max(13, (int)(15 * s));
                Rectangle at = new Rectangle(r.Left + (int)(4 * s), r.Top + (r.Height - box) / 2, box, box);
                Theme.DrawCheck(g, at, item.Checked, true, item == hoverItem);
                x = at.Right + (int)(8 * s);
            }
            RectangleF card = new RectangleF(x, r.Top + 3f * s, r.Right - x - 5f * s, r.Height - 6f * s);
            if (card.Width < 60) return;

            bool selected = item.Selected, hot = item == hoverItem;
            string badgeText = Cell(item, cBadge), badgeRest = "";
            int cut = badgeText.IndexOf(" (");
            if (cut > 0) { badgeRest = badgeText.Substring(cut).Trim(' ', '(', ')'); badgeText = badgeText.Substring(0, cut); }
            int tone = Theme.ToneOf(badgeText);
            badgeText = Lang.T(badgeText);
            Color accent = tone == 1 ? Theme.DangerAccent : tone == 2 ? Theme.Gold : tone == 3 ? Theme.GoodAccent : tone == 4 ? Theme.Steel : Color.Empty;

            SmoothingMode old = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath path = Theme.Round(card, 8f * s))
            {
                Color fill = selected ? Color.FromArgb(255, 251, 236) : hot ? Color.FromArgb(249, 251, 255) : Theme.Card;
                using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, path);
                if (!accent.IsEmpty)
                {
                    Region clip = g.Clip;
                    g.SetClip(path, CombineMode.Intersect);
                    using (SolidBrush b = new SolidBrush(accent)) g.FillRectangle(b, card.X, card.Y, Math.Max(3f, 4f * s), card.Height);
                    g.Clip = clip;
                }
                using (Pen pen = new Pen(selected ? Theme.Gold : hot ? Theme.Steel : Theme.Line, selected ? Math.Max(1.4f, 1.5f * s) : 1f)) g.DrawPath(pen, path);
            }
            g.SmoothingMode = old;

            int pad = (int)(14 * s);
            int cx = (int)card.X + pad;
            int titleH = HeaderFont.Height, lineH = Font.Height, lead = (int)(2 * s);
            int block = titleH + (lineH + lead) * (cardLines - 1);
            int top = (int)card.Y + ((int)card.Height - block) / 2;

            if (cBadge >= 0)
            {
                if (badgeWidth == 0)
                    badgeWidth = TextRenderer.MeasureText(g, Lang.English ? "Vulnerable" : I18n.T("확인 불가"), BadgeFont, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width + (int)(18 * s);
                if (badgeText.Length > 0)
                {
                    Color ink = tone == 1 ? Theme.DangerInk : tone == 2 ? Theme.WarnInk : tone == 3 ? Theme.GoodInk : Theme.NoteInk;
                    Color back = tone == 1 ? Theme.DangerBack : tone == 2 ? Theme.WarnBack : tone == 3 ? Theme.GoodBack : Theme.NoteBack;
                    int bh = BadgeFont.Height + (int)(7 * s);
                    int twoLines = titleH + lineH + lead;
                    Rectangle pill = new Rectangle(cx, top + (twoLines - bh) / 2, badgeWidth, bh);
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (GraphicsPath pp = Theme.Round(new RectangleF(pill.X, pill.Y, pill.Width - 1, pill.Height - 1), bh / 2f))
                    using (SolidBrush b = new SolidBrush(back)) g.FillPath(b, pp);
                    g.SmoothingMode = old;
                    TextRenderer.DrawText(g, badgeText, BadgeFont, pill, ink, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis);
                }
                cx += badgeWidth + (int)(12 * s);
            }

            // 오른쪽: 첫 칸은 이름표, 나머지는 그 아래 작은 글씨
            string chip = Lang.T(cRight.Length > 0 ? Cell(item, cRight[0]) : "");
            if (chip == "-") chip = "";
            string extra = "";
            for (int i = 1; i < cRight.Length; i++) { string t = Lang.T(Cell(item, cRight[i])); if (t.Length > 0) extra += (extra.Length > 0 ? "  ·  " : "") + t; }
            int right = (int)card.Right - pad, rightW = 0;
            if (chip.Length > 0 || extra.Length > 0)
            {
                Size none = new Size(int.MaxValue, int.MaxValue);
                int chipW = chip.Length == 0 ? 0 : TextRenderer.MeasureText(g, chip, Font, none, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width + (int)(20 * s);
                int extraW = extra.Length == 0 ? 0 : TextRenderer.MeasureText(g, extra, Font, none, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width + 2;
                rightW = Math.Min((int)(card.Width * 0.32f), Math.Max(chipW, extraW));
                if (chip.Length > 0)
                {
                    int cw = Math.Min(chipW, rightW), ch = lineH + (int)(6 * s);
                    Rectangle cr = new Rectangle(right - cw, top + (titleH - ch) / 2, cw, ch);
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (GraphicsPath cp = Theme.Round(new RectangleF(cr.X, cr.Y, cr.Width - 1, cr.Height - 1), ch / 2f))
                    {
                        using (SolidBrush b = new SolidBrush(Color.FromArgb(238, 242, 250))) g.FillPath(b, cp);
                        using (Pen pen = new Pen(Color.FromArgb(206, 214, 230))) g.DrawPath(pen, cp);
                    }
                    g.SmoothingMode = old;
                    TextRenderer.DrawText(g, chip, Font, cr, Theme.NavyLight, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis);
                }
                if (extra.Length > 0)
                    TextRenderer.DrawText(g, extra, Font, new Rectangle(right - rightW, top + titleH + lead, rightW, lineH), Theme.InkSoft,
                        TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis);
            }
            int textRight = right - rightW - (rightW > 0 ? (int)(12 * s) : 0);
            if (textRight - cx < 20) return;

            Color titleInk = item.ForeColor;
            if (titleInk.ToArgb() == SystemColors.WindowText.ToArgb() || titleInk.ToArgb() == ForeColor.ToArgb()) titleInk = Theme.Ink;
            TextRenderer.DrawText(g, Lang.T(Cell(item, cTitle)), HeaderFont, new Rectangle(cx, top, textRight - cx, titleH), titleInk, OneLine);

            string sub = badgeRest;
            foreach (int i in cSub) { string t = Lang.T(Cell(item, i)); if (t.Length > 0) sub += (sub.Length > 0 ? "  ·  " : "") + t; }
            TextRenderer.DrawText(g, sub, Font, new Rectangle(cx, top + titleH + lead, textRight - cx, lineH), Theme.InkSoft, OneLine);

            if (cNote >= 0)
            {
                string note = Cell(item, cNote);
                if (note.Length > 0)
                    TextRenderer.DrawText(g, "→  " + note, Font, new Rectangle(cx, top + titleH + lead + lineH + lead, (int)card.Right - pad - cx, lineH), Theme.NoteInk, OneLine);
            }
        }

        const int WM_PAINT = 0x000F;

        const int WM_NCCALCSIZE = 0x0083, GWL_STYLE = -16, WS_HSCROLL = 0x00100000;

        [DllImport("user32.dll")]
        static extern int GetWindowLong(IntPtr window, int index);
        [DllImport("user32.dll")]
        static extern int SetWindowLong(IntPtr window, int index, int value);

        protected override void WndProc(ref Message m)
        {
            // 카드 모양에서는 옆으로 넘길 것이 없으므로 가로 스크롤 막대를 아예 띄우지 않습니다.
            // (Windows가 창 안쪽 크기를 계산하기 직전에 가로 스크롤 속성을 지웁니다.)
            if (CardMode && m.Msg == WM_NCCALCSIZE && Theme.OnWindows)
            {
                try
                {
                    int style = GetWindowLong(Handle, GWL_STYLE);
                    if ((style & WS_HSCROLL) != 0) SetWindowLong(Handle, GWL_STYLE, style & ~WS_HSCROLL);
                }
                catch { }
            }
            base.WndProc(ref m);
            if (m.Msg != WM_PAINT || !Theme.OnWindows) return;
            try
            {
                // 스크롤 막대가 생기거나 없어져 너비가 달라졌으면 카드 너비를 다시 맞춥니다(그리는 도중이 아니라 끝난 뒤에).
                if (CardMode && !fitting && Columns.Count > 0 && Columns[0].Width != CardWidth())
                    BeginInvoke((MethodInvoker)delegate { FitCard(); });
                bool empty = Items.Count == 0;
                if (!empty && wasEmpty) { wasEmpty = false; Invalidate(); return; }     // 빈 화면 안내를 지움
                wasEmpty = empty;
                if (!empty || EmptyTitle.Length == 0) return;
                using (Graphics g = Graphics.FromHwnd(Handle)) DrawEmpty(g);
            }
            catch { }
        }

        void DrawEmpty(Graphics g)
        {
            Rectangle r = ClientRectangle;
            int headerH = HeaderStyle == ColumnHeaderStyle.None ? 0 : HeaderFont.Height + (int)(10 * Theme.Scale);
            r = new Rectangle(r.Left, r.Top + headerH, r.Width, r.Height - headerH);
            if (r.Height < HeaderFont.Height * 3 || r.Width < 120) return;
            int th = HeaderFont.Height, hh = Font.Height;
            int y = r.Top + (r.Height - th - hh - (int)(6 * Theme.Scale)) / 2;
            TextFormatFlags mid = TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis;
            TextRenderer.DrawText(g, EmptyTitle, HeaderFont, new Rectangle(r.Left, y, r.Width, th), Theme.InkSoft, BackColor, mid);
            if (EmptyHint.Length > 0)
                TextRenderer.DrawText(g, EmptyHint, Font, new Rectangle(r.Left, y + th + (int)(6 * Theme.Scale), r.Width, hh), Theme.Steel, BackColor, mid);
        }

        Font HeaderFont { get { return headerFont ?? (headerFont = new Font(Font, FontStyle.Bold)); } }
        Font BadgeFont { get { return badgeFont ?? (badgeFont = new Font(Font, FontStyle.Bold)); } }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            if (Theme.OnWindows)
            {
                try { headerFill = new HeaderFill(this); } catch { headerFill = null; }
            }
            FitCard();
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            if (headerFill != null) { try { headerFill.ReleaseHandle(); } catch { } headerFill = null; }
            base.OnHandleDestroyed(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (headerFont != null) headerFont.Dispose();
                if (badgeFont != null) badgeFont.Dispose();
                if (rowHeight != null) rowHeight.Dispose();
            }
            base.Dispose(disposing);
        }

        internal static void PaintHeaderBack(Graphics g, Rectangle r, bool separator)
        {
            using (SolidBrush back = new SolidBrush(Theme.HeaderBack)) g.FillRectangle(back, r);
            using (Pen line = new Pen(Theme.Line))
            {
                g.DrawLine(line, r.Left, r.Bottom - 1, r.Right, r.Bottom - 1);
                if (separator) g.DrawLine(line, r.Right - 1, r.Top + r.Height / 4, r.Right - 1, r.Bottom - 1 - r.Height / 4);
            }
        }

        protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e)
        {
            Rectangle r = e.Bounds;
            PaintHeaderBack(e.Graphics, r, true);
            int pad = (int)(8 * e.Graphics.DpiX / 96f);
            Rectangle text = new Rectangle(r.Left + pad, r.Top, Math.Max(0, r.Width - pad - 4), r.Height);
            TextRenderer.DrawText(e.Graphics, e.Header.Text, HeaderFont, text, Theme.Navy,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
        }

        protected override void OnDrawItem(DrawListViewItemEventArgs e)
        {
            // 자세히 보기에서는 칸마다(OnDrawSubItem) 그립니다. 여기서 그리면 마우스를 올릴 때 행이 지워져 보입니다.
            if (View != View.Details) e.DrawDefault = true;
        }

        protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
        {
            Graphics g = e.Graphics;
            ListViewItem item = e.Item;
            Rectangle r = e.Bounds;
            if (e.ColumnIndex == 0 && Columns.Count > 0) r.Width = Columns[0].Width;   // 첫 칸의 영역이 행 전체로 오는 경우가 있습니다
            if (CardMode)
            {
                if (e.ColumnIndex == 0 && r.Width > 0 && r.Height > 0) DrawCard(g, item, r);
                return;
            }
            if (r.Width <= 0 || r.Height <= 0) return;
            float scale = g.DpiX / 96f;

            bool selected = item.Selected;
            Color back = BackColor;
            int own = item.BackColor.ToArgb();
            if (own != BackColor.ToArgb() && own != SystemColors.Window.ToArgb() && own != Color.White.ToArgb()) back = item.BackColor;
            if (selected) back = Focused ? Theme.RowSelected : Theme.RowSelectedIdle;
            using (SolidBrush b = new SolidBrush(back)) g.FillRectangle(b, r);
            using (Pen line = new Pen(selected ? back : Theme.RowLine)) g.DrawLine(line, r.Left, r.Bottom - 1, r.Right, r.Bottom - 1);

            int x = r.Left + (int)(8 * scale);
            if (e.ColumnIndex == 0 && CheckBoxes)
            {
                int box = Math.Max(13, (int)(15 * scale));
                Rectangle at = new Rectangle(r.Left + (int)(4 * scale), r.Top + (r.Height - box) / 2, box, box);
                Theme.DrawCheck(g, at, item.Checked, true, false);
                x = at.Right + (int)(7 * scale);
            }
            Rectangle cell = new Rectangle(x, r.Top, Math.Max(0, r.Right - x - (int)(4 * scale)), r.Height);
            if (cell.Width <= 0) return;
            string text = e.SubItem == null ? "" : e.SubItem.Text ?? "";

            // 영어 화면에서도 판정 칸을 알아보도록, 이름표는 번역하기 전의 글자로 판단합니다.
            int tone = Theme.ToneOf(text);
            if (tone != 0 && text.Length > 12 && text.IndexOf(" (") < 0) tone = 0;     // 긴 문장은 이름표가 아님
            if (tone != 0 && e.ColumnIndex > 1) tone = 0;
            text = Lang.T(text);
            if (tone != 0)
            {
                // '주의 (백신 미검사)'처럼 뒤에 설명이 붙으면 앞 낱말만 이름표로, 나머지는 보통 글자로 그립니다.
                string word = text, rest = "";
                int cut = text.IndexOf(" (");
                if (cut > 0) { word = text.Substring(0, cut); rest = text.Substring(cut); }
                Color ink = tone == 1 ? Theme.DangerInk : tone == 2 ? Theme.WarnInk : tone == 3 ? Theme.GoodInk : Theme.NoteInk;
                Color fill = tone == 1 ? Theme.DangerBack : tone == 2 ? Theme.WarnBack : tone == 3 ? Theme.GoodBack : Theme.NoteBack;
                Size ws = TextRenderer.MeasureText(g, word, BadgeFont, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
                int padX = (int)(8 * scale);
                int bh = Math.Min(r.Height - 4, ws.Height + (int)(6 * scale));
                int bw = Math.Min(cell.Width, ws.Width + padX * 2);
                Rectangle pill = new Rectangle(cell.Left, r.Top + (r.Height - bh) / 2, bw, bh);
                if (bw > padX * 2)
                {
                    SmoothingMode old = g.SmoothingMode;
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (GraphicsPath path = Theme.Round(new RectangleF(pill.X, pill.Y, pill.Width - 1, pill.Height - 1), bh / 2f))
                    using (SolidBrush b = new SolidBrush(fill)) g.FillPath(b, path);
                    g.SmoothingMode = old;
                    TextRenderer.DrawText(g, word, BadgeFont, pill, ink,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis);
                    if (rest.Length > 0 && cell.Right - pill.Right > padX)
                        TextRenderer.DrawText(g, rest.TrimStart(), Font, new Rectangle(pill.Right + (int)(6 * scale), r.Top, cell.Right - pill.Right - (int)(6 * scale), r.Height), Theme.InkSoft,
                            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis);
                    return;
                }
            }

            Color fore = item.ForeColor;
            if (fore.ToArgb() == SystemColors.WindowText.ToArgb()) fore = ForeColor;
            TextRenderer.DrawText(g, text, Font, cell, fore,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis);
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            // Windows는 마우스가 처음 올라간 행을 한 번 더 그리게 하는데, 그때 칸 그리기가 빠지는 일이 있어 그 행을 다시 그리게 합니다.
            ListViewItem item = GetItemAt(e.X, e.Y);
            if (item != null && item != lastHover) { lastHover = item; Invalidate(item.Bounds); }
            if (CardMode && item != hoverItem)
            {
                ListViewItem before = hoverItem;
                hoverItem = item;
                try { if (before != null) Invalidate(before.Bounds); if (item != null) Invalidate(item.Bounds); } catch { }
            }
        }

        ListViewItem lastHover;

        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }

        /// <summary>머리줄에서 마지막 칸 오른쪽의 빈 자리를 같은 색으로 칠합니다(Windows는 그 자리를 따로 그립니다).</summary>
        sealed class HeaderFill : NativeWindow
        {
            const int WM_PAINT = 0x000F, LVM_GETHEADER = 0x101F, HDM_GETITEMCOUNT = 0x1200, HDM_GETITEMRECT = 0x1207;

            [StructLayout(LayoutKind.Sequential)]
            struct RECT { public int Left, Top, Right, Bottom; }

            [DllImport("user32.dll")]
            static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
            [DllImport("user32.dll", EntryPoint = "SendMessage")]
            static extern IntPtr SendMessageRect(IntPtr hWnd, int msg, IntPtr wParam, ref RECT lParam);
            [DllImport("user32.dll")]
            static extern bool GetClientRect(IntPtr hWnd, out RECT rect);

            public HeaderFill(ListView owner)
            {
                IntPtr header = SendMessage(owner.Handle, LVM_GETHEADER, IntPtr.Zero, IntPtr.Zero);
                if (header != IntPtr.Zero) AssignHandle(header);
            }

            protected override void WndProc(ref Message m)
            {
                base.WndProc(ref m);
                if (m.Msg != WM_PAINT) return;
                try
                {
                    RECT client;
                    if (!GetClientRect(Handle, out client)) return;
                    int count = (int)SendMessage(Handle, HDM_GETITEMCOUNT, IntPtr.Zero, IntPtr.Zero);
                    int right = 0;
                    for (int i = 0; i < count; i++)
                    {
                        RECT rc = new RECT();
                        SendMessageRect(Handle, HDM_GETITEMRECT, (IntPtr)i, ref rc);
                        if (rc.Right > right) right = rc.Right;
                    }
                    if (right >= client.Right) return;
                    using (Graphics g = Graphics.FromHwnd(Handle))
                        PaintHeaderBack(g, new Rectangle(right, 0, client.Right - right, client.Bottom), false);
                }
                catch { }
            }
        }
    }
}
