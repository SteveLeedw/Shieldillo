// 개발용: 넣어 둔 글꼴과 Windows 기본 글꼴을 같은 글로 여러 크기에 그려 그림 파일로 남깁니다.
// 화면 배율이 낮은 모니터(글자가 12~13픽셀)에서 어느 쪽이 더 또렷한지 눈으로 비교하려고 만든 것입니다.
//   Shieldillo.exe --fonttest 결과.png
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Windows.Forms;

namespace SecurityCheck.App
{
    static class FontTest
    {
        public static void Run(string path)
        {
            string sample = "위험 항목 모두 조치 · 체크한 항목 허용 · 원격 데스크톱 꺼져 있음 Shieldillo 0.7.0 C:\\Users\\Temp 84점";
            int[] px = { 12, 13, 14, 15, 16, 18 };
            FontFamily own = Fonts.Family, sys = SystemFonts.MessageBoxFont.FontFamily;
            using (Bitmap bmp = new Bitmap(1000, px.Length * 2 * 34 + 60, PixelFormat.Format32bppArgb))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.White);
                int y = 8;
                using (Font note = new Font(sys, 12f, FontStyle.Regular, GraphicsUnit.Pixel))
                    TextRenderer.DrawText(g, "넣은 글꼴: " + (own == null ? "읽지 못함 (" + Fonts.Problem + ")" : own.Name) + "   /   기본 글꼴: " + sys.Name, note, new Point(8, y), Color.Gray, Color.White);
                y += 26;
                foreach (int size in px)
                {
                    foreach (FontFamily f in new FontFamily[] { own, sys })
                    {
                        if (f == null) { y += 34; continue; }
                        using (Font regular = new Font(f, size, FontStyle.Regular, GraphicsUnit.Pixel))
                        using (Font bold = new Font(f, size, FontStyle.Bold, GraphicsUnit.Pixel))
                        {
                            TextRenderer.DrawText(g, size + "px", regular, new Point(8, y), Color.Gray, Color.White);
                            TextRenderer.DrawText(g, sample, regular, new Point(60, y), Color.FromArgb(16, 28, 48), Color.White);
                            TextRenderer.DrawText(g, "굵게 Bold 84", bold, new Point(860, y), Color.FromArgb(16, 28, 48), Color.White);
                        }
                        y += 34;
                    }
                }
                bmp.Save(path, ImageFormat.Png);
            }
        }
    }
}
