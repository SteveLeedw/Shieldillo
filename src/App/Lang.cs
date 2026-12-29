// 화면 언어(한국어·영어). 화면을 만드는 코드는 한글 문구를 그대로 쓰고, 영어를 고르면 이 표로 바꿔 보여 줍니다.
// 문구 표는 Core의 I18n에 있습니다. 여기서는 이미 만들어진 화면의 글자를 바꾸는 일만 합니다.
using System;
using System.Collections.Generic;
using System.Windows.Forms;
using SecurityCheck.Core;

namespace SecurityCheck.App
{
    static class Lang
    {
        /// <summary>영어 화면이면 true.</summary>
        public static bool English { get { return I18n.English; } set { I18n.English = value; } }

        /// <summary>설정에 저장하는 값: "ko" 또는 "en".</summary>
        public static string Code { get { return English ? "en" : "ko"; } }

        /// <summary>저장된 값이 없으면 Windows 표시 언어를 따릅니다(한국어가 아니면 영어).</summary>
        public static void Init(string saved)
        {
            if (saved == "en") English = true;
            else if (saved == "ko") English = false;
            else
            {
                try { English = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName != "ko"; }
                catch { English = false; }
            }
        }

        /// <summary>표에 있으면 영어로, 없으면 그대로 돌려줍니다. 한국어 화면에서는 늘 그대로입니다.</summary>
        public static string T(string text) { return I18n.T(text); }

        /// <summary>이미 만들어진 화면의 글자(버튼, 이름표, 목록 머리줄 등)를 한 번에 바꿉니다.</summary>
        public static void Apply(Control root)
        {
            if (!English || root == null) return;
            if (!(root is TextBoxBase) && !(root is ListBox) && !(root is WordMark))
            {
                string t = T(root.Text);
                if (!ReferenceEquals(t, root.Text)) root.Text = t;
            }
            PageHeader head = root as PageHeader;
            if (head != null) { head.Description = T(head.Description); head.FitHeight(); head.Invalidate(); }
            SList list = root as SList;
            if (list != null)
            {
                list.EmptyTitle = T(list.EmptyTitle);
                list.EmptyHint = T(list.EmptyHint);
                foreach (ColumnHeader c in list.Columns) c.Text = T(c.Text);
            }
            foreach (Control child in root.Controls) Apply(child);
        }

    }
}
