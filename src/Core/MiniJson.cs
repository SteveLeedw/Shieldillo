// 작은 JSON 해석기. 브라우저의 설정 파일(Preferences, manifest.json 등)을 읽는 데 씁니다.
// 결과: 객체는 Dictionary<string, object>, 배열은 List<object>, 문자열은 string, 숫자는 double, 참·거짓은 bool, null은 null.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace SecurityCheck.Core
{
    public static class MiniJson
    {
        const int MaxDepth = 200;

        class Cursor
        {
            public string S;
            public int I;
            public int Depth;
        }

        /// <summary>해석에 실패하면 FormatException을 던집니다.</summary>
        public static object Parse(string text)
        {
            if (text == null) throw new FormatException(I18n.T("빈 입력"));
            Cursor c = new Cursor();
            c.S = text;
            c.I = (text.Length > 0 && text[0] == '﻿') ? 1 : 0;
            object v = Value(c);
            Ws(c);
            if (c.I != c.S.Length) throw new FormatException(I18n.T("JSON 뒤에 내용이 남음(위치 ") + c.I + ")");
            return v;
        }

        /// <summary>해석에 실패하면 null.</summary>
        public static object TryParse(string text)
        {
            try { return Parse(text); }
            catch (FormatException) { return null; }
        }

        static void Ws(Cursor c)
        {
            while (c.I < c.S.Length)
            {
                char ch = c.S[c.I];
                if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') c.I++;
                else break;
            }
        }

        static object Value(Cursor c)
        {
            Ws(c);
            if (c.I >= c.S.Length) throw new FormatException(I18n.T("값이 와야 할 자리에서 끝남"));
            char ch = c.S[c.I];
            if (ch == '{') return Obj(c);
            if (ch == '[') return Arr(c);
            if (ch == '"') return Str(c);
            if (ch == 't') { Expect(c, "true"); return true; }
            if (ch == 'f') { Expect(c, "false"); return false; }
            if (ch == 'n') { Expect(c, "null"); return null; }
            if (ch == '-' || (ch >= '0' && ch <= '9')) return Num(c);
            throw new FormatException(I18n.T("알 수 없는 글자 '") + ch + I18n.T("' (위치 ") + c.I + ")");
        }

        static void Expect(Cursor c, string word)
        {
            if (string.CompareOrdinal(c.S, c.I, word, 0, word.Length) != 0) throw new FormatException(I18n.T("알 수 없는 값(위치 ") + c.I + ")");
            c.I += word.Length;
        }

        static object Num(Cursor c)
        {
            int start = c.I;
            while (c.I < c.S.Length)
            {
                char ch = c.S[c.I];
                if ((ch >= '0' && ch <= '9') || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E') c.I++;
                else break;
            }
            double d;
            if (!double.TryParse(c.S.Substring(start, c.I - start), NumberStyles.Float, CultureInfo.InvariantCulture, out d))
                throw new FormatException(I18n.T("숫자 형식 오류(위치 ") + start + ")");
            return d;
        }

        static string Str(Cursor c)
        {
            c.I++;   // 여는 따옴표
            StringBuilder sb = null;
            int start = c.I;
            while (true)
            {
                if (c.I >= c.S.Length) throw new FormatException(I18n.T("문자열이 닫히지 않음"));
                char ch = c.S[c.I];
                if (ch == '"')
                {
                    string plain = c.S.Substring(start, c.I - start);
                    c.I++;
                    return sb == null ? plain : sb.Append(plain).ToString();
                }
                if (ch == '\\')
                {
                    if (sb == null) sb = new StringBuilder();
                    sb.Append(c.S, start, c.I - start);
                    c.I++;
                    if (c.I >= c.S.Length) throw new FormatException(I18n.T("문자열이 닫히지 않음"));
                    char e = c.S[c.I++];
                    switch (e)
                    {
                        case 'n': sb.Append('\n'); break;
                        case 't': sb.Append('\t'); break;
                        case 'r': sb.Append('\r'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'u':
                            if (c.I + 4 > c.S.Length) throw new FormatException(I18n.T("\\u 뒤가 짧음"));
                            int code;
                            if (!int.TryParse(c.S.Substring(c.I, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code))
                                throw new FormatException(I18n.T("\\u 형식 오류"));
                            sb.Append((char)code);
                            c.I += 4;
                            break;
                        default: sb.Append(e); break;   // \" \\ \/
                    }
                    start = c.I;
                    continue;
                }
                c.I++;
            }
        }

        static object Arr(Cursor c)
        {
            if (++c.Depth > MaxDepth) throw new FormatException(I18n.T("너무 깊은 구조"));
            c.I++;
            List<object> list = new List<object>();
            Ws(c);
            if (c.I < c.S.Length && c.S[c.I] == ']') { c.I++; c.Depth--; return list; }
            while (true)
            {
                list.Add(Value(c));
                Ws(c);
                if (c.I >= c.S.Length) throw new FormatException(I18n.T("배열이 닫히지 않음"));
                char ch = c.S[c.I++];
                if (ch == ']') break;
                if (ch != ',') throw new FormatException(I18n.T("배열에서 , 가 와야 함(위치 ") + (c.I - 1) + ")");
            }
            c.Depth--;
            return list;
        }

        static object Obj(Cursor c)
        {
            if (++c.Depth > MaxDepth) throw new FormatException(I18n.T("너무 깊은 구조"));
            c.I++;
            Dictionary<string, object> d = new Dictionary<string, object>(StringComparer.Ordinal);
            Ws(c);
            if (c.I < c.S.Length && c.S[c.I] == '}') { c.I++; c.Depth--; return d; }
            while (true)
            {
                Ws(c);
                if (c.I >= c.S.Length || c.S[c.I] != '"') throw new FormatException(I18n.T("객체의 이름이 와야 함(위치 ") + c.I + ")");
                string key = Str(c);
                Ws(c);
                if (c.I >= c.S.Length || c.S[c.I] != ':') throw new FormatException(I18n.T(": 가 와야 함(위치 ") + c.I + ")");
                c.I++;
                d[key] = Value(c);
                Ws(c);
                if (c.I >= c.S.Length) throw new FormatException(I18n.T("객체가 닫히지 않음"));
                char ch = c.S[c.I++];
                if (ch == '}') break;
                if (ch != ',') throw new FormatException(I18n.T("객체에서 , 가 와야 함(위치 ") + (c.I - 1) + ")");
            }
            c.Depth--;
            return d;
        }

        // ---------- 꺼내 쓰기 ----------

        public static Dictionary<string, object> AsObj(object o) { return o as Dictionary<string, object>; }
        public static List<object> AsList(object o) { return o as List<object>; }
        public static string AsString(object o) { return o as string; }

        public static bool? AsBool(object o)
        {
            if (o is bool) return (bool)o;
            return null;
        }

        public static int? AsInt(object o)
        {
            if (o is double) return (int)(double)o;
            string s = o as string;
            int v;
            if (s != null && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v)) return v;
            return null;
        }

        /// <summary>객체 안으로 이름을 따라 들어갑니다. 중간에 없으면 null.</summary>
        public static object Get(object root, params string[] names)
        {
            object cur = root;
            foreach (string n in names)
            {
                Dictionary<string, object> d = cur as Dictionary<string, object>;
                if (d == null) return null;
                if (!d.TryGetValue(n, out cur)) return null;
            }
            return cur;
        }
    }
}
