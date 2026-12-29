#!/usr/bin/env python3
# Shieldillo 의견 파일(여러 사람이 보낸 .txt)을 모아 한 장의 보고서로 만듭니다.
#   python3 shieldillo_feedback_report.py <의견 파일들이 든 폴더> [--strings <I18n.Strings.cs>] [--out 보고서.md]
# 폴더에는 [파일로 저장]으로 만든 .txt와, Google 설문지 '응답' 탭에서 내려받은 .csv를 함께 둘 수 있습니다(설문 응답 한 줄이 한 사람).
# 읽는 것: 의견 파일의 '환경', 쓰는 사람이 적은 1~3번, '사용 기록'의 최근 기록 줄(시각|켠 순번|종류|이름|값).
# 영어 화면에서 만든 파일은 이름이 영어로 적혀 있으므로, --strings로 번역 표를 주면 한글 이름으로 되돌려 한데 셉니다.
import os, re, sys, glob, csv, collections, statistics

LINE = re.compile(r'^(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\|(\d+)\|([a-z\-]+)\|(.*)\|([^|]*)$')
PAGES = ['점검', '파일 직접 점검', '실시간 감시', '개인정보', '사건', '조치·복구', '자동 실행', 'PC 설정', '브라우저', '보안 프로그램', '성능', '환경']


def load_reverse(strings_path):
    """I18n.Strings.cs의  m["한글"] = "English";  줄에서 영어 → 한글 표를 만듭니다."""
    rev = {}
    if not strings_path or not os.path.exists(strings_path):
        return rev
    pat = re.compile(r'^\s*m\["((?:[^"\\]|\\.)*)"\]\s*=\s*"((?:[^"\\]|\\.)*)";')
    def unesc(s):
        return s.replace('\\r', '\r').replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')
    def shown(s):          # 의견 글에 적히는 모양: 첫 줄만, 앞뒤 빈칸 없이, 길면 90자
        s = unesc(s).strip()
        for cut in ('\r', '\n'):
            i = s.find(cut)
            if i > 0:
                s = s[:i]
        s = s.replace('|', '/')
        return s[:90] + '…' if len(s) > 90 else s
    for raw in open(strings_path, encoding='utf-8-sig'):
        m = pat.match(raw)
        if m:
            ko, en = shown(m.group(1)), shown(m.group(2))
            if en and en not in rev:
                rev[en] = ko
    return rev


def detail(d):
    out = {}
    for part in d.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            out[k] = int(v) if re.fullmatch(r'-?\d+', v) else v
    return out


def parse(path, rev):
    text = open(path, encoding='utf-8-sig', errors='replace').read()
    return parse_text(os.path.basename(path), text, rev)


def parse_csv(path, rev):
    """Google 설문지 응답 CSV: 붙여 넣은 의견 글과, 설문에서 따로 답한 것을 한 사람으로 묶습니다."""
    out = []
    with open(path, encoding='utf-8-sig', errors='replace', newline='') as f:
        rows = list(csv.reader(f))
    if len(rows) < 2:
        return out
    head = rows[0]
    def col(*words):
        for i, h in enumerate(head):
            if any(w.lower() in h.lower() for w in words):
                return i
        return -1
    c_paste, c_av, c_block = col('붙여 넣기', 'paste'), col('어떤 백신', 'which antivirus'), col('막거나 지웠', 'block or remove')
    c_1, c_2, c_3 = col('불편했거나', 'inconvenient'), col('잘못 잡았다고', 'flagged by mistake'), col('있었으면', 'features you would like')
    def cell(r, i):
        return r[i].strip() if 0 <= i < len(r) else ''
    for n, r in enumerate(rows[1:], 1):
        t = parse_text('%s#%d' % (os.path.splitext(os.path.basename(path))[0], n), cell(r, c_paste), rev)
        # 설문에서 따로 적은 답이 있으면 붙여 넣은 글의 1~3번보다 앞에 둡니다
        for key, i in (('1', c_1), ('2', c_2), ('3', c_3)):
            if cell(r, i):
                t['notes'][key] = (cell(r, i) + ('\n' + t['notes'][key] if key in t['notes'] else '')).strip()
        if cell(r, c_av) and t['env'].get('av', '?') == '?':
            t['env']['av'] = cell(r, c_av)
        t['form'] = {'av': cell(r, c_av), 'blocked': cell(r, c_block), 'when': cell(r, 0)}
        out.append(t)
    return out


def parse_text(name, text, rev):
    text = text.replace('\r\n', '\n')
    t = {'file': name, 'events': [], 'notes': {}, 'env': {}}
    m = re.search(r'^Shieldillo (\d+\.\d+\.\d+)', text, re.M)
    t['env']['version'] = m.group(1) if m else '?'
    m = re.search(r'^Windows: (.+)$', text, re.M)
    t['env']['windows'] = m.group(1).strip() if m else '?'
    m = re.search(r'(\d{3,5}x\d{3,5}) · \D*?(\d{2,3})% · \D*?(한국어|English)', text)
    if m:
        t['env']['screen'], t['env']['scale'], t['env']['lang'] = m.group(1), int(m.group(2)), m.group(3)
    m = re.search(r'^(?:권한|Rights):? (.+?) · (?:백신|antivirus):? (.+?) · AMSI:? (.+)$', text, re.M | re.I)
    if m:
        t['env']['admin'], t['env']['av'], t['env']['amsi'] = m.group(1), m.group(2), m.group(3)
    # 쓰는 사람이 적은 1~3번: "----- N. " 줄과 다음 "-----" 줄 사이에서 안내 줄(첫 줄)을 뺀 것
    blocks = re.split(r'^----- ', text, flags=re.M)
    for b in blocks:
        m = re.match(r'([123])\. [^\n]*\n(.*)', b, re.S)
        if not m:
            continue
        body = m.group(2).strip('\n').split('\n')
        if m.group(1) in ('1', '2') and body:      # 1·2번은 첫 줄이 안내 글
            body = body[1:]
        written = '\n'.join(l for l in body if l.strip()).strip()
        if written:
            t['notes'][m.group(1)] = written
    for raw in text.split('\n'):
        m = LINE.match(raw)
        if not m:
            continue
        mo, dd, hh, mi, ss, sess, kind, name, det = m.groups()
        name = rev.get(name, name).replace(" ({0})", "")
        t['events'].append({'t': ((int(mo) * 31 + int(dd)) * 24 + int(hh)) * 3600 + int(mi) * 60 + int(ss), 's': int(sess), 'kind': kind, 'name': name, 'd': detail(det), 'raw': raw})
    t['has_usage'] = len(t['events']) > 0
    return t


def per_tester(t):
    ev = t['events']
    r = collections.OrderedDict()
    r['file'] = t['file']
    r['version'] = t['env'].get('version', '?')
    r['windows'] = t['env'].get('windows', '?')
    r['scale'] = t['env'].get('scale', '?')
    r['lang'] = t['env'].get('lang', '?')
    r['av'] = t['env'].get('av', '?')
    sessions = sorted({e['s'] for e in ev})
    r['sessions'] = len(sessions)
    total = 0
    for s in sessions:
        ts = [e['t'] for e in ev if e['s'] == s]
        total += max(ts) - min(ts)
    r['minutes'] = round(total / 60, 1)
    r['pages'] = sorted({e['name'] for e in ev if e['kind'] == 'page'}, key=lambda p: PAGES.index(p) if p in PAGES else 99)
    r['quick'] = sum(1 for e in ev if e['kind'] == 'scan' and e['name'] == 'quick')
    r['full'] = sum(1 for e in ev if e['kind'] == 'scan' and e['name'] == 'full')
    r['pii'] = sum(1 for e in ev if e['kind'] == 'pii')
    r['guard'] = sum(1 for e in ev if e['kind'] == 'guard' and e['name'] == 'on')
    r['fixes_ok'] = sum(1 for e in ev if e['kind'] == 'fix' and e['d'].get('ok') == 1)
    r['fixes_failed'] = sum(1 for e in ev if e['kind'] == 'fix' and e['d'].get('ok') == 0)
    r['not_pii'] = sum(e['d'].get('n', 1) for e in ev if e['kind'] == 'not-pii')
    r['warns'] = sum(1 for e in ev if e['kind'] == 'warn')
    r['crashes'] = sum(1 for e in ev if e['kind'] == 'crash')
    peaks = [e['d'].get('mb', 0) for e in ev if e['kind'] == 'mem'] + [e['d'].get('peak', 0) for e in ev if e['kind'] == 'stop']
    r['peak_mb'] = max(peaks) if peaks else 0
    ready = [e['d'].get('ms') for e in ev if e['kind'] == 'ready' and isinstance(e['d'].get('ms'), int)]
    r['ready_ms'] = ready[-1] if ready else None
    inv = [e['d'].get('sec') for e in ev if e['kind'] == 'inventory' and isinstance(e['d'].get('sec'), int)]
    r['inventory_sec'] = inv[-1] if inv else None
    return r


def dwell(ev):
    """화면별 머문 초: 다음 page나 stop까지. 끝났다는 줄이 없는 실행(갑자기 꺼짐, 의견을 만들던 실행)은 그 실행의 마지막 기록까지."""
    out = collections.Counter()
    last = None
    end = {}
    for e in ev:
        end[e['s']] = e['t']
    seen = {}
    for e in ev:
        if last and (e['kind'] in ('page', 'stop') or e['s'] != last['s']):
            until = e['t'] if e['s'] == last['s'] else seen.get(last['s'], last['t'])
            out[last['name']] += max(0, min(4 * 3600, until - last['t']))
            last = None
        seen[e['s']] = e['t']
        if e['kind'] == 'page':
            last = e
    if last:
        out[last['name']] += max(0, min(4 * 3600, end.get(last['s'], last['t']) - last['t']))
    return out


def friction(t):
    """막힌 흔적: 같은 버튼을 3초 안에 거듭 누름, 3초도 안 머문 화면, 1분 안에 끈 실행, 멈춘 검사."""
    ev = t['events']
    out = []
    for a, b in zip(ev, ev[1:]):
        if a['kind'] == 'click' and b['kind'] == 'click' and a['name'] == b['name'] and a['s'] == b['s'] and b['t'] - a['t'] <= 3:
            out.append(('거듭 누름', a['name']))
    last = None
    for e in ev:
        if last and e['kind'] in ('page', 'stop') and e['s'] == last['s'] and e['t'] - last['t'] < 3 and e['kind'] == 'page':
            out.append(('바로 떠난 화면', last['name']))
        if e['kind'] == 'page':
            last = e
    for e in ev:
        if e['kind'] == 'stop' and isinstance(e['d'].get('sec'), int) and e['d']['sec'] < 60:
            out.append(('1분 안에 끔', '-'))
        if e['kind'] in ('scan', 'pii') and e['d'].get('cancel') == 1:
            out.append(('검사를 멈춤', e['kind'] + ' ' + e['name']))
        if e['kind'] == 'scan-error':
            out.append(('검사 오류', e['name']))
    return out


def table(rows, heads):
    out = ['| ' + ' | '.join(heads) + ' |', '|' + '|'.join(['---'] * len(heads)) + '|']
    for r in rows:
        out.append('| ' + ' | '.join(str(x) for x in r) + ' |')
    return '\n'.join(out)


def report(testers):
    n = len(testers)
    used = [t for t in testers if t['has_usage']]
    L = []
    L.append('# Shieldillo 시험 의견 모음')
    L.append('')
    L.append('의견 파일 %d개 · 사용 기록이 든 것 %d개' % (n, len(used)))
    L.append('')
    L.append('## 사람별')
    rows = []
    for t in testers:
        r = per_tester(t)
        rows.append([r['file'], r['version'], r['windows'].split('·')[0].replace('Microsoft Windows NT ', '').strip(), str(r['scale']) + '%', r['lang'], r['av'], r['sessions'], r['minutes'],
                     len(r['pages']), '%d/%d' % (r['quick'], r['full']), r['pii'], r['guard'], '%d/%d' % (r['fixes_ok'], r['fixes_failed']), r['not_pii'], r['warns'], r['crashes'], r['peak_mb'],
                     '-' if r['ready_ms'] is None else round(r['ready_ms'] / 1000, 1)])
    L.append(table(rows, ['파일', '버전', 'Windows', '배율', '언어', '백신', '켠 횟수', '쓴 시간(분)', '연 화면 수', '점검 빠른/정밀', '개인정보 검사', '감시 켬', '설정 조치 성공/실패', '개인정보 아님', '경고', '오류', '메모리 최고(MB)', '창 뜨는 시간(초)']))
    L.append('')

    forms = [t for t in testers if t.get('form')]
    if forms:
        L.append('## 백신이 막았나 (설문에서 고른 답)')
        c = collections.Counter((t['form']['av'] or '(답 없음)', t['form']['blocked'] or '(답 없음)') for t in forms)
        L.append(table([[av, bl, k] for (av, bl), k in sorted(c.items(), key=lambda x: -x[1])], ['백신', '막거나 지웠나', '사람']))
        nolog = [t['file'] for t in forms if not t['has_usage']]
        if nolog:
            L.append('')
            L.append('의견 글을 붙여 넣지 않은 응답: ' + ', '.join(nolog))
        L.append('')

    # 어디까지 갔나
    L.append('## 어디까지 써 봤나 (사람 수)')
    steps = [('프로그램을 켬', lambda e: e['kind'] == 'start'), ('빠른 검사를 끝냄', lambda e: e['kind'] == 'scan' and e['d'].get('cancel') != 1),
             ('항목을 자세히 봄(살펴보기·자세히)', lambda e: e['kind'] in ('review', 'detail')), ('조치를 해 봄', lambda e: e['kind'] in ('remedy', 'fix')),
             ('되돌려 봄', lambda e: e['kind'] == 'undo'), ('개인정보 검사를 끝냄', lambda e: e['kind'] == 'pii' and e['d'].get('cancel') != 1),
             ('실시간 감시를 켬', lambda e: e['kind'] == 'guard' and e['name'] == 'on'), ('의견 미리 보기를 엶', lambda e: e['kind'] == 'feedback')]
    rows = []
    for name, f in steps:
        k = sum(1 for t in used if any(f(e) for e in t['events']))
        rows.append([name, k, '%d%%' % (100 * k // max(1, len(used)))])
    L.append(table(rows, ['단계', '사람', '비율']))
    L.append('')

    # 화면
    L.append('## 화면')
    opened, people, secs = collections.Counter(), collections.Counter(), collections.Counter()
    for t in used:
        seen = set()
        for e in t['events']:
            if e['kind'] == 'page':
                opened[e['name']] += 1
                seen.add(e['name'])
        for p in seen:
            people[p] += 1
        secs.update(dwell(t['events']))
    names = [p for p in PAGES] + sorted(p for p in opened if p not in PAGES)
    rows = [[p, people[p], opened[p], round(secs[p] / 60, 1)] for p in names]
    L.append(table(rows, ['화면', '연 사람', '연 횟수', '머문 시간(분, 모두 합쳐)']))
    never = [p for p in PAGES if people[p] == 0]
    if used and never:
        L.append('')
        L.append('아무도 열지 않은 화면: ' + ', '.join(never))
    L.append('')

    # 버튼
    L.append('## 버튼 (많이 누른 순)')
    clicks, cpeople = collections.Counter(), collections.Counter()
    for t in used:
        seen = set()
        for e in t['events']:
            if e['kind'] in ('click', 'check'):
                clicks[e['name']] += 1
                seen.add(e['name'])
        for c in seen:
            cpeople[c] += 1
    L.append(table([[c, k, cpeople[c]] for c, k in clicks.most_common(40)], ['버튼', '횟수', '누른 사람']))
    L.append('')

    # 검사 시간
    L.append('## 검사에 걸린 시간과 결과')
    def stats(xs):
        return '-' if not xs else '가운데 %s · 가장 작음 %s · 가장 큼 %s (%d개)' % (round(statistics.median(xs)), min(xs), max(xs), len(xs))
    q = [e['d']['sec'] for t in used for e in t['events'] if e['kind'] == 'scan' and e['name'] == 'quick' and isinstance(e['d'].get('sec'), int)]
    f = [e['d']['sec'] for t in used for e in t['events'] if e['kind'] == 'scan' and e['name'] == 'full' and isinstance(e['d'].get('sec'), int)]
    p = [e['d']['sec'] for t in used for e in t['events'] if e['kind'] == 'pii' and isinstance(e['d'].get('sec'), int)]
    sc = [e['d']['score'] for t in used for e in t['events'] if e['kind'] == 'scan' and isinstance(e['d'].get('score'), int) and e['d']['score'] >= 0]
    inv = [e['d']['sec'] for t in used for e in t['events'] if e['kind'] == 'inventory' and isinstance(e['d'].get('sec'), int)]
    L.append('- 빠른 검사(초): ' + stats(q))
    L.append('- 정밀 검사(초): ' + stats(f))
    L.append('- 개인정보 검사(초): ' + stats(p))
    L.append('- 실시간 감시의 첫 훑기(초): ' + stats(inv))
    L.append('- 종합 점수: ' + stats(sc))
    found = collections.Counter()
    for t in used:
        for e in t['events']:
            if e['kind'] == 'found':
                found[e['name'] + ' 위험'] += e['d'].get('risk', 0)
                found[e['name'] + ' 주의'] += e['d'].get('caution', 0)
    if found:
        L.append('- 점검에서 나온 것(종류별 합): ' + ', '.join('%s %d' % kv for kv in sorted(found.items()) if kv[1]))
    L.append('')

    # 개인정보: 잘못 잡았다고 표시한 것
    L.append('## 개인정보 검사: 어느 번호 종류를 잘못 잡는가')
    kinds, wrong, ext, wext = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    for t in used:
        for e in t['events']:
            if e['kind'] == 'pii-kind':
                kinds[e['name']] += e['d'].get('files', 0)
            elif e['kind'] == 'not-pii-kind':
                wrong[e['name']] += 1
            elif e['kind'] == 'pii-ext':
                ext[e['name']] += e['d'].get('files', 0)
            elif e['kind'] == 'not-pii':
                wext[e['name']] += e['d'].get('n', 1)
    rows = [[k, kinds[k], wrong[k], '-' if not kinds[k] else '%d%%' % (100 * wrong[k] // kinds[k])] for k in sorted(set(kinds) | set(wrong), key=lambda k: -wrong[k])]
    L.append(table(rows, ['번호 종류', '잡은 파일 수(검사마다 합)', "'개인정보 아님'으로 표시한 파일 수", '비율']))
    if ext or wext:
        L.append('')
        L.append(table([[k, ext[k], wext[k]] for k in sorted(set(ext) | set(wext), key=lambda k: -wext[k])], ['확장자', '잡은 파일 수', "'개인정보 아님' 표시"]))
    L.append('')
    L.append("비율은 어림입니다: 잡은 파일 수는 검사할 때마다 다시 세고, 사람들이 잘못 잡은 것을 모두 표시하지는 않습니다.")
    L.append('')

    # 조치
    L.append('## 조치와 되돌리기')
    fx = collections.defaultdict(lambda: [0, 0, 0])
    choices = collections.Counter()
    rsec = []
    for t in used:
        for e in t['events']:
            if e['kind'] == 'fix':
                fx[e['name']][0 if e['d'].get('ok') == 1 else 1] += 1
                if e['d'].get('denied') == 1:
                    fx[e['name']][2] += 1
            elif e['kind'] == 'review':
                choices[str(e['d'].get('choice'))] += 1
                if isinstance(e['d'].get('sec'), int):
                    rsec.append(e['d']['sec'])
    if fx:
        L.append(table([[k, v[0], v[1], v[2]] for k, v in sorted(fx.items())], ['PC 설정(이름표)', '성공', '실패', '그중 승인 거절']))
    else:
        L.append('PC 설정 조치를 해 본 기록이 없습니다.')
    if choices:
        L.append('')
        L.append("'하나씩 살펴보기'에서 고른 것: " + ', '.join('%s %d' % kv for kv in choices.most_common()) + (' · 한 항목을 읽는 데 가운데 %d초' % statistics.median(rsec) if rsec else ''))
    rem = [(e['d'].get('done', 0), e['d'].get('failed', 0), e['d'].get('manual', 0)) for t in used for e in t['events'] if e['kind'] == 'remedy']
    und = [(e['d'].get('done', 0), e['d'].get('failed', 0)) for t in used for e in t['events'] if e['kind'] == 'undo']
    L.append('')
    L.append('- 조치 %d번: 된 것 %d · 안 된 것 %d · 직접 바꿔야 해서 남은 것 %d' % (len(rem), sum(r[0] for r in rem), sum(r[1] for r in rem), sum(r[2] for r in rem)))
    L.append('- 되돌리기 %d번: 된 것 %d · 안 된 것 %d' % (len(und), sum(u[0] for u in und), sum(u[1] for u in und)))
    L.append('')

    # 경고·오류
    L.append('## 뜬 경고와 오류')
    warns, wpeople = collections.Counter(), collections.Counter()
    crashes = collections.Counter()
    infos = collections.Counter()
    for t in used:
        seen = set()
        for e in t['events']:
            if e['kind'] == 'warn':
                warns[e['name']] += 1
                seen.add(e['name'])
            elif e['kind'] == 'info':
                infos[e['name']] += 1
            elif e['kind'] in ('crash', 'scan-error'):
                crashes[e['kind'] + ' ' + e['name'] + (' @ ' + str(e['d'].get('at')) if e['d'].get('at') else '')] += 1
        for w in seen:
            wpeople[w] += 1
    L.append(table([[w, k, wpeople[w]] for w, k in warns.most_common()], ['경고 문구(앞부분)', '횟수', '사람']) if warns else '경고 창이 뜬 기록이 없습니다.')
    L.append('')
    L.append(table([[c, k] for c, k in crashes.most_common()], ['오류', '횟수']) if crashes else '예기치 않은 오류와 검사 오류의 기록이 없습니다.')
    if infos:
        L.append('')
        L.append('안내 창(많이 뜬 순): ' + ' / '.join('%s ×%d' % (k[:40], v) for k, v in infos.most_common(8)))
    L.append('')

    # 막힌 흔적
    L.append('## 막힌 흔적')
    fr = collections.Counter()
    for t in used:
        for kind, name in friction(t):
            fr[(kind, name)] += 1
    L.append(table([[k[0], k[1], v] for k, v in fr.most_common(30)], ['종류', '어디', '횟수']) if fr else '눈에 띄는 것이 없습니다.')
    L.append('')

    # 무게
    L.append('## 무게')
    peaks = [per_tester(t)['peak_mb'] for t in used if per_tester(t)['peak_mb']]
    ready = [per_tester(t)['ready_ms'] for t in used if per_tester(t)['ready_ms'] is not None]
    L.append('- 메모리 최고(MB): ' + stats(peaks))
    L.append('- 창이 뜰 때까지(ms): ' + stats(ready))
    L.append('')

    # 적어 준 말
    L.append('## 사람들이 적어 준 말')
    titles = {'1': '불편했거나 이상했던 점', '2': '잘못 잡았다고 생각하는 것', '3': '있었으면 하는 기능'}
    any_note = False
    for k in ('1', '2', '3'):
        notes = [(t['file'], t['notes'][k]) for t in testers if k in t['notes']]
        if not notes:
            continue
        any_note = True
        L.append('### ' + titles[k])
        for f_, text in notes:
            L.append('- **%s**: %s' % (f_, text.replace('\n', ' / ')))
        L.append('')
    if not any_note:
        L.append('적어 준 말이 없습니다.')
        L.append('')
    return '\n'.join(L)


def main(argv):
    if len(argv) < 2:
        print(__doc__ or 'usage: shieldillo_feedback_report.py <folder> [--strings I18n.Strings.cs] [--out report.md]')
        return 2
    folder = argv[1]
    strings = argv[argv.index('--strings') + 1] if '--strings' in argv else None
    out = argv[argv.index('--out') + 1] if '--out' in argv else None
    rev = load_reverse(strings)
    files = sorted(glob.glob(os.path.join(folder, '*.txt')))
    testers = [parse(p, rev) for p in files]
    for p in sorted(glob.glob(os.path.join(folder, '*.csv'))):
        testers.extend(parse_csv(p, rev))
    text = report(testers)
    if out:
        open(out, 'w', encoding='utf-8').write(text + '\n')
    else:
        print(text)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
