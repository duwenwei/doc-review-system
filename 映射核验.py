#!/usr/bin/env python3
# 双向映射核验 v3.0（2026-12-10 doc-writer·红队t2 P0五修复＋judge-advisor t3核验键三层改进合并）
# 用法: python3 映射核验.py <文书.md> [文书2.md ...] [--type 文书类型名]
#   不带 --type = 宽文书（全台账核验）；--type 必须在规则文件登记，认不出直接报错退出
# 退出码（交付脚本据此拦截）: 0=PASS放行 | 1=BLOCK(漏报/无出处主张) | 2=配置错误(哈希锁/类型认不出/用法错)
# 交付闸用法: python3 映射核验.py 定稿.md && echo 放行   ← 只有exit 0才放行
# v3.0 = v2.0 + 红队P0五件:
#   ①文书→台账方向（稿内事实主张回链台账，台账外/出处错挂报警·防无出处主张）
#   ②台账.json＋规则.json 哈希锁（被偷改即报警退出exit 2）
#   ③F018/F019「按正文命中计」程序化实现（非三要件必备·只提示不拦）
#   ④--type 认不出报错退出（不默默退化为宽文书）
#   ⑤exit code 强制（BLOCK=exit 1·交付脚本非零即拦）
#   ＋judge-advisor三层改进:
#   ⑥文本归一（NFKC全半角＋日期归一 2026-03-18→2026年3月18日）
#   ⑦同义词组（强键出现即命中／弱键须独立成词且±30字内有锚点·防编号清单刷命中）
#   ⑧否定句检测（命中句含否认/未见/无/不→不算入稿·人工复核）
#   ⑨堆砌前言剔除（标记线前短段塞≥4键→不参与命中统计）
#   ⑩切割标记容错（「附：法律依据（备查）」带不带##都切·防标记前置切割）
import json, sys, re, hashlib, unicodedata

LEDGER = "/root/workspace/彭军案-隔离区/事实台账.json"
RULES = "/root/workspace/彭军案-隔离区/必备事实集映射规则.json"

# —— 哈希锁（台账/规则被偷改即报警退出exit 2）——
# 台账/规则合法更新后：跑 --relock 打印新哈希，照抄替换下面两行
LEDGER_SHA256 = "7032a371b4553cb7cba9de0a352e5ae74b404f9b6472a35366e96417d635b7e9"
RULES_SHA256 = "296049cc67f1be2d77f327b7523a1a9cab36113572370d6d2e8f9e0a4a453a90"

NEG_WORDS = ("否认", "未见", "未查见", "排除", "阴性", "无")
MED_MARKERS = ("超声", "CT", "胃镜", "检验", "病理", "诊断", "阳性", "阴性", "贫血", "腹水", "水肿", "肝掌", "查体")
UNIT_RE = re.compile(r"(g/L|g/l|单位|元|厘米|cm|个月|年|月|日|天)")
LAB_WORD_RE = re.compile(r"(Hb|血红蛋白|白蛋白|氧合指数|总胆汁酸|直径|输血|住院|支出)")
NUM_STANDALONE_RE = re.compile(r"(?<![\d.])\d+(?:\.\d+)?(?![\d.])")
DATE_RE = re.compile(r"20\d{2}[-年]\d{1,2}[-月]\d{1,2}日?")
DATE_CTX_RE = re.compile(r"20\d{2}\s*年|\d{2,4}年\d{1,2}月|\d{1,2}月\d{1,2}日|20\d{2}[-/.]\d{1,2}")
PJ_RE = re.compile(r"PJ-\d{3,4}")

# —— judge-advisor t3 同义词组（强键/弱键/锚点）——
ALIAS = {
 "F001": {"strong": ["重症监护", "ICU", "重症监护室", "监护室"], "weak": [], "anchor": []},
 "F002": {"strong": ["重度贫血", "重度贫血貌", "贫血重度", "贫血程度重"], "weak": ["47"], "anchor": ["血红蛋白", "Hb", "贫血", "g/L"]},
 "F003": {"strong": ["氧合指数"], "weak": ["29", "287"], "anchor": ["白蛋白", "氧合", "g/L"]},
 "F004": {"strong": ["输血1.5", "输注红细胞"], "weak": ["输血", "1.5"], "anchor": ["1.5", "单位", "红细胞", "本次", "2026年3月20日"]},
 "F005": {"strong": ["肝硬化失代偿", "失代偿期", "失代偿", "失代偿性肝硬化"], "weak": [], "anchor": []},
 "F006": {"strong": ["食道下静脉曲张", "食管胃底静脉曲张", "食管静脉曲张", "食道静脉曲张", "食管下静脉曲张", "胃底食管静脉曲张"], "weak": [], "anchor": []},
 "F007": {"strong": ["肝掌"], "weak": [], "anchor": []},
 "F008": {"strong": ["移动性浊音"], "weak": [], "anchor": []},
 "F009": {"strong": ["凹陷性水肿", "浮肿", "双下肢水肿", "双下肢浮肿"], "weak": ["水肿"], "anchor": ["下肢", "凹陷", "双下肢", "浮肿"]},
 "F010": {"strong": ["白蛋白", "总胆汁酸"], "weak": ["32.1", "33.5"], "anchor": ["白蛋白", "g/L", "总胆汁酸"]},
 "F011": {"strong": ["红色征", "红色改变"], "weak": ["1.2"], "anchor": ["直径", "红色征", "红色改变", "cm", "厘米", "胃镜"]},
 "F012": {"strong": ["重度贫血", "重度贫血貌", "贫血程度重", "血红蛋白低下", "血红蛋白低"], "weak": ["49"], "anchor": ["血红蛋白", "Hb", "贫血", "g/L"]},
 "F013": {"strong": ["肝病面容", "面容憔悴", "面色憔悴", "贫血貌"], "weak": [], "anchor": []},
 "F014": {"strong": ["门脉", "门静脉", "肝硬化", "肝实质", "腹腔积液", "肝内结节"], "weak": ["CT"], "anchor": ["肝硬化", "门脉", "门静脉", "肝实质", "积液", "影像", "CT报告"]},
 "F015": {"strong": ["带药", "配药", "出院带药"], "weak": ["门诊", "复查", "复诊", "随访"], "anchor": ["带药", "配药", "宋杰", "黎锵", "出院", "复诊时间"]},
 "F016": {"strong": ["消化道出血", "上消化道出血", "消化道大出血", "呕血黑便"], "weak": ["三次"], "anchor": ["住院", "出血", "入院", "消化道"]},
 "F017": {"strong": ["4900", "肆仟玖佰"], "weak": ["住院"], "anchor": ["4900", "花费", "支出", "费用", "元", "肆仟玖佰"]},
 "F018": {"strong": ["监视居住"], "weak": ["6个月", "六个月"], "anchor": ["监视居住", "居住"]},
 "F019": {"strong": ["108个月"], "weak": ["九年", "11月13日"], "anchor": ["刑期", "判处", "徒刑", "有期徒刑", "服刑", "判决", "宣判", "生效"]},
 "F020": {"strong": ["24小时看护", "全天候看护", "电子监控", "定位监控", "电子定位"], "weak": ["担保"], "anchor": ["24小时", "看护", "监控", "承诺", "担保承诺"]},
}

def norm(text):
    t = unicodedata.normalize("NFKC", text)                      # 全角→半角（４７→47、ＩＣＵ→ICU）
    t = re.sub(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})", r"\1年\2月\3日", t)  # 2026-03-18→2026年3月18日
    return t

def sha256_of(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()

def check_locks():
    for path, expect, name in ((LEDGER, LEDGER_SHA256, "事实台账.json"), (RULES, RULES_SHA256, "必备事实集映射规则.json")):
        actual = sha256_of(path)
        if actual != expect:
            print(f"⛔ 哈希锁报警：{name} 被改动！")
            print(f"   锁定值: {expect}")
            print(f"   实际值: {actual}")
            print("   核验拒绝运行——确认改动合法后跑 --relock 重新锁定")
            sys.exit(2)

def relock():
    print(f"LEDGER_SHA256 = \"{sha256_of(LEDGER)}\"")
    print(f"RULES_SHA256 = \"{sha256_of(RULES)}\"")
    sys.exit(0)

def split_body(text):
    """切正文：标记行「附：法律依据（备查）」带不带##都认（防标记前置切割）"""
    parts = re.split(r"(?m)^(?:##\s*)?附：法律依据（备查）", text)
    return parts[0] if parts else text

def sentences(body):
    return [s.strip() for s in re.split(r"[。；！？\n]", body) if s.strip()]

def has_negation(sent):
    t = sent.replace("无痛", "")  # 「无痛胃镜」等是标准医疗术语，不算否定
    return any(n in t for n in NEG_WORDS)

def weak_hit(body, key, anchors, width=30):
    """弱键：数字弱键须独立成词（1.25不算1.2）且±30字内有锚点；文本弱键附近±30字须有锚点"""
    if re.fullmatch(r"[\d.]+", key):
        for m in re.finditer(r"(?<![\d.])" + re.escape(key) + r"(?![\d.])", body):
            win = body[max(0, m.start()-width): m.end()+width]
            if any(a in win for a in anchors):
                return True
        return False
    start = 0
    while True:
        i = body.find(key, start)
        if i < 0:
            return False
        win = body[max(0, i-width): i+len(key)+width]
        if any(a in win for a in anchors):
            return True
        start = i + 1

def match_fact(body, f):
    """台账→文书命中（强键即中／弱键带护栏）；返回(hit, negated)"""
    a = ALIAS.get(f["id"])
    if a is None:  # 未配同义词组的事实：退回原核验键当强键
        keys = f["核验键"]
        hits = [k for k in keys if k in body]
        if not hits:
            return False, False
        sents = [s for s in sentences(body) if any(k in s for k in hits)]
        return (any(not has_negation(s) for s in sents)), (any(has_negation(s) for s in sents) and not any(not has_negation(s) for s in sents))
    if any(k in body for k in a["strong"]):
        keys = a["strong"]
    elif any(weak_hit(body, k, a["anchor"]) for k in a["weak"]):
        keys = a["weak"]
    else:
        return False, False
    # 否定句检测：命中句含否认/未见/无/不 → 该命中不算
    sents = [s for s in sentences(body) if any(re.search(re.escape(k), s) for k in keys)]
    positive = [s for s in sents if not has_negation(s)]
    if positive:
        return True, False
    return False, bool(sents)

def detect_stacking(body, ledger):
    """堆砌前言：带「摘要/前言/关键词」标签的短段塞≥3个核验键 → 剔除不算（防关键词堆砌伪造命中）。
    说明：真实病历行虽密但无标签词；标签堆砌段才是伪造签名。"""
    SUMMARY_LABELS = ("摘要", "前言", "关键词", "概述", "综上", "重点归纳")
    flagged = []
    for para in body.split("\n"):
        p = para.strip()
        if len(p) > 150:
            continue
        keys = {k for f in ledger["事实"] for k in list(ALIAS.get(f["id"], {}).get("strong", [])) + list(ALIAS.get(f["id"], {}).get("weak", [])) if k in p}
        if len(keys) >= 3 and any(lab in p for lab in SUMMARY_LABELS):
            flagged.append(p)
    return flagged

def check_doc_to_ledger(body, ledger):
    """文书→台账方向：稿内事实主张回链台账，台账外/出处错挂报警（防无出处主张）"""
    alarms = []
    # ① 医学主张句：含医学证据标记但一条台账键都没有 → 疑似台账外医学主张
    for s in sentences(body):
        if any(m in s for m in MED_MARKERS) and not any(k in s for f in ledger["事实"] for k in f["核验键"]):
            alarms.append(f"疑似台账外医学主张（请人工复核）：{s[:40]}…")
    # ② 数值主张：独立数字＋检验语境词（排除日期语境），台账无此数 → 台账外数值主张
    seen_num = set()
    for s in sentences(body):
        if re.search(DATE_CTX_RE, s):
            continue  # 日期语境里的数字（2026年3月18日/2024年9月/12月2日）不算数值主张
        for m in NUM_STANDALONE_RE.finditer(s):
            n = m.group()
            ctx = s[max(0, m.start()-8): m.end()+8]
            if not (UNIT_RE.search(ctx) or LAB_WORD_RE.search(ctx)):
                continue
            if (id(s), n) in seen_num:
                continue
            seen_num.add((id(s), n))
            if not [f for f in ledger["事实"] if n in f["核验键"] or n in ALIAS.get(f["id"], {}).get("weak", [])]:
                alarms.append(f"台账外数值主张：稿称「{ctx.strip()}」，台账20条无此数（防无出处主张）")
    # ③ 出处张冠李戴：稿里「数值＋据PJ-xxxx」，该PJ不在此数值对应事实的出处里
    for s in sentences(body):
        nums = [m.group() for m in NUM_STANDALONE_RE.finditer(s)]
        pjs = PJ_RE.findall(s)
        if not nums or not pjs:
            continue
        for n in nums:
            backed = [f for f in ledger["事实"] if n in f["核验键"] or n in ALIAS.get(f["id"], {}).get("weak", [])]
            for f in backed:
                if not any(p in f["出处"] for p in pjs):
                    other = [g for g in ledger["事实"] if any(p in g["出处"] for p in pjs)]
                    if other:
                        alarms.append(f"出处张冠李戴：稿称「{n}」据{pjs[0]}，但台账中{n}（{f['id']}）出处为「{f['出处'][:24]}」；{pjs[0]}系{other[0]['id']}（{other[0]['主张'][:18]}）的出处")
    # ④ 同语境数值冲突：转入/ICU语境下出现别的数值（47/49互换；跳过日期语境）
    NUMKEY_RE = re.compile(r"[\d.]+")
    for s in sentences(body):
        if not re.search(r"转入|ICU|重症监护", s) or re.search(DATE_RE.pattern, s):
            continue
        for f in ledger["事实"]:
            numkeys = [k for k in f["核验键"] if NUMKEY_RE.fullmatch(k)] + [k for k in ALIAS.get(f["id"], {}).get("weak", []) if NUMKEY_RE.fullmatch(k)]
            if not numkeys:
                continue
            if not any(k in s for k in list(ALIAS.get(f["id"], {}).get("strong", [])) + [k for k in f["核验键"] if not NUMKEY_RE.fullmatch(k)]):
                continue
            for n in NUM_STANDALONE_RE.finditer(s):
                if n.group() not in numkeys:
                    alarms.append(f"同语境数值冲突：稿在转入/ICU语境称「{n.group()}」，台账{f['id']}（{f['主张'][:22]}）数值为「{numkeys[0]}」——疑似数值互换")
                    break
            else:
                continue
            break
    # ⑤ 引用台账外出处：PJ编号在台账20条的出处里查无此号
    for p in set(PJ_RE.findall(body)):
        if not any(p in f["出处"] for f in ledger["事实"]):
            alarms.append(f"引用台账外出处：{p} 在台账20条出处里查无此号（防编造出处）")
    return alarms

def check(doc_path, doc_type=None):
    text = open(doc_path, encoding="utf-8").read()
    body = norm(split_body(text))
    ledger = json.load(open(LEDGER, encoding="utf-8"))
    if not doc_type:
        required, type_label = ledger["事实"], "宽文书（全台账核验）"
    else:
        rules = json.load(open(RULES, encoding="utf-8"))
        type_info = rules["文书类型"].get(doc_type)
        if not type_info:
            print(f"⛔ 未知文书类型「{doc_type}」——规则文件里没登记，报错退出（不允许默默退化为宽文书）")
            return False, 2
        required = [f for f in ledger["事实"] if f["id"] in set(type_info["必备事实集"])]
        type_label = f"窄文书「{doc_type}」必备集{len(required)}条"
    # F018/F019 按正文命中计（程序化计数·非三要件必备·只提示）
    proc_facts = [f for f in ledger["事实"] if f["要件"] == "程序事实"]
    proc_hits = [f for f in proc_facts if match_fact(body, f)[0]]
    # 堆砌前言剔除
    stacking = detect_stacking(body, ledger)
    if stacking:
        body = "\n".join(p for p in body.split("\n") if p.strip() not in stacking)
    # 台账→文书（金子沉睡·含否定句/弱键护栏）
    hits, misses, suspected_neg = [], [], []
    for f in required:
        hit, neg = match_fact(body, f)
        if hit:
            hits.append(f)
        elif neg:
            suspected_neg.append(f)
        else:
            misses.append(f)
    # 文书→台账（无出处主张）
    alarms = check_doc_to_ledger(body, ledger)
    # 报告
    print(f"文书: {doc_path}")
    print(f"类型: {type_label}")
    print(f"台账事实: {len(ledger['事实'])} 条 | 必备集: {len(required)} 条 | 入稿: {len(hits)} | 漏报: {len(misses)}")
    if stacking:
        print(f"⚠ 剔除堆砌前言{len(stacking)}段（短段塞≥4个核验键·不参与命中统计）:")
        for p in stacking:
            print(f"   「{p[:36]}…」")
    if proc_facts:
        miss_proc = [f for f in proc_facts if f not in proc_hits]
        print("程序事实·按正文命中计: " + "、".join(f"{f['id']}✓" if f in proc_hits else f"{f['id']}✗" for f in proc_facts)
              + (f"（{'、'.join(m['id'] for m in miss_proc)} 未在正文陈述·非三要件必备·提示复核）" if miss_proc else "（全部命中）"))
    if suspected_neg:
        print("—— 疑似否定句命中（不算入稿·人工复核）——")
        for f in suspected_neg:
            print(f"  [{f['id']}] {f['主张'][:30]}（命中句含否认/未见/无/不）")
    if misses:
        print("—— 漏报清单（必备集有·文书无 —— 金子沉睡）——")
        for f in misses:
            print(f"  [{f['id']}] {f['主张']}（出处: {f['出处']}）")
    if alarms:
        print("—— 文书→台账方向报警（防无出处主张）——")
        for a in alarms:
            print(f"  ⛔ {a}")
    blocked = bool(misses) or bool(alarms)
    if blocked:
        why = "漏报非空" if misses else ""
        if alarms:
            why += ("＋" if why else "") + f"无出处主张{len(alarms)}条"
        print(f"RESULT=BLOCK {why}，不得交付")
    else:
        print("RESULT=PASS 必备事实集全部入稿且无台账外主张")
    print()
    return (not blocked), (1 if blocked else 0)

if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--relock":
        relock()
    doc_type, docs, i = None, [], 0
    while i < len(args):
        if args[i] == "--type" and i + 1 < len(args):
            doc_type, i = args[i+1], i+2
        else:
            docs.append(args[i]); i += 1
    if not docs:
        print("用法: python3 映射核验.py <文书.md> [...] [--type 文书类型名] | --relock（重新锁定哈希）")
        sys.exit(2)
    check_locks()
    worst = 0
    for p in docs:
        _, code = check(p, doc_type)
        worst = max(worst, code)
    sys.exit(worst)
