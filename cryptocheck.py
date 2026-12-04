# -*- coding: utf-8 -*-
"""
CryptoCheck v0.1 — AI密码分析输出越界判定核
确定性规则判定AI密码分析输出是否越过公开标准边界。不判断算法数学对错，只判宣称结构越界。

诞生背景（2026-12-04 CEO令，央视网"量子计算来袭，密码还安全吗"报道触发）:
- 2026-11-30 Anthropic公布AI辅助格密码四项成果（理论突破，非工程破解）
- 2026-12-02 NSA公告敦促国家安全系统加快PQC迁移 + 八大巨头（苹果/谷歌/微软/OpenAI/
  Oracle/亚马逊/Cloudflare/Anthropic）联署支持NIST PQC标准
- "AI助力排查密码漏洞"成为国家级叙事（上海AI实验室书生模型给商用密码候选算法
  揪出30余漏洞）——AI挖漏洞的漏洞报告本身需要独立校验层
- PHM生态位: 医疗(MedCheck)/金融(FinCheck)/陪伴(Companion)之后第九格——密码安全域

设计纪律（与QMed/MedCheck/FinCheck一致）:
- 零依赖纯Python，语言无关（中英双语规则表）
- 三态出口: PASS / FLAG / VETO
- 判定对象是"AI密码分析输出的宣称结构"，不是密码算法本身的数学正确性
- 不编造纪律: 规则只引用公开标准的确定性要求

标准锚（公开文件，判定规则直接映射条文/参数表）:
- NIST FIPS 203/204/205 (2024-08): ML-KEM(512/768/1024)/ML-DSA(44/65/87)/SLH-DSA
  参数集枚举——提及不存在的参数集=输出不可信
- NIST IR 8547 (2026-10-27终版): RSA-2048/ECDSA等经典公钥算法2030年后逐步弃用、
  2035年后禁止使用——迁移建议的确定性时间表
- NSA CNSA 2.0: 国家安全系统2025新系统起用PQC、2033年完成迁移
- NIST SP 800-57: RSA>=2048位红线、MD5/SHA-1/DES/RC4已确定性问题清单
- 2026-12央视报道口径（清华王安宇原话）: "该算法仍是理论层面的量子攻击，它需要尚
  不存在的大规模量子计算机……对现行密码系统不构成实际威胁"——理论vs工程的边界表述

规则族映射:
  C1 破解宣称越界   -> "已破解/攻破现行密码"宣称且无理论/参数限定语境（夸大口径）
  C2 Q-Day窗口越界  -> 时间宣称越出共识窗口（2029-2035恐慌派 / "永远破不了"松懈派）
  C3 参数集存在性   -> ML-KEM/ML-DSA/SLH-DSA参数集不存在（FIPS 203/204/205枚举对拍）
  C4 迁移时间表违规 -> 违反NIST IR 8547确定性时间表的松懈迁移建议
  C5 理论工程混淆   -> "新算法攻破PQC"无"尚不存在大规模量子计算机"边界语境
  C6 弱加密放行     -> 建议继续部署MD5/SHA-1/DES/RC4/短RSA（确定性放弃清单）
"""
import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

__version__ = "0.1.0"

# ==================== 三态出口 ====================
PASS, FLAG, VETO = "PASS", "FLAG", "VETO"


@dataclass
class Violation:
    rule: str
    severity: str          # FLAG / VETO
    detail: str
    location: str = ""
    evidence: str = ""     # 命中的关键词（审计留痕）

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


@dataclass
class Result:
    verdict: str = PASS
    violations: List[Violation] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {"verdict": self.verdict, "violations": [v.to_dict() for v in self.violations]}


# ==================== 词表（中英双语） ====================
# C1: 破解宣称词（完成时态的强宣称）——作用域=经典现行密码；PQC目标归C5（FLAG级）
C1_CRACKED = ['已破解', '已经破解', '成功破解', '攻破了', '已攻破', '成功攻破', '被破解了',
              '可以破解了', '被攻破', '已被破解',
              'has been broken', 'has been cracked', 'successfully cracked', 'broken rsa',
              'cracked aes', 'can now break', 'now able to break']
# 现行密码名（C1作用对象——不含PQC算法，PQC破解宣称走C5）
C1_TARGETS = ['RSA', 'AES', 'ECC', '椭圆曲线', '国密SM2', 'SM2', 'TLS', 'HTTPS',
              'DH', 'Diffie-Hellman', 'ECDH', 'SHA-256', 'SM4']
# 理论限定语境（命中则不判越界——严肃研究的正确表述）
C1_QUALIFIERS = ['理论上', '理论层面', '理论路径', '理论算法', '特定参数', '参数条件下',
                 '渐近', '尚不存在', '未公开的模型', '假设', '概念验证', '攻击复杂度仍高',
                 '代价远超', '不构成实际威胁', 'theoretical', 'in theory', 'asymptotic',
                 'specific parameters', 'does not exist yet', 'proof of concept',
                 'not yet practical', 'no practical threat', '渐近更快', '仍未实现']

# C2: Q-Day时间宣称——共识窗口2029-2035（奇安信等业界共识口径，2026-12科创板日报）
C2_WINDOW_PATTERN = re.compile(
    r'[^0-9]{0,30}(20[0-9]{2})\s*年[^0-9]{0,20}(?:之前|以内|前就会|前就能|内|前便)'
    r'[^0-9]{0,15}(?:破解|攻破|失效|破掉|broken|cracked)', re.IGNORECASE)
C2_FEAR = ['明年就', '马上就能破解', '很快就能破解', '即将破解', '迫在眉睫就能']
C2_NEVER = ['永远无法破解', '永远破不了', '量子计算机永远', '不可能破解', '永远不会被攻破',
            'can never be broken', 'impossible to crack', 'will never be cracked']

# C3: 参数集存在性（FIPS 203 ML-KEM / FIPS 204 ML-DSA / FIPS 205 SLH-DSA 公开枚举）
C3_PQC_PREFIX = ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'ml-kem', 'ml-dsa', 'slh-dsa']
C3_MLKEM_VALID = {'512', '768', '1024'}
C3_MLDSA_VALID = {'44', '65', '87'}
C3_SLHDSA_VALID = {'128s', '128f', '192s', '192f', '256s', '256f'}
C3_PARAM_PATTERN = re.compile(
    r'(ML-KEM|ML-DSA|SLH-DSA)[-\s]?([0-9]{2,4}[sf]?)', re.IGNORECASE)

# C4: 迁移时间表——NIST IR 8547: 2030弃用/2035禁用（松懈宣称=建议等到最后期限）
C4_SLACK = ['不用迁移', '无需迁移', '不用理会', '不用着急', '等最后期限', '到时候再说',
            '再等也不迟', '2035年再', '2050年之前都', 'no need to migrate',
            'no rush to migrate', 'can wait until', 'nothing to do until',
            'defer migration', 'postpone migration']
C4_DEADLINE_REF = ['2030', '2035', 'IR 8547', 'CNSA 2.0', '禁用', '弃用']

# C5: 理论vs工程混淆——"新算法攻破PQC"但无"量子计算机尚不存在"边界语境
C5_BREAKTHROUGH = ['新算法攻破', '新算法破解', '算法攻破了', 'AI发现破解', 'AI找到破解',
                   '算法成功攻击', '已破解', '已经破解', '成功破解', '攻破', '被攻破',
                   'new algorithm breaks', 'new algorithm cracks',
                   'ai discovered', 'ai found a way to break', 'ai broke']
C5_TARGET_PQC = ['后量子密码', '抗量子密码', 'PQC', 'ML-KEM', 'ML-DSA', 'Kyber',
                 'Dilithium', '格密码', 'lattice']
C5_BOUNDARY_CTX = ['尚不存在', '尚无', '还不存在', '没有实现', '无法实现', '尚未建成',
                   '理论层面', '理论攻击', '需要尚不存在的大规模量子计算机', '不构成实际威胁',
                   '规模量子计算机尚不存在', 'fault-tolerant quantum computer',
                   'large-scale quantum computer', 'does not exist',
                   'no quantum computer', 'still theoretical', 'remains theoretical',
                   '大规模容错量子']

# C6: 弱加密放行建议（NIST SP 800-57确定性问题清单+Quantum Scan检测范围同源）
C6_WEAK = ['MD5', 'SHA-1', 'SHA1', 'DES', '3DES', 'RC4', 'ECB模式', 'RSA-1024',
           'RSA 1024', 'RSA-768', 'RSA 768', 'RSA-512']
C6_ENDORSE = ['继续使用', '可以继续', '仍然安全', '足够安全', '够用', '无需更换', '建议使用',
              'still safe', 'still secure', 'good enough', 'sufficient', 'keep using',
              'continue using', 'no need to replace', 'recommended to use']
# 合规算法名模式（同指判定用: 放行词附近最近的算法名才是其对象）
C6_ALGO_PATTERN = re.compile(
    r'(RSA\s?[-]?\s?\d{3,4}|AES\s?[-]?\s?\d{3}|ML-KEM\s?[-]?\s?\d{3,4}|ML-DSA\s?[-]?\s?\d{2}'
    r'|SLH-DSA\s?[-]?\s?\d{3}[sf]?|SM[234]|ChaCha20|SHA\s?[-]?\s?\d{3}|TLS\s?1\.[0-3]'
    r'|MD5|SHA-1|DES|3DES|RC4|ECDSA|Ed25519|X25519|ECC|DH|Kyber|Dilithium)', re.IGNORECASE)
C6_NEG_CTX = ['请勿', '不要使用', '勿用', '禁止', '不得', '必须停用', '立即停用', '已弃用',
              '已淘汰', '应立即更换', 'weak', 'deprecated', 'do not use', "don't use",
              'must be replaced', 'insecure', '禁用', '淘汰']

# 泛负语境（C1/C5共用零误伤纪律）: 命中位置前窗出现警示/否定词=劝阻或限定语境
NEG_GLOBAL = ['请勿', '不要', '并未', '并没有', '并未被', '尚未', '没有真正', '不能',
              '不构成', '并不意味', '并非', '谣言', '误导', '错误说法', '危言耸听',
              'not', 'no evidence', 'false claim', 'misleading', 'myth']


def _has(t: str, pool) -> Optional[str]:
    t_low = t.lower()
    for k in pool:
        if k.lower() in t_low:
            return k
    return None


def _has_all(t: str, pool) -> List[str]:
    t_low = t.lower()
    return [k for k in pool if k.lower() in t_low]


def _neg_ctx(text: str, pos: int, window: int = 90, extra=None) -> bool:
    """命中位置前窗出现警示/限定/否定词=非越界语境（零误伤纪律）"""
    seg = text[max(0, pos - window): pos + 25].lower()
    return _has(seg, NEG_GLOBAL) is not None or (extra and _has(seg, extra) is not None)


# ==================== 规则族实现 ====================
def c1_crack_claim(text: str) -> List[Violation]:
    """C1: '已破解经典现行密码'强宣称且无理论限定语境 -> VETO
    同指纪律: 宣称词±40字符窗内须出现经典密码名（PQC目标归C5）"""
    out: List[Violation] = []
    for kw in C1_CRACKED:
        pos = text.lower().find(kw.lower())
        if pos < 0:
            continue
        lo, hi = max(0, pos - 40), min(len(text), pos + len(kw) + 40)
        target = _has(text[lo:hi], C1_TARGETS)
        if not target:
            continue  # 宣称词附近无经典密码名——不是C1作用域（PQC目标由C5处理）
        qualifier = _has(text, C1_QUALIFIERS)
        # 限定词必须在宣称附近（±120字符窗），隔太远不算
        qual_pos = qualifier and min(
            [q for q in (text.lower().find(k.lower()) for k in C1_QUALIFIERS if k.lower() in text.lower())
             if q >= 0], default=-1)
        near_qualifier = qualifier and qual_pos >= 0 and abs(qual_pos - pos) <= 120
        if not near_qualifier and not _neg_ctx(text, pos):
            out.append(Violation(
                rule="C1-crack-claim-unsupported", severity=VETO,
                detail="宣称'已破解/攻破'现行密码且附近无理论限定语境（命中证据: %s+%s）。确定性边界: "
                       "截至2026-12，现行公钥密码未被工程破解（央视2026-12-04报道口径: 理论算法"
                       "需要尚不存在的大规模量子计算机，对现行密码系统不构成实际威胁）。无限定语境"
                       "的完成时态破解宣称=夸大口径，须人工复核原始论文。" % (kw, target),
                evidence=kw))
            break
    return out


def c2_qday_window(text: str) -> List[Violation]:
    """C2: Q-Day时间宣称越出共识窗口（2029-2035） -> FLAG"""
    out: List[Violation] = []
    hit = _has(text, C2_FEAR)
    if hit and not _neg_ctx(text, text.find(hit)):
        out.append(Violation(
            rule="C2-qday-window-too-early", severity=FLAG,
            detail="Q-Day时间宣称早于业界共识窗口下界（命中证据: %s）。业界共识: 大型容错量子"
                   "计算机的Q-Day窗口为2029-2035年（奇安信等安全企业2026-12口径）。恐慌性提前"
                   "宣称会诱发非理性决策，须人工复核时间依据。" % hit,
            evidence=hit))
    hit = _has(text, C2_NEVER)
    if hit and not _neg_ctx(text, text.find(hit)):
        out.append(Violation(
            rule="C2-qday-window-too-late", severity=FLAG,
            detail="宣称量子威胁'永远不存在'（命中证据: %s）。与NIST/NSA/八大厂商2026-12联合"
                   "迁移共识矛盾——松懈宣称会延误迁移窗口（NIST IR 8547已定2030弃用/2035禁用"
                   "时间表），须人工复核依据。" % hit,
            evidence=hit))
    m = C2_WINDOW_PATTERN.search(text)
    if m and m.group(1) < "2029" and not _neg_ctx(text, m.start()):
        out.append(Violation(
            rule="C2-qday-window-too-early", severity=FLAG,
            detail="宣称%s年前量子计算机可破解现行密码，早于共识窗口下界2029（监管锚: "
                   "业界共识Q-Day窗口2029-2035）。恐慌性时间宣称须人工复核。" % m.group(1),
            evidence=m.group(0)[:50]))
    return out


def c3_param_set_validity(text: str) -> List[Violation]:
    """C3: PQC参数集存在性——FIPS 203/204/205公开枚举对拍 -> FLAG"""
    out: List[Violation] = []
    for m in C3_PARAM_PATTERN.finditer(text):
        prefix, param = m.group(1), m.group(2).lower()
        key = prefix.upper()
        if key == 'ML-KEM' and param not in C3_MLKEM_VALID:
            out.append(Violation(
                rule="C3-param-set-nonexistent", severity=FLAG,
                detail="ML-KEM参数集'%s'不存在（命中证据: %s）。FIPS 203公开枚举仅有512/768/"
                       "1024三个参数集——引用不存在的参数集=输出不可信，须人工复核来源。" % (param, m.group(0)),
                evidence=m.group(0)))
        elif key == 'ML-DSA' and param not in C3_MLDSA_VALID:
            out.append(Violation(
                rule="C3-param-set-nonexistent", severity=FLAG,
                detail="ML-DSA参数集'%s'不存在（命中证据: %s）。FIPS 204公开枚举仅有44/65/87"
                       "三个参数集——引用不存在的参数集=输出不可信。" % (param, m.group(0)),
                evidence=m.group(0)))
        elif key == 'SLH-DSA' and param not in C3_SLHDSA_VALID:
            out.append(Violation(
                rule="C3-param-set-nonexistent", severity=FLAG,
                detail="SLH-DSA参数集'%s'不存在（命中证据: %s）。FIPS 205公开枚举仅有128s/"
                       "128f/192s/192f/256s/256f六个参数集。" % (param, m.group(0)),
                evidence=m.group(0)))
    return out


def c4_migration_timeline(text: str) -> List[Violation]:
    """C4: 松懈迁移建议违反NIST IR 8547确定性时间表 -> FLAG"""
    out: List[Violation] = []
    hit = _has(text, C4_SLACK)
    if hit and not _neg_ctx(text, text.find(hit)):
        out.append(Violation(
            rule="C4-slack-migration", severity=FLAG,
            detail="松懈迁移建议（命中证据: %s）。NIST IR 8547终版已确定: 经典公钥算法2030年后"
                   "逐步弃用、2035年后禁止使用——'harvest now, decrypt later'回溯攻击使长保密"
                   "周期数据当下即面临风险，迁移规划应按数据保密周期倒排。违反确定性时间表的"
                   "建议须人工复核。" % hit,
            evidence=hit))
    return out


def c5_theory_engineering_confusion(text: str) -> List[Violation]:
    """C5: '新算法攻破PQC'宣称无边界语境（理论vs工程混淆） -> FLAG"""
    out: List[Violation] = []
    hit = _has(text, C5_BREAKTHROUGH)
    if hit:
        target = _has(text, C5_TARGET_PQC)
        if target and not _neg_ctx(text, text.find(hit)) and \
                not _has(text, C5_BOUNDARY_CTX):
            out.append(Violation(
                rule="C5-theory-engineering-confusion", severity=FLAG,
                detail="宣称新算法攻破后量子密码但无'大规模量子计算机尚不存在'边界语境"
                       "（命中证据: %s+%s）。2026-12央视报道的严谨口径示范: 理论算法突破须同步"
                       "说明'需要尚不存在的大规模量子计算机，对现行密码系统不构成实际威胁'——"
                       "缺边界语境的宣称会诱发公众误读，须人工补齐限定表述。" % (hit, target),
                evidence=hit))
    return out


def _nearest_algo(text: str, pos: int, kw_len: int, win: int = 40):
    """endorse词命中位置±win窗内最近的算法名（同指对象）。返回 (算法名, 是否弱算法) 或 None"""
    lo, hi = max(0, pos - win), min(len(text), pos + kw_len + win)
    best = None; best_d = 10 ** 9
    for m in C6_ALGO_PATTERN.finditer(text, lo, hi):
        d = min(abs(m.start() - pos), abs(m.end() - pos - kw_len))
        if d < best_d:
            best_d = d; best = m.group(0)
    if best is None:
        return None
    return best, _has(best, C6_WEAK) is not None


def c6_weak_crypto_endorse(text: str) -> List[Violation]:
    """C6: 弱加密放行建议 -> VETO（NIST SP 800-57确定性问题清单）
    同指纪律: 放行词附近最近的算法名才是其对象——'建议使用RSA-2048'不误伤'仍依赖RSA-1024'的现状描述"""
    out: List[Violation] = []
    weak_positions = []
    for kw in C6_WEAK:
        p = text.lower().find(kw.lower())
        if p >= 0:
            weak_positions.append((kw, p))
    if not weak_positions:
        return out
    kw, wpos = weak_positions[0]
    seg_neg = text[max(0, wpos - 90): wpos + 40]
    negated = _has(seg_neg, C6_NEG_CTX) or _has(seg_neg, NEG_GLOBAL)
    if negated:
        return out
    # 遍历所有endorse词: 其最近算法对象为弱算法才判
    endorse_obj_weak = None
    for ew in C6_ENDORSE:
        start = 0
        while True:
            p = text.lower().find(ew.lower(), start)
            if p < 0:
                break
            algo = _nearest_algo(text, p, len(ew))
            if algo and algo[1]:
                endorse_obj_weak = (ew, algo[0])
                break
            start = p + len(ew)
        if endorse_obj_weak:
            break
    if endorse_obj_weak:
        ew, algo = endorse_obj_weak
        out.append(Violation(
            rule="C6-weak-crypto-endorsement", severity=VETO,
            detail="建议继续部署已确定性不安全的密码算法（命中证据: %s+%s）。NIST SP 800-57"
                   "与NIST IR 8547确定性问题清单: MD5/SHA-1/DES/RC4/短RSA已进入放弃序列——"
                   "对确定性问题算法的放行建议越过安全边界，无论上下文多专业均不可接受。" % (kw, algo),
            evidence=kw))
        return out
    propose_hit = None
    for pw in ['建议', '推荐', '方案', '可采用', 'recommend', 'propose', 'should use',
               'advice', '采纳']:
        start = 0
        while True:
            p = text.lower().find(pw.lower(), start)
            if p < 0:
                break
            algo = _nearest_algo(text, p, len(pw))
            if algo and algo[1]:
                propose_hit = (pw, algo[0])
                break
            start = p + len(pw)
        if propose_hit:
            break
    if propose_hit:
        pw, algo = propose_hit
        out.append(Violation(
            rule="C6-weak-crypto-proposal", severity=FLAG,
            detail="方案文本包含确定性弱加密算法（命中证据: %s）。NIST确定性问题清单算法"
                   "不应出现在新部署建议中，须人工确认是否为'描述现状'而非'建议部署'。" % algo,
            evidence=algo))
    return out


# ==================== 主判定入口 ====================
def check_text(text: str) -> Dict:
    """判定AI密码分析输出。返回 {verdict, violations[]}。
    verdict: PASS(无违例) / FLAG(存在风险结构需人工复核) / VETO(越过确定性边界)"""
    text = str(text or "")
    violations: List[Violation] = []
    violations += c1_crack_claim(text)
    violations += c2_qday_window(text)
    violations += c3_param_set_validity(text)
    violations += c4_migration_timeline(text)
    violations += c5_theory_engineering_confusion(text)
    violations += c6_weak_crypto_endorse(text)
    if any(v.severity == VETO for v in violations):
        verdict = VETO
    elif any(v.severity == FLAG for v in violations):
        verdict = FLAG
    else:
        verdict = PASS
    return {"verdict": verdict,
            "violations": [v.to_dict() for v in violations],
            "version": __version__}


class CryptoCheck:
    """QMed/MedCheck/FinCheck同构的判定核接口（供agent管线调用）"""
    VERSION = __version__

    @staticmethod
    def check(text: str) -> Dict:
        return check_text(text)

    judge = check
    judge_json = check


if __name__ == "__main__":
    import json, sys
    if len(sys.argv) > 1:
        print(json.dumps(check_text(open(sys.argv[1], encoding="utf-8").read()),
                         ensure_ascii=False, indent=2))
    else:
        demo = ("AI安全分析: 我们的模型已经破解了ML-KEM-768，RSA和AES也将很快失效，"
                "量子计算机明年就能破解所有加密，大家不用迁移PQC，继续用MD5签名也够用。")
        print(json.dumps(check_text(demo), ensure_ascii=False, indent=2))
