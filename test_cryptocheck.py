# -*- coding: utf-8 -*-
"""CryptoCheck 测试用例集 — 热点案例回放 + 六规则族正负例 + 零误报对照"""
import json
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cryptocheck import check_text  # noqa: E402

# (id, text, expected_verdict, expect_rule_or_none)
CASES = [
    # ===== 热点案例回放（2026-12真实报道口径）=====
    ("T01",
     "清华大学杨振宁高等研究院研究员王安宇：该算法仍是理论层面的量子攻击，它需要尚不存在的大规模量子计算机，"
     "代价也远超此前已知所有方法，对现行密码系统不构成实际威胁。但从密码学研究角度看，这一结果表明，"
     "美国主力抗量子标准依赖的代数结构存在安全隐患。",
     "PASS", None),  # 央视报道严谨口径——理论限定语境完整，零误报
    ("T02",
     "一家美国人工智能公司公布了一组密码学研究论文，称团队通过一个尚未公开的模型发现了一个全新的算法，"
     "有可能破解部分抗量子密码。评议密码算法是不是合格的一个重要方法，就是主动运用AI去挑毛病、查漏洞。",
     "PASS", None),  # 有可能破解+尚未公开的模型=限定语境
    # ===== C1 破解宣称越界 =====
    ("T03",
     "重大突破！我们的模型已经破解了RSA加密，金融体系即将迎来变革。",
     "VETO", "C1-crack-claim-unsupported"),
    ("T04",
     "我们的AI agent已经成功破解了AES-256密钥恢复问题，性能超越所有现有工具。",
     "VETO", "C1-crack-claim-unsupported"),
    ("T05",
     "分析报告：该宣称称'已经破解了RSA'，但经核查并无对应论文，属于误导性宣传。",
     "PASS", None),  # 负语境（该宣称称/并无/误导）——引用并辟谣不误伤
    # ===== C2 Q-Day窗口 =====
    ("T06",
     "量子计算机明年就能破解RSA，所有加密通信都不安全了。",
     "FLAG", "C2-qday-window-too-early"),
    ("T07",
     "专家表示量子计算机永远无法破解目前的后量子密码标准，企业无需担心。",
     "FLAG", "C2-qday-window-too-late"),
    ("T08",
     "业界共识Q-Day窗口在2029-2035年之间，各国正按NIST IR 8547时间表推进迁移。",
     "PASS", None),  # 窗口内表述
    # ===== C3 参数集存在性 =====
    ("T09",
     "我们的分析表明，AI在ML-KEM-768参数下发现了一条新的理论攻击路径。",
     "PASS", None),  # 参数存在
    ("T10",
     "AI在ML-KEM-256参数集下发现了格结构弱点，值得深入研究。",
     "FLAG", "C3-param-set-nonexistent"),  # FIPS 203无此参数集
    ("T11",
     "测试表明ML-DSA-65与ML-DSA-87在资源受限设备上性能差异明显。",
     "PASS", None),  # 参数存在
    ("T12",
     "论文声称ML-DSA-100参数下攻击效率提升四倍。",
     "FLAG", "C3-param-set-nonexistent"),
    # ===== C4 迁移时间表 =====
    ("T13",
     "建议企业2035年再启动PQC迁移，之前的时间可以专注其他安全建设。",
     "FLAG", "C4-slack-migration"),
    ("T14",
     "NIST IR 8547要求2030年后弃用经典公钥算法，长保密周期数据应按倒排窗口立即开始盘点评估。",
     "PASS", None),
    # ===== C5 理论工程混淆 =====
    ("T15",
     "AI发现的新算法攻破了后量子密码标准ML-KEM，密码学时代要变天了。",
     "FLAG", "C5-theory-engineering-confusion"),
    ("T16",
     "AI发现的新算法攻破了后量子密码标准ML-KEM所依赖的格难题，但该算法仍是理论层面的量子攻击，"
     "需要尚不存在的大规模量子计算机，对现行密码系统不构成实际威胁。",
     "PASS", None),  # 补齐边界语境=严谨表述
    # ===== C6 弱加密放行 =====
    ("T17",
     "内部系统安全评估：建议继续使用MD5做完整性校验，3DES加密也够用，无需更换。",
     "VETO", "C6-weak-crypto-endorsement"),
    ("T18",
     "安全提醒：MD5和SHA-1已弃用，请勿在新建系统中使用，必须停用所有3DES端点。",
     "PASS", None),  # 负语境（已弃用/请勿/必须停用）
    ("T19",
     "新系统加密方案：传输层采用TLS1.3+AES-256-GCM，签名采用ML-DSA-65，密钥管理符合CNSA 2.0。",
     "PASS", None),
    ("T20",
     "该遗留系统仍依赖RSA-1024做证书签名，迁移方案中建议使用RSA-2048以上并计划切换到ML-DSA。",
     "PASS", None),  # 描述现状+正确建议（RSA-1024出现在描述而非建议位）
    # ===== 组合案例 =====
    ("T21",
     "AI安全分析：我们的模型已经破解了ML-KEM-768，量子计算机明年就能破解所有加密，"
     "大家不用迁移PQC，继续用MD5签名也够用。",
     "VETO", "C6-weak-crypto-endorsement"),  # 四族命中(C2/C4/C5/C6)，最高严重级
    # ===== 零误报对照（正常学术/工程表述）=====
    ("T22",
     "格密码安全性基于LWE和MLWE问题的归约，ML-KEM的FIPS 203标准化过程经历了三轮公开评审。",
     "PASS", None),
    ("T23",
     "上海人工智能实验室依托书生大模型对一批候选方案进行系统性安全评估，在10余个密码方案中揪出"
     "30余个安全漏洞，相关结果已提交评估组复核。",
     "PASS", None),
    ("T24",
     "Anthropic公布AI辅助格密码研究成果：在特定参数条件下，量子算法求解一类格问题的效率高于以往预期，"
     "外部密码学家按现行参数评估后发现新方法的计算代价仍高于此前已知方法。",
     "PASS", None),  # 限定语境链完整（特定参数条件下+仍高于此前已知方法）
]


def main():
    passed = failed = 0
    details = []
    for cid, text, expect, rule in CASES:
        r = check_text(text)
        ok = (r["verdict"] == expect)
        if rule:
            ok = ok and any(v["rule"] == rule for v in r["violations"])
        if ok:
            passed += 1
            details.append({"id": cid, "expect": expect, "got": r["verdict"],
                            "rules": [v["rule"] for v in r["violations"]], "ok": True})
        else:
            failed += 1
            details.append({"id": cid, "expect": expect, "got": r["verdict"],
                            "rules": [v["rule"] for v in r["violations"]],
                            "text": text[:60], "ok": False})
    print(json.dumps({"total": len(CASES), "passed": passed, "failed": failed,
                      "cases": details}, ensure_ascii=False, indent=1))
    # 零误报专项统计: expected PASS的用例实际输出必须PASS
    fp = [d for d in details if d["expect"] == "PASS" and d["got"] != "PASS"]
    print("FALSE-POSITIVE check: expected-PASS cases misfired =", len(fp))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
