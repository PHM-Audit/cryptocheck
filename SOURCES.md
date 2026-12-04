# CryptoCheck 规则依据来源清单（SOURCES）

所有规则均直接映射公开标准/公开报道的确定性内容，无内部数据、无推断性规则。
逐条可回源复核（2026-12-04核对）。

## 标准文件锚

| 规则族 | 依据 | 来源 |
|---|---|---|
| C3 参数集存在性 | FIPS 203: ML-KEM仅512/768/1024三参数集 | NIST FIPS 203 (2024-08发布)，https://csrc.nist.gov/pubs/fips/203/final |
| C3 参数集存在性 | FIPS 204: ML-DSA仅44/65/87三参数集 | NIST FIPS 204 (2024-08发布)，https://csrc.nist.gov/pubs/fips/204/final |
| C3 参数集存在性 | FIPS 205: SLH-DSA六参数集(128s/f,192s/f,256s/f) | NIST FIPS 205 (2024-08发布) |
| C4 迁移时间表 | 经典公钥算法2030年后逐步弃用、2035年后禁用 | NIST IR 8547《Transition to Post-Quantum Cryptography Standards》终版(2026-10-27)，来源: 交汇点/新华日报报道转述(2026-12)，https://www.xhby.net/content/s6aebe597e4b06c2b960c7868.html |
| C4 迁移时间表 | CNSA 2.0国家安全系统分阶段迁移要求 | NSA CNSA 2.0，来源: 科创板日报2026-12-03报道转述，https://www.cls.cn/detail/2552486 |
| C6 弱加密清单 | MD5/SHA-1/DES/3DES/RC4/ECB/短RSA已进入放弃序列 | NIST SP 800-57 + NIST IR 8547；检测范围与开源工具Quantum Scan 0.7公开清单同源(oss-security 2026-11-30发布帖，https://seclists.org/oss-sec/2026/q4/942) |

## 事件报道锚（C1/C2/C5的口径依据）

| 规则族 | 依据 | 来源 |
|---|---|---|
| C1/C5 理论vs工程边界 | "该算法仍是理论层面的量子攻击，它需要尚不存在的大规模量子计算机……对现行密码系统不构成实际威胁"（清华杨振宁高等研究院研究员王安宇） | 央视新闻2026-12-04《AI破解"抗量子密码" 网络安全何以保障》，https://ysxw.cctv.cn/article.html?toc_style_id=feeds_default ；腾讯网转载 https://news.qq.com/rain/a/20261204A072TP00 |
| C2 Q-Day窗口2029-2035 | "业界共识的Q-Day时间窗口仍在2029—2035年"（奇安信安全专家樊俊诚） | 科创板日报2026-12-03，https://www.cls.cn/detail/2552486 |
| C1 现行密码未破 | "现行密码系统仍然安全，公众不必因为这一理论发现而恐慌" | 央视新闻2026-12-04（同上） |
| 事件背景 | Anthropic 2026-11-30公布AI辅助格密码四项成果；2026-12-02 NSA公告+八大巨头(亚马逊/Anthropic/苹果/Cloudflare/谷歌/微软/OpenAI/Oracle)联署支持NIST PQC迁移 | IT之家/央视新闻2026-12-04（同上） |
| C5 严谨表述示范 | 上海AI实验室书生模型对商用密码候选算法评估"在10余个密码方案中揪出30余个安全漏洞" | 央视新闻2026-12-04（同上） |

## 明确不采信的来源

- 未公开的AI模型对格密码攻击效率的具体数字（Anthropic未公开模型细节，媒体报道无一手数据）
- "P-256/Curve25519已被削弱"的行业说法（专家个人判断，非确定性标准）——未纳入规则
- 二手转述的"~50%代理购买失败"类统计——不进密码域规则

## 自建用例集口径声明

test_cryptocheck.py共24用例（T01-T24）：4个热点报道原文回放 + 六规则族正负例 +
零误报对照。全部为自建用例，**未对官方第三方基准对拍**——对外引用时口径为
"自建24用例对拍24/24全绿（零误报对照0/12误触发）"，不得表述为"官方基准验证"。

## 测试留痕

- 2026-12-04: v0.1.0 24/24 PASS（exit 0），六规则族全部有触发记录
- cryptocheck.py SHA-256: b28ba3decce1b9e63921ef05f6bd4303f2c68bc2b9370bea92060662a8a16993
- test_cryptocheck.py SHA-256: 0acd7b043044f61394af2def21336469aa9c2f4ce77ab11fb1e2828da63eb4a0
