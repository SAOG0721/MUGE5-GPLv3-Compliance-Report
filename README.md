<p align="center">
  <strong>简体中文</strong> · <a href="./README.en.md"><strong>English</strong></a>
</p>

# MUGE5（MUGE5-V0.5-Basic）GPLv3 开源合规核查与静态技术取证报告

> **English readers**: Full English documentation is available at [**`README.en.md`**](./README.en.md) (with English versions of all forensic, legal, timeline, and GPLv3 §8 notice documents linked inside).
>
> **独立证据仓**：`SAOG0721/MUGE5-GPLv3-Compliance-Report`  
> **零第三方二进制 · 零 DMCA 截帧 · 零运行样本 · 互联网公证处固证 + 双 RFC 3161 可信时间戳 · 100% 可独立复现**
>
> 本仓库记录对第三方软件 **`MUGE5-V0.5-Basic-838302336a.exe`**（SHA-256：`838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`）开展的纯静态、零执行技术核查，及其与开源项目 [**`SAOG0721/Magpie`**](https://github.com/SAOG0721/Magpie)（基于上游 `Blinue (Xu)` 的 [**`Blinue/Magpie`**](https://github.com/Blinue/Magpie)，遵循 **GPLv3** 许可证）的代码血缘与开源合规核验记录。

### 严格合规、隐私保护与零侵权声明
- **零第三方二进制**：本仓库**不包含**任何 `.exe`、`.dll`、`.pri`、`.pdb` 或第三方闭源运行库文件。
- **零第三方视频截帧**：本仓库**不包含**任何转载的第三方视频画面或截图（规避 DMCA 版权争议；公开视频仅保留客观元数据索引与公证编号）。
- **严格隐私脱敏与反网暴**：本仓库已彻底剥离本机路径（统一标注 `<LOCAL_SAMPLE_PATH>`、`<REDACTED>`）与私域标识（收紧脱敏为 `mu*******`）。**坚决反对任何形式的网暴、人肉或人身攻击**——本仓库只谈代码、静态技术事实与开源协议本身。

---

## 0. 文档导航（中英双语全覆盖）

| 文档 | 简体中文 | English |
| :--- | :--- | :--- |
| 仓库总览与一键复现指南 | [`README.md`](./README.md)（当前页） | [`README.en.md`](./README.en.md) |
| 公开版静态技术取证摘要（六大事实 + 官网核查） | [`docs/FORENSICS_SUMMARY_PUBLIC.md`](./docs/FORENSICS_SUMMARY_PUBLIC.md) | [`docs/FORENSICS_SUMMARY_PUBLIC.en.md`](./docs/FORENSICS_SUMMARY_PUBLIC.en.md) |
| GPLv3 合规逻辑分析与中国司法判例参考 | [`docs/GPLV3_LEGAL_ANALYSIS.md`](./docs/GPLV3_LEGAL_ANALYSIS.md) | [`docs/GPLV3_LEGAL_ANALYSIS.en.md`](./docs/GPLV3_LEGAL_ANALYSIS.en.md) |
| 公开先发时间轴与零修改版源码仓检索报告 | [`docs/OSINT_PRIOR_ART_TIMELINE.md`](./docs/OSINT_PRIOR_ART_TIMELINE.md) | [`docs/OSINT_PRIOR_ART_TIMELINE.en.md`](./docs/OSINT_PRIOR_ART_TIMELINE.en.md) |
| GPLv3 第 8 条合规通知模板与回应勘误通道 | [`LEGAL_NOTICE_GPLv3.md`](./LEGAL_NOTICE_GPLv3.md) | [`LEGAL_NOTICE_GPLv3.en.md`](./LEGAL_NOTICE_GPLv3.en.md) |
| 公开平台元数据索引 / 双 RFC 3161 时间戳校验说明 | [`douyin_public_redacted/README.md`](./douyin_public_redacted/README.md)（双语） | [`timestamps/README.md`](./timestamps/README.md)（双语） |

---

## 1. 可独立复现的核心技术事实摘要

1. **精确单提交血缘与同函数重编译实证（`v0.6.8-experimental.1`，commit `38416983`）**：
   - 安装包内嵌的 `THIRD-PARTY-NOTICES.md`（原仓路径 `docs/THIRD_PARTY_AND_REDISTRIBUTION.md`）统一换行符（LF）后的 SHA-256 为 `cba232a4aa8d2176f107a5a6a8ae748bbc27f38afb21a8c0b3726985166572df`，与 `SAOG0721/Magpie` 仅在 `{v0.6.8-experimental, v0.6.8-experimental.1}`（`2026-09-14`）**100% 字节一致**。
   - 对 `Muge.Engine.exe` 进行静态 `.pdata` + `.text` RIP 相对寻址 `lea` 交叉引用分析证实：
     - `SAOG0721/Magpie` 提交 `38416983` 独有新增的 `XeSSFGPresenter.cpp:1009` 日志（含 `motionFrames={}`，文件偏移 `0x5a6ed0`，RVA `0x5a82d0`，调用点 `.text` **`RVA 0x2f165b`**），与
     - MUGE 新增注入的 `D4 2x pacing:` 日志（文件偏移 `0x5a6f60`，RVA `0x5a8360`，调用点 `.text` **`RVA 0x2f136f`**，我方 Git 全史 `0` 命中）
     **两条调用指令相距仅 `748 B`，同属单一编译函数 `.pdata func[9936]`（`0x2efbd0..0x2f2429`）**，且 `38416983` 中删除的旧串已不存在。
   - `Muge.Engine.exe` 精确编入 **29 个上游 `Blinue/Magpie v0.12.1` 全无的 `SAOG0721` 独有 `.cpp` 路径**，以及 **9 条硬编码 `https://github.com/SAOG0721/Magpie/...` 链接**。

2. **“对应源码随程序提供”自述 vs. 0 份修改版源码交付（GPLv3 第 5、6 条核心议题）**：
   - `.NET CLR #US` 条目（`0x70003877`、`0x700106a5`）明确写明：`"Magpie：GPL-3.0；对应源码和许可证随程序提供"` 与 `"MUGE5 在其画面处理引擎基础上开发独立界面"`。安装包确附 `LICENSE-Magpie.txt`（共 9 份许可/声明文本）及指向我方**未修改原仓** `SAOG0721/Magpie` 的链接。
   - 但静态遍历全部 203 项 CLR 资源与 `muge.payload` 内全部 81 个载荷文件确认：**修改版引擎源码文件 = `0`**、**修改版源码仓库 URL = `0`**、**GPLv3 §6(b) 书面要约 = `0`**。
   - 截至 `2026-12-31`，通过 GitHub REST API 遍历 `SAOG0721/Magpie` 全部 **161 个公开 Fork** 并检索 7 大主流代码托管平台公开索引，命中 MUGE 修改版公开源码仓库数为 **`0`**。
   - **官方网站核查（`https://www.muge5.com`，核查于 `2026-12-31`）**：遍历全部 **21 个公开端点**（14 个 HTML 页面、`robots.txt`、`sitemap.xml` 及 5 个前端 JS 包），对 `Magpie`、`喜鹊`、`SAOG0721`、`Blinue`、`GPL`、`GPL-3.0`、`开源`、`源码`、`License`、`许可证` 的提及次数**全为 `0`**；13 个子页页脚统一标示 `© MUGE5`，`/legal` 页正文全文为 `"正式协议文本待网站负责人配置。反馈信息仅用于处理您提交的问题。"`；`/download/premium` 公开公示基础版/高级版（会员专享、联系官方客服获取客户端激活码）分级分发。通过公开 HTTP 直链分发修改版二进制而未同步提供修改版对应源码直接涉及 **GPLv3 §6(d)**。

3. **换皮残留、引擎本体修改与外壳代码成分（客观呈现，核心论证不依赖外壳耦合争议）**：
   - `Muge.Engine.exe` 的 PE `VersionInfo` 保留 `InternalName=Magpie.exe`、`OriginalFilename=Magpie.exe`、`LegalCopyright=Copyright © 2021-2025 Xu`（仅改动 `ProductName` 为 `魔兽木哥DLSS5`），RSDS 调试路径以 **`MAGPIE.PDB`** 结尾（`@ 0x5d84c0`）。
   - `resources.pri` 存在批量替换残留（`Magpie → 魔兽木哥DLSS5`，但仍保留 `C:\Magpie\` 与 `Magpie.exe`，位于 UTF-16LE `0x270ed4` / UTF-8 `0x2461cc`）。
   - 明文 `Muge.Engine.exe` 编入 **`146` 个唯一 `MUGE_*` 环境变量开关**（ASCII 28 + UTF-16LE 119 = 原始 147，因 `MUGE_V05_NATIVE_NR` 跨编码重叠去重为 146），包含引擎分级/控制开关 `MUGE_OWNER_4K_TUNING`、`MUGE_V05_NR_TIER`、`MUGE_CINEMA_TOKEN`，并嵌入 **`4,391` 行 / `208,818 B`** 去重定制 HLSL（不存在于 `SAOG0721/Magpie`，客观确认引擎经过实质性二次修改）。
   - **外层 `.NET` 外壳 IL 代码成分**（针对自写 `2,060` 方法 / `243,904 B` IL 方法级统计；完整脱敏 JSON 见 [`reports/muge5_shell_composition_redacted.json`](./reports/muge5_shell_composition_redacted.json)）：
     - **`86.68%`** UI 界面、相册/引导、UI 保护框编辑器与引擎桥接 IPC（`58.44%` + `13.46%` + `14.78%`）；
     - **`7.97%`** 预设配置与离线截图调色滑块（`6.96%` + `1.01%`）；
     - **`4.88%`** 专职锁档、会员占位与签名校验方法（*另：调用加密/锁档接口的混合方法触及面为 **`13.82%`**，双口径透明并列披露*）；
     - **`0.47%`** 争议边界（`EncryptedLoader` 启动加载器）；
     - **`0.00%`** 实时超分/补帧算法（该 `.NET` 外壳程序集 TypeRef 中 Direct3D/DXGI/HLSL 为 `0`、`HttpClient`/`WebClient`/`Socket`/`System.Net` 为 `0`；`BuildProfileCenter` 占 `2,637 B`，点击调用的 `AccountAction` 仅 `6 B` IL `28 b9 04 00 06 2a` -> `call BasicEdition::Locked; ret`，程序集静态引用 `StrongName / RSA / AES / HMAC / SHA-256` 共 5 类密码学接口）。
   - **法律与合规边界**：**GPLv3 第 4 条明确允许收费**，我们不反对合法收费；核心合规缺口在于修改并分发 GPLv3 引擎 `Muge.Engine.exe` 后未交付其修改版对应源码（§5(a)/(c)、§6）。即便将外层 `.NET` 启动器视为独立聚合体，底层被直接修改并分发的 `Muge.Engine.exe` 依然独立触发 GPLv3 源码交付义务。

---

## 2. 一键独立复现（零第三方依赖 · 零执行目标程序）

任何持有 `MUGE5-V0.5-Basic-838302336a.exe` 样本的开发者均可仅使用 **Python 3.8+ 标准库** 独立复现全部 **28 项**确定性静态技术断言：

```bash
# 公开脱敏模式（自动屏蔽本机路径与私域标识 -> mu*******）
python verify_muge5_forensics.py /path/to/MUGE5-V0.5-Basic-838302336a.exe --redact --json-out verification_redacted.json

# 本地完整复现模式
python verify_muge5_forensics.py /path/to/MUGE5-V0.5-Basic-838302336a.exe --json-out verification_full.json
```

预期结果：**`ASSERTIONS: 28/28 PASSED | ALL_CHECKS_PASSED = True`**，退出码 **`0`**。  
预先生成的脱敏复核报告已归档于 [`reports/muge5_v0.5_basic_verification_redacted.json`](./reports/muge5_v0.5_basic_verification_redacted.json)（二进制 28 项断言）与 [`reports/muge5_shell_composition_redacted.json`](./reports/muge5_shell_composition_redacted.json)（`.NET` 外壳 IL 与引擎开关统计）。

### 样本官方来源五重字节级闭环与公证存证
- **目标样本**：`MUGE5-V0.5-Basic-838302336a.exe`（`261,658,624` 字节，SHA-256 `838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`）。
- **官网公开分发来源**：`https://www.muge5.com/download` 与 `https://www.muge5.com/versions/3` → `302` 跳转 `/download/3` → `https://www.muge5.com/uploads/MUGE5-V0.5-Basic-838302336a.exe`。
- **五重字节级来源校验（`2026-12-31`，5/5 完全一致）**：
  1. 精确文件体积：`261,658,624` 字节（`Content-Length` 与官网公示值一致）；
  2. 官网公示 64 位 SHA-256：`838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`（逐位一致）；
  3. HTTP `206` Range 首 64 KB（`0–65535`）SHA-256：`2740211de0ac064edb056c97e05e060ced5a1d176080074ec662cab1fbbf32cc`（一致）；
  4. HTTP `206` Range 中 64 KB（`130829312–130894847`）SHA-256：`da3a7fada1f5d29c6c56b775706626e06ec020bee4b56005363abb4b1391abad`（一致）；
  5. HTTP `206` Range 尾 64 KB（`261593088–261658623`）SHA-256：`94bacf82ed45412bc8fe0ffadfd0cc56df6400428c49ba3ece1d3a2669bef81e`（一致）。
- **官方公证固证记录**：
  - **公证机构**：浙江省杭州市杭州互联网公证处（公证云·见证实录）
  - **官方证据编号**：**`20261231173039294140212`**
  - **证据名称**：`MUGE5软件公开分发与宣传取证`
  - **取证时间**：`2026-12-31 17:30:52 UTC+8`（保管期限：`2026-12-31 ~ 2029-12-30`）

### 双 RFC 3161 可信时间戳验证

```bash
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.freetsa.tsr --cert timestamps/freetsa_tsa.crt --ca-cert timestamps/freetsa_cacert.pem
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.digicert.tsr
```

---

## 3. 可视化静态证据图卡（1920×1080 公开脱敏版）

| 序号 | 证据图卡 | 核心核验主题 |
| :-: | :--- | :--- |
| 01 | [`visuals/01_commit_lock_func9936.png`](./visuals/01_commit_lock_func9936.png) | 单提交锁定（`38416983`）+ `.pdata func[9936]` `.text lea` 交叉引用（相距 `748 B`） |
| 02 | [`visuals/02_gpl_claim_vs_zero_source.png`](./visuals/02_gpl_claim_vs_zero_source.png) | ECMA-335 `#US` 源码随程序提供声明 vs. 0 份修改版源码文件 / 0 个修改版源码仓 |
| 03 | [`visuals/03_reskin_blunders_and_pe_info.png`](./visuals/03_reskin_blunders_and_pe_info.png) | `MAGPIE.PDB`、PE `VersionInfo`、`resources.pri` 替换残留（`0x270ed4`）与 9 条原仓链接 |
| 04 | [`visuals/04_tier_gating_and_engine_flags.png`](./visuals/04_tier_gating_and_engine_flags.png) | 基础版锁档（`mu*******`）+ 引擎本体明文分级开关与去重定制 HLSL |
| 05 | [`visuals/05_timeline_prior_art.png`](./visuals/05_timeline_prior_art.png) | 上游 `Blinue (Xu)` 署名 + `SAOG0721/Magpie` 公开先发时间轴（累计 599,928 次免费下载） |

---

## 4. 事实与观点边界 · 回应与勘误通道

- **事实与观点区分**：本仓库所有 SHA-256 哈希、PE/CLR 元数据、`.pdata func[9936]` 交叉引用、文件偏移、提取字符串与 GitHub API 统计均为可通过 `verify_muge5_forensics.py` 独立复现的客观技术事实；涉及 GPLv3 条款适用与合规影响的论述均代表本仓库维护者的技术/协议分析观点，不构成司法裁判。
- **回应与 7 日勘误承诺**：若 MUGE5 开发者、代理律师或社区核查者认为本仓库存在任何事实误差，或已通过公开完整修改版对应源代码恢复合规，请在本仓库提交 Issue 或联系维护者（详见 [`LEGAL_NOTICE_GPLv3.md`](./LEGAL_NOTICE_GPLv3.md)）。经核实后的勘误或合规进展将在 **7 个自然日内** 显著更新。
- **许可证**：Python 验证脚本（`*.py`）采用 MIT 协议；文档与可视化图卡采用 CC BY 4.0 协议。详见 [`LICENSE`](./LICENSE)。
