<p align="center">
  <strong>简体中文</strong> · <a href="./FORENSICS_SUMMARY_PUBLIC.en.md"><strong>English</strong></a> · <a href="../README.md">返回主页</a>
</p>

# 公开版静态技术取证摘要（V2 校准版 · Public Redacted Forensics Summary）

> **零二进制与零泄露声明**：本文件面向开源社区公开复核。本仓库不含任何 `.exe`/`.dll`/`.pri` 二进制及第三方视频截帧；本机路径与私域标识均已收紧脱敏（`<LOCAL_SAMPLE_PATH>`、`<REDACTED>`、`mu*******`）。任意持有目标安装包的第三方均可通过 [`../verify_muge5_forensics.py`](../verify_muge5_forensics.py) 纯静态、零执行复现全部 **28 项**技术断言。

---

## 1. 目标样本基础指纹

| 字段 | 实测值 |
| :--- | :--- |
| 目标文件名 | `MUGE5-V0.5-Basic-838302336a.exe` |
| 文件体积 | `261,658,624` bytes（261.66 MB） |
| SHA-256 | `838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc` |
| PE 编译时间戳 | `2026-12-30T12:47:00+00:00`（UTC+8 `2026-12-30 20:47:00`） |
| Authenticode 签名 | `NotSigned` |
| 容器架构 | 未混淆 .NET Framework 4.x (`v4.0.30319`) 单文件容器：203 个 CLR `ManifestResource`、2,160 项 `#US`（唯一空串位于 0-based `index=11` / Token `0x70000183`）；内嵌 `muge.payload`（203.98 MB ZIP，共 81 个文件，`payload-hashes.json` 80/80 吻合） |

---

## 2. 六大可 100% 复现的静态技术事实

### 事实 ①：精准锁定单个 Git 提交 `v0.6.8-experimental.1`（commit `38416983`）与 `.pdata func[9936]` 同函数重编译
1. **声明文档区间锁定**：载荷内 `THIRD-PARTY-NOTICES.md`（源仓原名 `docs/THIRD_PARTY_AND_REDISTRIBUTION.md`，LF 8,959 B）LF-SHA256 为 `cba232a4aa8d2176f107a5a6a8ae748bbc27f38afb21a8c0b3726985166572df`，与 `SAOG0721/Magpie` **仅在 `{v0.6.8-experimental, v0.6.8-experimental.1}`（2026-09-14）100% 字节一致**（`v0.6.7` 与 `v0.6.9` 均不匹配）。
2. **单提交差分 + `.text lea` / `.pdata func[9936]` 同函数实证**：
   - `Muge.Engine.exe` 文件偏移 **`0x5a6ed0`**（RVA `0x5a82d0`）精确命中 `38416983` 唯一新增的 `XeSSFGPresenter.cpp:1009` 日志（含 `motionFrames={}`），而前序提交 `04a8c07c` 中被删除的旧报错串不存在。
   - 文件偏移 **`0x5a6f60`**（RVA `0x5a8360`）处为 MUGE 注入的 `D4 2x pacing: syncInterval={} ...` 日志（我方全 Git 历史 0 命中）。
   - 静态扫描 `.text` RIP-relative `lea` 指令与 `.pdata RUNTIME_FUNCTION` 表证实：`0x5a6ed0` 在 **`RVA 0x2f165b`** 处被引用，`0x5a6f60` 在 **`RVA 0x2f136f`** 处被引用，两条指令**相距仅 `748 B`**，同属单一编译函数 **`.pdata func[9936]`（`0x2efbd0..0x2f2429`）**。

### 事实 ②：精确 29 个 `SAOG0721` 独有 `.cpp`、PE 元数据与 `MAGPIE.PDB`
- `Muge.Engine.exe`（7,460,352 B，SHA-256 `9e3ec0c6ef72854e4e1a1be330cab0fafd307e2c3df129dfc3e097dc82d1da1d`）精确编入 **29 个上游 `Blinue/Magpie v0.12.1` 完全不存在的 `SAOG0721` 独有 `.cpp`**（21 个 `Magpie.Core\` + 3 个 `Magpie\` + 5 个移入自定义 `构建\` 目录编译的 `XeSSFGPresenter.cpp` / `AmdOpticalFlowProvider.cpp` / `DLSSFrameGenerator.cpp` / `FrameTrace.cpp` / `DLSSNRFilter.cpp`）。
- RSDS 调试目录（`@ 0x5d84c0`，age=5，完整 Windows 标准 GUID 见机器 JSON）路径以 **`MAGPIE.PDB`** 结尾。
- PE `VS_VERSION_INFO` 保留 `InternalName=Magpie.exe`、`OriginalFilename=Magpie.exe`、`LegalCopyright=Copyright © 2021-2025 Xu`，仅将 `ProductName` 改为 `魔兽木哥DLSS5`。

### 事实 ③：内嵌“对应源码随程序提供”声明 vs 全包 0 份修改版源码 / 全网 0 修改版源码仓
- `.NET #US` 明确记录：
  - Token `0x70003877`：`Magpie 遵循 GPL-3.0 开源许可证，相关源码及许可证按照适用许可要求提供。`
  - Token `0x700106a5`：`感谢 Blinue 与 Magpie 开源项目，以及 SAOG0721 实验分支作者。MUGE5 在其画面处理引擎基础上开发独立界面。Magpie：GPL-3.0；对应源码和许可证随程序提供。`
- 客观核查：包内附带了 `LICENSE-Magpie.txt`（共 **9 份**许可/声明文本 + 1 个 `timing.txt`）及指向我方**原仓库**的链接；但遍历全部 203 资源与 81 载荷文件确认：**修改版源码文件 = 0**、**修改版源码仓库 URL = 0**、**GPLv3 §6(b) 书面要约 = 0**。

### 事实 ④：换皮残留与 `resources.pri` 批量替换记录
- `Muge.Engine.exe` 保留 **9 条** UTF-16LE `https://github.com/SAOG0721/Magpie/...` 原仓链接（`0x416140`–`0x421400`）。
- `resources.pri` 含 88 处 `魔兽木哥DLSS5` 与 153 处 `Magpie`，保留 2 条原仓 URL（`@ 0x586da` / `@ 0x587e2`）+ 1 处独立署名条目（`@ 0x57f70`：`基于 Magpie / SAOG0721 实验分支 · GPLv3`），并出现未替换干净的报错原文（UTF-16LE 串首 `@ 0x270ed4` / UTF-8 串首 `@ 0x2461cc`：`...请退出 魔兽木哥DLSS5，把完整发行包重新解压到例如 C:\Magpie\ 的目录，再从该目录运行 Magpie.exe 并重试。`）。

### 事实 ⑤：引擎本体实编 146 个唯一开关与大规模定制 HLSL（客观确认 Modified Version）
- 明文 `Muge.Engine.exe` 本体共编入 **`146` 个唯一 `MUGE_*` 环境变量开关**（ASCII 28 个 + UTF-16LE 119 个 = 原始 147 项，因 `MUGE_V05_NATIVE_NR` 在双编码重叠，去重后精确为 `146` 个），其中包含 3 项 ASCII 分级/令牌开关：`MUGE_OWNER_4K_TUNING`（`@ 0x573450`）、`MUGE_V05_NR_TIER`（`@ 0x44a938`）、`MUGE_CINEMA_TOKEN`（`@ 0x42ab50`）。
- 引擎本体另嵌入不在 `SAOG0721/Magpie` 仓库内的定制 HLSL 着色器（`cbuffer Phase` / `RefineLocalMotion` / `Texture2D<int2> Proposed` 等），按唯一块去重共 **`208,818 B`（`4,391` 行；含重复副本 `376,799 B`）**，客观坐实引擎经过实质性二次修改。

### 事实 ⑥：外层 `.NET` 外壳 IL 代码成分与专有格式资源（客观量化）
- 对 `MUGE5-V0.5-Basic-838302336a.exe`（`.NET Framework 4.x` 程序集，剔除编译器生成类型后自写 `94` 顶级类 / `2,060` 方法 / `243,904 B` IL）进行方法级净值拆分（完整脱敏数据见 [`../reports/muge5_shell_composition_redacted.json`](../reports/muge5_shell_composition_redacted.json)）：

| 外壳 `.NET` 方法级分类 | 方法数 | IL 字节 | IL 占比 | 说明 |
| :--- | ---: | ---: | ---: | :--- |
| **UI 界面 / 相册引导 / UI 保护编辑器 / 引擎桥接 IPC** | 1,750 | 211,423 B | **86.68%** | `B1` UI 58.44% + `B2` UI 保护编辑器 13.46% + `B3` 引擎桥接 14.78% |
| **预设配置 + 离线截图调色滑块** | 225 | 19,441 B | **7.97%** | `C` 预设配置 6.96% + `C2` `PhotoProcessor` 离线截图调色 1.01% |
| **专职锁档 / 会员入口 / 加密验签方法** | 76 | 11,893 B | **4.88%** | *广义口径（含调用加密/锁档 API 的 56 个混合 UI/控制方法触及面）：**13.82%**（33,716 B），双口径并列披露* |
| **争议边界（启动加密加载器）** | 9 | 1,147 B | **0.47%** | `EncryptedLoader` 启动路径 |
| **实时超分 / 补帧算法** | 0 | 0 B | **0.00%** | `.NET` 程序集 TypeRef 中 Direct3D/DXGI/HLSL = `0`、`HttpClient`/`WebClient`/`Socket`/`System.Net` = `0`（核心渲染与补帧全部在底层 `Muge.Engine.exe`） |

- 前端 `#US` 含基础版画质分级文案（Token `0x70014baf` / `0x70014c9d`）、私域 PRO 会员引导（Token `0x70014be5` / `0x70014c61`，脱敏 `mu*******`）及 `*.mumu` 更新包文案。
- 前端容器内嵌 **6 个 `MUGE0501` 高熵专有资源**（熵值 `7.83–7.99` bits/byte，覆盖前端预设/效果元数据）与 **2 个 `<RSAKeyValue>` 公钥**；`Muge.Engine.exe` 本身未加密。

---

## 3. 官方网站（`https://www.muge5.com`）公开核查与样本来源五重哈希闭环（2026-12-31 增补）

1. **全站 21 个公开端点零开源声明**：只读遍历官网全部 14 个公开页面（`/`、`/product`、`/technology`、`/download`、`/download/premium`、`/versions/1..3`、`/changelog`、`/community`、`/guide`、`/faq`、`/legal`、`/contact`）+ `robots.txt` + `sitemap.xml` + 5 个公开前端 JS，关键词 `Magpie` / `喜鹊` / `SAOG0721` / `Blinue` / `GPL` / `GPL-3.0` / `开源` / `源码` / `License` / `许可证` 命中次数**全部为 `0`**；13 个子页页脚统一标示 `© MUGE5`，`/legal` 正文全文仅载有 `"正式协议文本待网站负责人配置。反馈信息仅用于处理您提交的问题。"`。
2. **官网公开双层分发与激活码文案**：`/download` 与 `/download/premium` 明确公示 `"基础版可以免费下载。高级版提供额外的设置选项，会员可在高级版下载页获取安装包"` 及 `"开通高级版后，请联系官方客服获取客户端激活码。用于进入下载页的会员访问码由官方另行提供"`。
3. **V0.5 样本官方来源五重字节级闭环**：官网 `/download/3` → `/uploads/MUGE5-V0.5-Basic-838302336a.exe` 与页面 `/versions/3` 自公布的 **`261,658,624` 字节**及完整 64 位 SHA-256 **`838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`** 与本报告分析样本 100% 一致；经 HTTP `206` 分别拉取首（`0–65535`）、中（`130829312–130894847`）、尾（`261593088–261658623`）三段 64KB Range 并计算 SHA-256（分别为 `2740211de0ac...`、`da3a7fada1f5...`、`94bacf82ed45...`），与本地样本 **5/5 字节完全一致**。
4. **公开域名基础设施元数据**：Verisign RDAP 显示 `muge5.com` 注册于 `2026-12-30T03:36:50Z`（UTC+8 `11:36:50`），Let's Encrypt TLS 证书签发于 `2026-12-30T04:49:07Z`，托管 IP `43.129.182.225`（中国香港），全站页脚无中国大陆 ICP 备案号。
5. **官方电子公证存证编号**：上述公开分发链路与网站内容已于 **`2026-12-31 17:30:52 UTC+8`** 通过**浙江省杭州市杭州互联网公证处（公证云·见证实录）**固定存证，证据名称 `MUGE5软件公开分发与宣传取证`，官方证据编号 **`20261231173039294140212`**（保管期限 `2026-12-31 ~ 2029-12-30`）；独立证据仓为 `SAOG0721/MUGE5-GPLv3-Compliance-Report`。
