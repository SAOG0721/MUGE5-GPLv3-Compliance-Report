<p align="center">
  <a href="./README.md"><strong>简体中文</strong></a> · <strong>English</strong>
</p>

# MUGE5 (MUGE5-V0.5-Basic) GPLv3 Compliance & Static Technical Verification Report

> **中文读者**：完整简体中文主页请见 [**`README.md`**](./README.md)（内含全部技术取证、GPLv3 法理、先发时间轴及第 8 条合规通知中文文档链接）。
>
> **Repository**: `SAOG0721/MUGE5-GPLv3-Compliance-Report`  
> **Zero-Binary · Zero-DMCA · Zero-Execution · Notarized & RFC 3161 Timestamped · 100% Independently Reproducible**
>
> This standalone evidence repository documents a static, zero-execution technical audit of `MUGE5-V0.5-Basic-838302336a.exe` (SHA-256: `838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`) and its technical lineage to the GPLv3 open-source project [`SAOG0721/Magpie`](https://github.com/SAOG0721/Magpie) (derived from upstream [`Blinue/Magpie`](https://github.com/Blinue/Magpie) by `Blinue (Xu)`).

### Strict Compliance, Privacy & Non-Redistribution Policy
- **ZERO third-party binaries**: Contains **NO** `.exe`, `.dll`, `.pri`, `.pdb`, or proprietary vendor runtime files.
- **ZERO third-party video frames**: Contains **NO** redistributed Douyin video screenshots or frames (avoiding DMCA copyright disputes; only public metadata/timestamps/notarization references are recorded).
- **Strict privacy & redaction**: Zero local user paths (`<LOCAL_SAMPLE_PATH>`, `<REDACTED>`), zero personal platform links, and tightly masked private handles (`mu*******`). We firmly oppose doxxing or online harassment — this repository discusses code and open-source licensing only.

---

## 0. Documentation Index (Bilingual)

| Document | English | 简体中文 |
| :--- | :--- | :--- |
| Overview & Reproduction Guide | [`README.en.md`](./README.en.md) *(this page)* | [`README.md`](./README.md) |
| Public Redacted Forensics Summary (6 Core Facts + Website Audit) | [`docs/FORENSICS_SUMMARY_PUBLIC.en.md`](./docs/FORENSICS_SUMMARY_PUBLIC.en.md) | [`docs/FORENSICS_SUMMARY_PUBLIC.md`](./docs/FORENSICS_SUMMARY_PUBLIC.md) |
| GPLv3 Legal Analysis & Chinese Judicial Precedents | [`docs/GPLV3_LEGAL_ANALYSIS.en.md`](./docs/GPLV3_LEGAL_ANALYSIS.en.md) | [`docs/GPLV3_LEGAL_ANALYSIS.md`](./docs/GPLV3_LEGAL_ANALYSIS.md) |
| Public Prior-Art Timeline & Zero-Source Repository Audit | [`docs/OSINT_PRIOR_ART_TIMELINE.en.md`](./docs/OSINT_PRIOR_ART_TIMELINE.en.md) | [`docs/OSINT_PRIOR_ART_TIMELINE.md`](./docs/OSINT_PRIOR_ART_TIMELINE.md) |
| GPLv3 §8 Compliance Notice Template & Right of Reply | [`LEGAL_NOTICE_GPLv3.en.md`](./LEGAL_NOTICE_GPLv3.en.md) | [`LEGAL_NOTICE_GPLv3.md`](./LEGAL_NOTICE_GPLv3.md) |
| Public Media Metadata Index & Dual RFC 3161 Verification | [`douyin_public_redacted/README.md`](./douyin_public_redacted/README.md) *(bilingual)* | [`timestamps/README.md`](./timestamps/README.md) *(bilingual)* |

---

## 1. Executive Summary of Verified Technical Facts

1. **Exact Single-Commit Lineage & Same-Function Recompilation (`v0.6.8-experimental.1`, commit `38416983`)**:
   - Embedded `THIRD-PARTY-NOTICES.md` (originally `docs/THIRD_PARTY_AND_REDISTRIBUTION.md`) matches `SAOG0721/Magpie` tags `{v0.6.8-experimental, v0.6.8-experimental.1}` (`2026-09-14`) with **100% identical LF-SHA256** (`cba232a4aa8d2176f107a5a6a8ae748bbc27f38afb21a8c0b3726985166572df`).
   - Inside `Muge.Engine.exe`, static `.pdata` + `.text` RIP-relative `lea` analysis proves that both:
     - `SAOG0721/Magpie` commit `38416983`'s unique `XeSSFGPresenter.cpp:1009` log (`motionFrames={}`, file offset `0x5a6ed0`, RVA `0x5a82d0`, referenced at `.text` **`RVA 0x2f165b`**), and
     - MUGE's injected `D4 2x pacing:` log (file offset `0x5a6f60`, RVA `0x5a8360`, referenced at `.text` **`RVA 0x2f136f`**, `0` hits across our entire Git history)
     are referenced **`748 B` apart inside the exact same compiled `.pdata` function `func[9936]` (`0x2efbd0..0x2f2429`)**, while the legacy string removed in `38416983` is absent.
   - Exactly **29 `SAOG0721`-exclusive `.cpp` paths** (0 of which exist in upstream `Blinue/Magpie v0.12.1`) and **9 hardcoded `https://github.com/SAOG0721/Magpie/...` URLs** remain compiled into `Muge.Engine.exe`.
2. **Source Statement vs. Zero Modified-Version Source Delivered (Core GPLv3 §5 & §6 Issue)**:
   - `.NET CLR #US` entries (`0x70003877`, `0x700106a5`) explicitly state: `"Magpie：GPL-3.0；对应源码和许可证随程序提供"` (*"Magpie: GPL-3.0; corresponding source code and license are provided with the program"*) and `"MUGE5 在其画面处理引擎基础上开发独立界面"`. The package includes `LICENSE-Magpie.txt`, 9 license/notice texts, and links pointing to the **unmodified original** `SAOG0721/Magpie` repository.
   - However, static inspection of all 203 CLR resources and all 81 files inside `muge.payload` confirms: **0 modified-version source code files**, **0 modified-version source repo URLs**, and **0 GPLv3 §6(b) written offers**.
   - As of `2026-12-31`, public API & search audits across all **161 Forks** of `SAOG0721/Magpie` and 7 major code hosts found **0 public MUGE modified-source repositories**.
   - **Official Website Audit (`https://www.muge5.com`, audited `2026-12-31`)**: Across all **21 public endpoints** (14 HTML pages, `robots.txt`, `sitemap.xml`, and 5 frontend JS bundles), mentions of `Magpie`, `喜鹊`, `SAOG0721`, `Blinue`, `GPL`, `GPL-3.0`, `开源`, `源码`, `License`, or `许可证` are **all `0`**. Thirteen subpage footers display `© MUGE5`, and `/legal` body text reads in full: `"正式协议文本待网站负责人配置。反馈信息仅用于处理您提交的问题。"` (*"Formal agreement text pending configuration by site administrator. Feedback is only used to handle submitted inquiries."*). Public page `/download/premium` documents a two-tier model (`Basic` free download vs. `Premium` membership access code & client activation code via customer support). Direct public binary distribution over HTTP without an accompanying Corresponding Source offer directly implicates **GPLv3 §6(d)**.
3. **Reskin Artifacts, Engine-Native Modifications & Commercial Gating (Context, Not Relying on Launcher Coupling)**:
   - `Muge.Engine.exe` retains PE VersionInfo `InternalName=Magpie.exe`, `OriginalFilename=Magpie.exe`, `LegalCopyright=Copyright © 2021-2025 Xu` (changing only `ProductName` to `魔兽木哥DLSS5`) and RSDS debug path ending in **`MAGPIE.PDB`** (`@ 0x5d84c0`).
   - `resources.pri` contains broken global replace strings (`Magpie → 魔兽木哥DLSS5`, leaving `C:\Magpie\` and `Magpie.exe` intact at UTF-16LE `0x270ed4` / UTF-8 `0x2461cc`).
   - Plaintext `Muge.Engine.exe` directly contains **`146` unique `MUGE_*` environment switches** (`28` ASCII + `119` UTF-16LE = `147` raw, with `MUGE_V05_NATIVE_NR` overlapping in both encodings), including 3 tier/control flags (`MUGE_OWNER_4K_TUNING`, `MUGE_V05_NR_TIER`, `MUGE_CINEMA_TOKEN`), plus **`4,391` lines / `208,818 B`** deduplicated custom embedded HLSL (not present in `SAOG0721/Magpie`).
   - **Outer `.NET` Shell IL Code Composition** (method-level net IL across `2,060` self-written methods / `243,904 B` IL; full redacted JSON in [`reports/muge5_shell_composition_redacted.json`](./reports/muge5_shell_composition_redacted.json)):
     - **`86.68%`** UI Shell, Album/Guide, UI Protection Editor, & Engine Bridge/IPC (`58.44%` + `13.46%` + `14.78%`);
     - **`7.97%`** Presets/Config & Offline Screenshot Color Sliders (`6.96%` + `1.01%`);
     - **`4.88%`** Dedicated Tier-Gating, Membership, & Signature-Verification Methods (*broad mixed-method surface touching crypto/lock APIs: **`13.82%`**, reported transparently alongside the strict dedicated figure*);
     - **`0.47%`** Disputed Boundary (`EncryptedLoader` startup);
     - **`0.00%`** Real-Time Super-Resolution / Frame Generation Algorithms (`0` Direct3D/DXGI/HLSL TypeRefs and `0` `HttpClient`/`WebClient`/`Socket`/`System.Net` TypeRefs in the `.NET` shell assembly; `BuildProfileCenter` uses `2,637 B` IL while `AccountAction` is `6 B` IL `28 b9 04 00 06 2a` → `call BasicEdition::Locked; ret`; assembly statically references 5 crypto primitive families: `StrongName / RSA / AES / HMAC / SHA-256`).
   - **Legal boundary**: GPLv3 permits charging (§4). The core compliance gap is distributing a modified GPLv3 engine without its Corresponding Source (§5(a)/(c), §6). Whether the .NET launcher's gating or 6 high-entropy `MUGE0501` frontend resources fall under GPLv3 depends on whether the launcher and engine form a single combined work; the core finding does not rely on that question.

---

## 2. Independent Reproduction (Zero Dependencies, Zero Execution)

Any developer who holds a copy of `MUGE5-V0.5-Basic-838302336a.exe` can independently reproduce all **28** deterministic technical assertions using **Python 3.8+ standard library only**:

```bash
# Public redacted output (masks local paths & private handles -> mu*******)
python verify_muge5_forensics.py /path/to/MUGE5-V0.5-Basic-838302336a.exe --redact --json-out verification_redacted.json

# Full unredacted local verification
python verify_muge5_forensics.py /path/to/MUGE5-V0.5-Basic-838302336a.exe --json-out verification_full.json
```

Expected result: **`ASSERTIONS: 28/28 PASSED | ALL_CHECKS_PASSED = True`** and exit code **`0`**.
Pre-generated redacted outputs are archived in [`reports/muge5_v0.5_basic_verification_redacted.json`](./reports/muge5_v0.5_basic_verification_redacted.json) (binary verification) and [`reports/muge5_shell_composition_redacted.json`](./reports/muge5_shell_composition_redacted.json) (`.NET` shell IL & engine switch composition).

### Sample Provenance (Cryptographically Verified Against Official Website)
- **Target Sample**: `MUGE5-V0.5-Basic-838302336a.exe` (`261,658,624` bytes, SHA-256 `838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`).
- **Official Public Distribution Source**: `https://www.muge5.com/download` & `https://www.muge5.com/versions/3` → `302` redirect `/download/3` → `https://www.muge5.com/uploads/MUGE5-V0.5-Basic-838302336a.exe` (announced in the public Douyin community announcement on `2026-12-31 11:17 UTC+8`).
- **5-Point Byte-Level Provenance Verification (`2026-12-31`, 5/5 MATCH)**:
  1. Exact file size: `261,658,624` bytes (`Content-Length` & website page text match local sample);
  2. Website-published 64-character SHA-256: `838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc` (100% identical to local sample);
  3. HTTP `206` Range `0–65535` (first 64 KB) SHA-256: `2740211de0ac064edb056c97e05e060ced5a1d176080074ec662cab1fbbf32cc` (match);
  4. HTTP `206` Range `130829312–130894847` (middle 64 KB) SHA-256: `da3a7fada1f5d29c6c56b775706626e06ec020bee4b56005363abb4b1391abad` (match);
  5. HTTP `206` Range `261593088–261658623` (final 64 KB) SHA-256: `94bacf82ed45412bc8fe0ffadfd0cc56df6400428c49ba3ece1d3a2669bef81e` (match).
- **Official Notarization Record**:
  - **Notary Authority**: Hangzhou Internet Notary Office, Zhejiang Province, China (Notary Cloud `ezcun.com`)
  - **Official Evidence ID**: **`20261231173039294140212`**
  - **Evidence Title**: `MUGE5软件公开分发与宣传取证` *(MUGE5 Public Distribution & Promotional Claims Preservation)*
  - **Notarization Timestamp**: `2026-12-31 17:30:52 UTC+8` (Custody Period: `2026-12-31 ~ 2029-12-30`)

### RFC 3161 Cryptographic Timestamp Verification

```bash
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.freetsa.tsr --cert timestamps/freetsa_tsa.crt --ca-cert timestamps/freetsa_cacert.pem
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.digicert.tsr
```

---

## 3. Visual Forensic Evidence Gallery (1920×1080 Public Redacted)

| # | Evidence Card | Technical Focus |
| :-: | :--- | :--- |
| 01 | [`visuals/01_commit_lock_func9936.png`](./visuals/01_commit_lock_func9936.png) | Single-commit lock (`38416983`) + `.pdata func[9936]` `.text lea` xrefs (`748 B` apart) |
| 02 | [`visuals/02_gpl_claim_vs_zero_source.png`](./visuals/02_gpl_claim_vs_zero_source.png) | ECMA-335 `#US` GPL source statement vs. 0 modified source files / 0 modified source repos |
| 03 | [`visuals/03_reskin_blunders_and_pe_info.png`](./visuals/03_reskin_blunders_and_pe_info.png) | `MAGPIE.PDB`, PE `VersionInfo`, `resources.pri` replace blunders (`0x270ed4`), 9 hardcoded URLs |
| 04 | [`visuals/04_tier_gating_and_engine_flags.png`](./visuals/04_tier_gating_and_engine_flags.png) | Basic gating (`mu*******`) + engine-native tier flags & deduplicated custom HLSL |
| 05 | [`visuals/05_timeline_prior_art.png`](./visuals/05_timeline_prior_art.png) | Upstream `Blinue (Xu)` credit + `SAOG0721/Magpie` prior-art timeline (599,928 downloads) |

---

## 4. Facts vs. Opinions & Right of Reply

- **Facts vs. Opinions**: All SHA-256 hashes, PE/CLR metadata, `.pdata func[9936]` xrefs, file offsets, extracted strings, and GitHub API counts are verifiable technical facts reproducible via `verify_muge5_forensics.py`. Any discussion of GPLv3 compliance or legal implications represents our technical/licensing analysis, not a judicial finding.
- **Right of Reply & Corrections**: If you are the MUGE5 developer, legal representative, or any community reviewer who believes any statement is inaccurate or has been cured by publishing complete Corresponding Source, please open an Issue or contact the repository maintainer (see [`LEGAL_NOTICE_GPLv3.en.md`](./LEGAL_NOTICE_GPLv3.en.md)). Verified corrections or compliance updates will be reflected within 7 days.
- **License**: Scripts (`*.py`) are licensed under MIT; documentation and visual cards are licensed under CC BY 4.0. See [`LICENSE`](./LICENSE).
