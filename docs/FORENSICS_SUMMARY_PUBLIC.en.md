<p align="center">
  <a href="./FORENSICS_SUMMARY_PUBLIC.md"><strong>简体中文</strong></a> · <strong>English</strong> · <a href="../README.en.md">Back to README</a>
</p>

# Public Redacted Static Forensics Summary

> **Zero-Binary & Zero-Leak Policy**: This document is intended for public verification by the open-source community. This repository contains **NO** `.exe`, `.dll`, `.pri`, or third-party video frames; local host paths and private handles have been strictly redacted (`<LOCAL_SAMPLE_PATH>`, `<REDACTED>`, `mu*******`). Anyone holding a copy of the target installer can independently reproduce all **28** technical assertions statically without executing any binary via [`../verify_muge5_forensics.py`](../verify_muge5_forensics.py).

---

## 1. Target Sample Fingerprint

| Field | Verified Value |
| :--- | :--- |
| Target Filename | `MUGE5-V0.5-Basic-838302336a.exe` |
| File Size | `261,658,624` bytes (`261.66 MB`) |
| SHA-256 | `838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc` |
| PE Compile Timestamp | `2026-12-30T12:47:00+00:00` (`2026-12-30 20:47:00 UTC+8`) |
| Authenticode Signature | `NotSigned` |
| Container Architecture | Unobfuscated .NET Framework 4.x (`v4.0.30319`) single-file container: 203 CLR `ManifestResource` entries, 2,160 `#US` entries (2,159 non-empty; sole empty entry at 0-based `index=11` / Token `0x70000183`); embedded `muge.payload` (`203.98 MB` ZIP, 81 files total, `payload-hashes.json` 80/80 match) |

---

## 2. Six 100% Independently Reproducible Static Technical Facts

### Fact 1: Single-Commit Lock (`v0.6.8-experimental.1`, commit `38416983`) & Same-Function Recompilation (`.pdata func[9936]`)
1. **Notice Document Range Lock**: Embedded `THIRD-PARTY-NOTICES.md` (originally `docs/THIRD_PARTY_AND_REDISTRIBUTION.md`, LF `8,959 B`) has normalized LF-SHA256 `cba232a4aa8d2176f107a5a6a8ae748bbc27f38afb21a8c0b3726985166572df`, matching `SAOG0721/Magpie` **exclusively at `{v0.6.8-experimental, v0.6.8-experimental.1}` (`2026-09-14`)** (neither `v0.6.7` nor `v0.6.9` matches).
2. **Single-Commit Diff + `.text lea` / `.pdata func[9936]` Same-Function Proof**:
   - In `Muge.Engine.exe`, file offset **`0x5a6ed0`** (RVA `0x5a82d0`) matches the `XeSSFGPresenter.cpp:1009` log uniquely introduced in commit `38416983` (containing `motionFrames={}`), while the legacy error string deleted in `38416983` is absent.
   - File offset **`0x5a6f60`** (RVA `0x5a8360`) contains MUGE's injected `D4 2x pacing: syncInterval={} ...` log (`0` matches across the entire `SAOG0721/Magpie` Git history).
   - Static scanning of `.text` RIP-relative `lea` instructions and `.pdata RUNTIME_FUNCTION` records proves that `0x5a6ed0` is referenced at **`RVA 0x2f165b`** and `0x5a6f60` is referenced at **`RVA 0x2f136f`** — **`748 B` apart inside the exact same compiled function `.pdata func[9936]` (`0x2efbd0..0x2f2429`)**.

### Fact 2: Exactly 29 `SAOG0721`-Exclusive `.cpp` Paths, PE Metadata & `MAGPIE.PDB`
- `Muge.Engine.exe` (`7,460,352 B`, SHA-256 `9e3ec0c6ef72854e4e1a1be330cab0fafd307e2c3df129dfc3e097dc82d1da1d`) compiles in **29 `SAOG0721`-exclusive `.cpp` paths** completely absent from upstream `Blinue/Magpie v0.12.1` (21 in `Magpie.Core\` + 3 in `Magpie\` + 5 relocated into a custom `构建\` build folder: `XeSSFGPresenter.cpp`, `AmdOpticalFlowProvider.cpp`, `DLSSFrameGenerator.cpp`, `FrameTrace.cpp`, `DLSSNRFilter.cpp`).
- The RSDS debug directory (`@ 0x5d84c0`, `age=5`; full Windows-order GUID recorded in machine JSON) ends in **`MAGPIE.PDB`**.
- PE `VS_VERSION_INFO` retains `InternalName=Magpie.exe`, `OriginalFilename=Magpie.exe`, and `LegalCopyright=Copyright © 2021-2025 Xu`, modifying only `ProductName` to `魔兽木哥DLSS5`.

### Fact 3: Embedded "Corresponding Source Provided" Statement vs. 0 Modified Source Files / 0 Public Source Repos
- `.NET #US` explicitly contains:
  - Token `0x70003877`: `"Magpie 遵循 GPL-3.0 开源许可证，相关源码及许可证按照适用许可要求提供。"`
  - Token `0x700106a5`: `"感谢 Blinue 与 Magpie 开源项目，以及 SAOG0721 实验分支作者。MUGE5 在其画面处理引擎基础上开发独立界面。Magpie：GPL-3.0；对应源码和许可证随程序提供。"`
- Objective audit: the package includes `LICENSE-Magpie.txt` (**9** license/notice texts + `timing.txt`) and URLs pointing to the **unmodified original** `SAOG0721/Magpie` repo; however, traversing all 203 CLR resources and all 81 payload files confirms: **modified engine source files = `0`**, **modified source repository URLs = `0`**, and **GPLv3 §6(b) written offers = `0`**.

### Fact 4: Reskin Artifacts & `resources.pri` Global-Replace Leftovers
- `Muge.Engine.exe` retains **9** UTF-16LE `https://github.com/SAOG0721/Magpie/...` URLs (`0x416140`–`0x421400`).
- `resources.pri` contains 88 occurrences of `魔兽木哥DLSS5` and 153 of `Magpie`, keeps 2 original repo URLs (`@ 0x586da` / `@ 0x587e2`) + 1 credit entry (`@ 0x57f70`), and contains broken global-replace error text (UTF-16LE `@ 0x270ed4` / UTF-8 `@ 0x2461cc`): `"...请退出 魔兽木哥DLSS5，把完整发行包重新解压到例如 C:\Magpie\ 的目录，再从该目录运行 Magpie.exe 并重试。"` (*"...please exit 魔兽木哥DLSS5, re-extract the full release package to a directory such as C:\Magpie\, then run Magpie.exe from that directory and retry."*).

### Fact 5: 146 Unique Engine `MUGE_*` Switches & Deduplicated Custom HLSL (Substantial Modified Version)
- Plaintext `Muge.Engine.exe` contains **`146` unique `MUGE_*` environment switches** (`28` ASCII + `119` UTF-16LE = `147` raw, with `MUGE_V05_NATIVE_NR` present in both encodings), including 3 ASCII tier/token switches: `MUGE_OWNER_4K_TUNING` (`@ 0x573450`), `MUGE_V05_NR_TIER` (`@ 0x44a938`), and `MUGE_CINEMA_TOKEN` (`@ 0x42ab50`).
- The engine binary also embeds custom HLSL shaders absent from `SAOG0721/Magpie` (`cbuffer Phase`, `RefineLocalMotion`, `Texture2D<int2> Proposed`, etc.) totaling **`208,818 B` (`4,391` lines deduplicated; `376,799 B` including duplicate resolution copies)**, objectively establishing substantial modification of the GPLv3 engine.

### Fact 6: Outer `.NET` Shell IL Composition & Proprietary Resource Containers
- Method-level IL breakdown of `MUGE5-V0.5-Basic-838302336a.exe` (`.NET Framework 4.x`, excluding 6 compiler-generated types: `94` top-level classes / `2,060` methods / `243,904 B` IL; full redacted JSON in [`../reports/muge5_shell_composition_redacted.json`](../reports/muge5_shell_composition_redacted.json)):

| Outer `.NET` Shell Method Category | Methods | IL Bytes | IL Share | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **UI Shell / Album / Guide / UI Protection Editor / Engine Bridge IPC** | 1,750 | 211,423 B | **86.68%** | `B1` UI 58.44% + `B2` UI Protection Editor 13.46% + `B3` Engine Bridge 14.78% |
| **Presets/Config + Offline Screenshot Color Sliders** | 225 | 19,441 B | **7.97%** | `C` Presets 6.96% + `C2` offline `PhotoProcessor` 1.01% |
| **Dedicated Tier-Gating / Membership / Signature Verification** | 76 | 11,893 B | **4.88%** | *Broad mixed-method surface calling crypto/lock APIs (56 methods): **13.82%** (`33,716 B`), reported transparently alongside the strict dedicated figure* |
| **Disputed Boundary (`EncryptedLoader` Startup)** | 9 | 1,147 B | **0.47%** | Startup loader boundary |
| **Real-Time Super-Resolution / Frame Generation Algorithms** | 0 | 0 B | **0.00%** | `0` Direct3D/DXGI/HLSL TypeRefs and `0` `HttpClient`/`WebClient`/`Socket`/`System.Net` TypeRefs in the `.NET` assembly (`BuildProfileCenter` = `2,637 B`, `AccountAction` = `6 B` IL `28 b9 04 00 06 2a` → `call BasicEdition::Locked; ret`; 5 crypto primitive families referenced: `StrongName`, `RSA`, `AES`, `HMAC`, `SHA-256`) |

- Frontend `#US` includes Basic-edition tier-gating strings (Tokens `0x70014baf` / `0x70014c9d`), private-channel Pro membership guidance (Tokens `0x70014be5` / `0x70014c61`, redacted to `mu*******`), and `*.mumu` update package strings.
- The frontend container embeds **6 high-entropy `MUGE0501` proprietary resources** (`7.83–7.99` bits/byte entropy) and **2 `<RSAKeyValue>` public keys**; `Muge.Engine.exe` itself is unencrypted.

---

## 3. Official Website Audit (`https://www.muge5.com`) & 5-Point Sample Provenance Closure (`2026-12-31`)

1. **Zero Open-Source Disclosures Across All 21 Public Endpoints**: Read-only audit of all 14 HTML pages (`/`, `/product`, `/technology`, `/download`, `/download/premium`, `/versions/1..3`, `/changelog`, `/community`, `/guide`, `/faq`, `/legal`, `/contact`), `robots.txt`, `sitemap.xml`, and 5 public JS bundles yielded **`0`** hits for `Magpie`, `喜鹊`, `SAOG0721`, `Blinue`, `GPL`, `GPL-3.0`, `开源`, `源码`, `License`, or `许可证`. Thirteen subpage footers display `© MUGE5`, and `/legal` body text reads in full: `"正式协议文本待网站负责人配置。反馈信息仅用于处理您提交的问题。"`.
2. **Public Two-Tier Distribution & Activation Code Copy**: `/download` and `/download/premium` publicly describe a free Basic tier and a member-only Premium tier requiring a member access code and client activation code via customer support.
3. **5-Point Byte-Level Sample Match**: `/download/3` → `/uploads/MUGE5-V0.5-Basic-838302336a.exe` and `/versions/3` publish exact file size **`261,658,624` bytes** and full 64-char SHA-256 **`838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`**, matching our analyzed sample 100%; three HTTP `206` 64 KB Range fetches (head `0–65535`, middle `130829312–130894847`, tail `261593088–261658623`) match **5/5** byte-for-byte.
4. **Public Domain Metadata**: Verisign RDAP shows `muge5.com` registered `2026-12-30T03:36:50Z` (`11:36:50 UTC+8`), Let's Encrypt TLS certificate issued `2026-12-30T04:49:07Z`, hosted at `43.129.182.225` (Hong Kong).
5. **Official Judicial Notarization**: Preserved on **`2026-12-31 17:30:52 UTC+8`** via **Hangzhou Internet Notary Office, Zhejiang Province (Notary Cloud `ezcun.com`)**, Title `MUGE5软件公开分发与宣传取证`, Official Evidence ID **`20261231173039294140212`** (custody `2026-12-31 ~ 2029-12-30`).
