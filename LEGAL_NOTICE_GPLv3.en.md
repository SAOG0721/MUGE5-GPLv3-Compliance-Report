<p align="center">
  <a href="./LEGAL_NOTICE_GPLv3.md"><strong>简体中文</strong></a> · <strong>English</strong> · <a href="./README.en.md">Back to README</a>
</p>

# GPLv3 Section 8 Compliance Notice & Right of Reply (`LEGAL_NOTICE_GPLv3`)

> **Legal Nature**: This document provides a GPLv3 Section 8 written compliance notice template and public correction channel prepared by the author of `Magpie Experimental` (`https://github.com/SAOG0721/Magpie`). It does not constitute formal legal advice from a licensed attorney.

---

## Part I. Formal Written Compliance Notice Under GPLv3 Section 8

**To**: Developer(s) and distributor(s) of `MUGE5` (including `MUGE5-V0.5-Basic`, `魔兽木哥DLSS5`, and related membership editions)  
**From**: `Jay (SAOG0721)` — Creator, maintainer, and copyright holder of derivative additions to `Magpie Experimental` (`https://github.com/SAOG0721/Magpie`)  
**Notice Date**: `2027-01-01` *(Public Compliance Notice via Repository & Accompanying Disclosure)*  
**Subject**: **Formal Notice of Non-Compliance & 30-Day Cure Path Pursuant to GNU General Public License v3.0 (GPLv3) Section 8**

### 1. Copyright Basis & Independently Reproducible Technical Facts
1. **Open-Source Rights Basis**: Upstream `Blinue/Magpie` is published under **GPLv3** by `Blinue (Xu)`. Building on upstream `v0.12.1` (`69d6105d`), I have authored 509+ commits totaling `+296,022` net lines (including ~**161,000** net lines of C++/HLSL core source and 323+ new source/shader files), all publicly hosted under **GPLv3** at `https://github.com/SAOG0721/Magpie` with full upstream copyright attribution preserved. Under Article 13 of the PRC Copyright Law, I hold independent copyright over my original derivative code.
2. **Reproducible Static Audit Facts** (Target sample: `MUGE5-V0.5-Basic-838302336a.exe`, SHA-256 `838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc`; 5/5 byte-level match against official download `https://www.muge5.com/download/3`; notarized by **Hangzhou Internet Notary Office, Zhejiang Province [Notary Cloud `ezcun.com`]**, Official Evidence ID **`20261231173039294140212`**, `2026-12-31 17:30:52 UTC+8`, custody `2026-12-31 ~ 2029-12-30`; verification repo: `SAOG0721/MUGE5-GPLv3-Compliance-Report`):
   - Core engine `Muge.Engine.exe` (SHA-256 `9e3ec0c6ef72854e4e1a1be330cab0fafd307e2c3df129dfc3e097dc82d1da1d`) is forked and recompiled directly from `SAOG0721/Magpie` `v0.6.8-experimental.1` (commit `38416983`): inside the single `.pdata` function `func[9936]` (`0x2efbd0..0x2f2429`), two `.text lea` instructions `748 B` apart reference both our `XeSSFGPresenter.cpp:1009` log (`0x5a6ed0`) and your injected `D4 2x pacing:` log (`0x5a6f60`). The binary also compiles in 29 `SAOG0721`-exclusive `.cpp` files absent from upstream `v0.12.1`, `146` unique `MUGE_*` engine switches (including `MUGE_OWNER_4K_TUNING`, `MUGE_V05_NR_TIER`, `MUGE_CINEMA_TOKEN`), and `4,391` deduplicated lines (`208,818 B`) of custom embedded HLSL, while PE metadata preserves `OriginalFilename=Magpie.exe`, `LegalCopyright=Copyright © 2021-2025 Xu`, and `MAGPIE.PDB`.
   - Embedded `.NET` client strings (Tokens `0x70003877`, `0x700106a5`) state `"Magpie：GPL-3.0；对应源码和许可证随程序提供"` and bundle `LICENSE-Magpie.txt` plus links to our **unmodified original** repository. However, the 261.66 MB installer (81 payload files) contains **0 modified engine source files, 0 modified-source repository URLs, and 0 valid GPLv3 §6(b) written offers**. As of `2026-12-31`, 0 public modified-source repositories were found across all 161 GitHub forks and 7 major code-hosting platforms.

### 2. Core GPLv3 Obligations Implicated (Focused on the Engine Binary)
> **Clarification**: **GPLv3 Section 4 explicitly permits charging commercial fees.** This notice does not object to lawful fees for distribution or support; the sole compliance gap is failing to deliver Corresponding Source for the modified GPLv3 engine.

1. **GPLv3 §§5(a) & 5(c)**: Because you directly modified and recompiled `Muge.Engine.exe`, you must carry prominent notices stating that you modified the work and giving a relevant date, and license the entire modified engine work under GPLv3 to all recipients.
2. **GPLv3 §6 (§6(a)/(b)/(d))**: Distributing modified object code (whether free Basic or paid Premium) requires providing complete, buildable, machine-readable **Corresponding Source for the modified version** free of charge. Linking solely to our unmodified upstream repository does not satisfy §6.
3. **GPLv3 §§7 & 10 (Conditional Note)**: Whether outer-launcher tier gating or proprietary `MUGE0501` assets are governed by §§7/10 depends on whether the launcher and engine constitute a single combined work. **Even assuming the outer launcher is an independent aggregate, the distributed modified `Muge.Engine.exe` binary remains 100% bound by §§5 and 6.**
4. **GPLv3 §8**: Distributing a modified version in violation of license terms automatically terminates your rights under the license. Under §8, curing all violations within **30 days** of receiving a first formal notice permanently reinstates future rights; liability for prior non-compliant periods remains subject to applicable law.

### 3. Steps Required to Restore Full Compliance Within 30 Days
Within **30 days** of this notice, please complete all of the following (or permanently cease distribution of all versions incorporating `Magpie` / `SAOG0721/Magpie` derivative code):
1. **Publish Complete Modified Corresponding Source**: Publicly host under **GPLv3** (no login wall, no password, no paywall, e.g., on GitHub/Gitee) the complete Corresponding Source for every distributed modified version of `Muge.Engine.exe` (including `D4 2x pacing`, `XeSSFGPresenter.cpp`, embedded custom HLSL, engine switches, and build scripts), and display the link prominently alongside every binary download entry;
2. **Fulfill Attribution & Modification Notice Requirements**: Prominently preserve `Blinue (Xu)` and `SAOG0721/Magpie` copyright notices and links, clearly state your modifications and dates, and correct misleading descriptions portraying the modified open-source engine as purely self-developed;
3. **Respect Downstream Freedoms**: Ensure all recipients can freely obtain, build, modify, and redistribute the GPLv3 engine work.

---

## Part II. Right of Reply & 7-Day Correction Policy

This repository strictly adheres to **verifiable facts, reproducibility, zero harassment, and code-and-license-only discussion**:
- If you are the `MUGE5` developer, legal counsel, or any community reviewer who identifies any factual inaccuracy or wishes to submit a compliant public modified-source repository link, please open an Issue on `SAOG0721/MUGE5-GPLv3-Compliance-Report` or contact the maintainer directly.
- Verified corrections or compliance cures will be prominently reflected at the top of this repository and the pinned `SAOG0721/Magpie` notice within **7 calendar days**.
- All hashes, offsets, `.pdata` boundaries, and extracted strings are objective technical facts reproducible via [`verify_muge5_forensics.py`](./verify_muge5_forensics.py); licensing analysis reflects the maintainer's technical/compliance viewpoint rather than a court judgment.
