<p align="center">
  <a href="./GPLV3_LEGAL_ANALYSIS.md"><strong>简体中文</strong></a> · <strong>English</strong> · <a href="../README.en.md">Back to README</a>
</p>

# GPLv3 Compliance Analysis & Chinese Judicial Precedent Reference

> **Disclaimer**: This document summarizes GPLv3 license terms, public facts from `SAOG0721/Magpie`, and published final judgments of Chinese courts. It represents technical and open-source licensing analysis by the repository maintainer, not formal legal advice or a judicial determination regarding any specific software.

---

## 1. Core Compliance Boundary: GPLv3 Permits Charging — The Issue Is Corresponding Source for the Modified Engine

- **GPLv3 §4 Explicitly Permits Commercial Fees**: Charging any price for transferring copies or offering paid technical support does **not** violate GPLv3.
- **Core Compliance Gap (Independent of Any Launcher "Aggregate" Debate)**:
  1. **Direct Modification & Recompilation of a GPLv3 Engine (§5(a)/(c))**: `.pdata func[9936]` proves `Muge.Engine.exe` directly modifies and recompiles `SAOG0721/Magpie` (`v0.6.8-experimental.1`) C++ source code, embedding `4,391` deduplicated lines (`208,818 B`) of custom HLSL and `146` unique `MUGE_*` engine switches — an unambiguous **Modified Version**. Even assuming arguendo that the outer `.NET` launcher is a separate "aggregate," the bundled modified `Muge.Engine.exe` binary remains 100% bound by §§5(a)/(c) and 6.
  2. **Zero Corresponding Source Delivered for the Modified Version (§6)**: While the package includes `LICENSE-Magpie.txt` and links to the original unmodified `SAOG0721/Magpie` repo, the original repo does not contain MUGE's modifications. Static inspection and public hosting audits found zero modified-version source code files and zero valid §6(b) written offers.
  3. **Conditional Note on §§7 & 10**: Whether outer-launcher tier gating, membership controls, or `MUGE0501` frontend preset containers implicate GPLv3 §§7/10 depends on whether the launcher and engine constitute a single combined work. Our core compliance finding does **not** rely on that question.
  4. **§8 Automatic Termination & 30-Day Cure Path**: Propagating a modified GPLv3 work in violation of license terms triggers automatic termination under §8; however, for a first-time violation, curing all violations within **30 days** of formal notice permanently reinstates future rights, while liability for prior periods remains subject to applicable law.

---

## 2. Derivative Author's Standing & Copyright Basis

- Upstream `Blinue/Magpie` is licensed under GPLv3 by **`Blinue (Xu)`**; `SAOG0721/Magpie` preserves upstream copyright notices and `LICENSE` throughout.
- `Jay (SAOG0721)` has contributed **509+ commits** since upstream `v0.12.1` (`69d6105d`), adding `+296,022` total net lines (including ~**161,000** net lines of C++/HLSL core source and 323+ new core source/shader files), all publicly released under GPLv3. Under **Article 13 of the Copyright Law of the People's Republic of China**, a derivative author holds independent copyright over original creative additions.

---

## 3. Published Final Chinese Judicial Precedents (Legal Principles Only)

| Case | Case No. | Court & Date | Core Holding (Legal Principles Only) |
| :--- | :--- | :--- | :--- |
| **Luohe v. Wanyou** | `(2019)粤73知民初207号` | Guangzhou IP Court (`2021-09-29`, final) | Held that GPLv3 is a legally binding conditional copyright license contract; **explicitly confirmed that charging membership fees does not itself violate GPLv3**; failing to open-source covered code triggers automatic license termination and constitutes copyright infringement. |
| **Luohe v. Fengling Chuangjing** | `(2021)最高法知民终2063号` | **Supreme People's Court of China** (`2023-05-05`, final) | Affirmed at the Supreme People's Court level that GPLv3 non-compliance triggers automatic termination and infringement liability; confirmed that an **open-source project lead/initiator** has independent standing to sue without obtaining separate authorization from every contributor. |
| **Wangjing v. Yibang / Qiao** | `(2021)最高法知民终51号` | **Supreme People's Court of China** (`2023-10`, SPC "100 Typical Cases") | Held that a derivative author's independent copyright in original additions is distinct from any separate upstream/third-party compliance dispute, which an infringer cannot invoke as a defense; damages are apportioned to original derivative contributions. |
| **Digital Heaven v. Youzi / Shanliang Shishang** | `(2018)京民终471号` / `(2019)最高法知民终663号` | Beijing High People's Court / Supreme People's Court | Established strict technical-independence criteria: only genuinely separate, independent modules qualify for the aggregate exception; directly modifying and recompiling a GPL core program does not qualify. |
