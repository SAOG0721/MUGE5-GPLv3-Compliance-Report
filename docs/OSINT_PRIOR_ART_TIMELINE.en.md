<p align="center">
  <a href="./OSINT_PRIOR_ART_TIMELINE.md"><strong>简体中文</strong></a> · <strong>English</strong> · <a href="../README.en.md">Back to README</a>
</p>

# Public Prior-Art Timeline & Zero-Source Repository Audit

> **Collection Boundary**: Compiled strictly from public web pages, GitHub's public REST API, and read-only local Git history (audited `2026-12-31`). Zero unauthorized probing, zero anti-bot/CAPTCHA bypasses, zero personal doxxing, and zero un-audited third-party software references.

---

## 1. Public Code-Hosting Audit for Modified Source Repositories (as of `2026-12-31`)

- **Full GitHub Upstream Fork Scan (API)**: Exhaustive scan via GitHub REST API of all **161 public Forks** of `SAOG0721/Magpie` (including all 39 forks with independent pushes) found **`0`** public MUGE modified-source forks.
- **Seven Major Code-Hosting Platforms (Public Search Index)**: Targeted searches across GitHub, Gitee, GitLab, GitCode, Codeberg, SourceForge, and Bitbucket for `MUGE5`, `魔兽木哥DLSS5`, `Muge.Engine`, `MUGE5-V04`, `MUGE5-V05`, and `MUGE_V041_XESS` found **`0`** public modified-source repositories. *(Note: Public search indexes are non-exhaustive and cannot inspect private or unindexed repositories; if a compliant public source repo exists, please notify us for prompt verification and pinned correction.)*

---

## 2. `SAOG0721/Magpie` Public Prior-Art Timeline (`UTC+8`, with UTC Notes)

| Date (`UTC+8`) | Milestone | Independent Public Source |
| :--- | :--- | :--- |
| `2025-08-27` | Upstream `Blinue/Magpie v0.12.1` (`Blinue (Xu)`, merge-base `69d6105d`, GPL-3.0) | `https://github.com/Blinue/Magpie` |
| `2026-07-15` *(UTC 07-14)* | `SAOG0721/Magpie` created publicly under **GPL-3.0** (`2026-07-14T19:21:24Z`) | `https://github.com/SAOG0721/Magpie` |
| `2026-08-04 ~ 08-07` | First public window-level `DLSSFG` (`v0.5.0`) and `XeSSFG` (`v0.5.2`) releases | GitHub Releases |
| `2026-08-30` *(UTC 08-29)* | First public window-level `DLSSNR` (neural rendering filter) + `Frame Guidance` (`v0.5.6`, 8,362 downloads) | `https://github.com/SAOG0721/Magpie/releases/tag/v0.5.6-experimental` |
| `2026-08-30 ~ 09-09` | Author Bilibili announcement; independent coverage archived on Stage1st, Sina News, and Bahamut (Taiwan) | Independent public media |
| **`2026-09-14 18:36`** | **`v0.6.8-experimental.1` (commit `38416983`) released: 134,827 downloads (22.5% of all-time total; #1 release)** — **exact fork anchor locked by `Muge.Engine.exe` `.pdata func[9936]`** | `https://github.com/SAOG0721/Magpie/releases/tag/v0.6.8-experimental.1` |
| `2026-09-28 ~ 12-17` | Independent coverage by NetEase News, 4Gamers (`2026-11-26`), Igor's Lab (Germany), and Reddit `r/DLSS` | Domestic & international press |
| `2026-12-24 ~ 12-29` | Open-sourced cross-vendor optical flow `SAOG0721/Laminar` (MPL-2.0) and released `v0.7.2-hotfix-experimental`; cumulative **599,928 free GitHub downloads, 3,833 Stars, 161 Forks** as of `2026-12-31` | `https://github.com/SAOG0721/Magpie` |
| `2026-12-30 ~ 12-31` | `muge5.com` registered (`12-30 11:36 UTC+8`) distributing V0.1/V0.2/V0.5 binaries directly; 0/21 public endpoints mention Magpie/GPL/source; `/versions/3` 64-char SHA-256 matches analyzed sample 5/5; 0/161 forks & 0/7 platforms host modified source; notarized `12-31 17:30:52` by Hangzhou Internet Notary Office (Evidence ID `20261231173039294140212`) | `www.muge5.com` + Hangzhou Internet Notary Office `20261231173039294140212` |
