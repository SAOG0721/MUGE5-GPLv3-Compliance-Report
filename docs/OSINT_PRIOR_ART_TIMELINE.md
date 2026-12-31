<p align="center">
  <strong>简体中文</strong> · <a href="./OSINT_PRIOR_ART_TIMELINE.en.md"><strong>English</strong></a> · <a href="../README.md">返回主页</a>
</p>

# 公开先发时间轴与零修改版源码仓库核查报告（V2 公开版）

> **采集边界声明**：本报告仅基于公开网页、GitHub 公开 REST API 及本地只读 Git 提交历史整理（核查日期：`2026-12-31`），零越权探测、零绕过反爬/验证码、零人肉隐私、不引用未审计的第三方软件或无关平台个人主页。

---

## 1. 全网公开代码托管站修改版源码仓核查（截至 `2026-12-31`）

- **GitHub 上游 Fork 全量扫描**：通过 GitHub REST API 全量检索 `SAOG0721/Magpie` 全部 **161 个 Fork**（含全部 39 个有独立 push 的 Fork），命中属于 MUGE 修改版的公开源码 Fork 数为 **0**。
- **七大代码托管平台定向检索**：在 GitHub / Gitee / GitLab / GitCode / Codeberg / SourceForge / Bitbucket 检索 `MUGE5`、`魔兽木哥DLSS5`、`Muge.Engine`、`MUGE5-V04`、`MUGE5-V05`、`MUGE_V041_XESS`，命中相关公开修改版源码仓库数为 **0**。

---

## 2. `SAOG0721/Magpie` 公开先发时间轴（UTC+8，附 UTC 对照）

| 日期 (UTC+8) | 里程碑事件 | 独立公开来源 |
| :--- | :--- | :--- |
| `2025-08-27` | 上游 `Blinue/Magpie v0.12.1`（原作者 `Blinue (Xu)`，merge-base `69d6105d`，GPL-3.0） | `https://github.com/Blinue/Magpie` |
| `2026-07-15` *(UTC 07-14)* | `SAOG0721/Magpie` 以 **GPL-3.0** 公开建仓（`2026-07-14T19:21:24Z`） | `https://github.com/SAOG0721/Magpie` |
| `2026-08-04 ~ 08-07` | 首发窗口级 `DLSSFG` (`v0.5.0`) 与 `XeSSFG` (`v0.5.2`) | GitHub Releases |
| `2026-08-30` *(UTC 08-29)* | 首发窗口级 `DLSSNR`（俗称 DLSS 5 神经渲染滤镜）+ `Frame Guidance` (`v0.5.6`，8,362 下载) | `https://github.com/SAOG0721/Magpie/releases/tag/v0.5.6-experimental` |
| `2026-08-30 ~ 09-09` | 作者 B站公开动态；Stage1st 论坛、新浪新闻、台湾巴哈姆特陆续公开报道留档 | 多方独立公开媒体 |
| **`2026-09-14 18:36`** | **`v0.6.8-experimental.1`（commit `38416983`）发布：单版本 134,827 次下载（占全史 22.5%，历史峰值）** — **MUGE5-V0.5 二进制 `.pdata func[9936]` 精确锁定的分叉锚点** | `https://github.com/SAOG0721/Magpie/releases/tag/v0.6.8-experimental.1` |
| `2026-09-28 ~ 12-17` | 网易新闻、台湾 4Gamers（`2026-11-26`）、德国硬件媒体 Igor's Lab、Reddit `r/DLSS` 相继专题报道 | 海内外独立媒体时间戳 |
| `2026-12-24 ~ 12-29` | 开源自研跨厂商光流 `SAOG0721/Laminar`（MPL-2.0）并发布 `v0.7.2-hotfix-experimental`；截至 `2026-12-31` 累计 **599,928 次 GitHub 免费下载、3,833 Stars、161 Forks** | `https://github.com/SAOG0721/Magpie` |
| `2026-12-30 ~ 12-31` | `muge5.com` 注册（`12-30 11:36 UTC+8`）并上线官网直接分发 V0.1/V0.2/V0.5 二进制；全站 21 个公开端点对 Magpie/GPL/源码提及全为 `0`，官网 `/versions/3` 公示的 64 位 SHA-256 与静态分析样本五重 100% 吻合；全网 161 Fork 与七大代码站均为 `0` 修改版源码仓；`12-31 17:30:52` 经杭州互联网公证处完成「见证实录」固证（证据编号 `20261231173039294140212`） | `www.muge5.com` + 杭州互联网公证处 `20261231173039294140212` + `SAOG0721/MUGE5-GPLv3-Compliance-Report` |
