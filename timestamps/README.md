<p align="center">
  <a href="../README.md">返回中文主页</a> · <a href="../README.en.md">Back to English README</a>
</p>

# 双 RFC 3161 可信时间戳校验说明 / RFC 3161 Cryptographic Timestamps (Dual-TSA Sealed)

本目录存放对根目录 [`../SHA256SUMS.txt`](../SHA256SUMS.txt) 签发的双源 RFC 3161 可信时间戳令牌（证明文件清单在签发时间点前已完整存在且未被篡改）：  
This directory contains dual-TSA RFC 3161 cryptographic timestamp tokens sealing [`../SHA256SUMS.txt`](../SHA256SUMS.txt):

- **FreeTSA** (`SHA256SUMS.txt.freetsa.tsr`): ECDSA 签名 CMS `TimeStampResp`，随附签名证书 (`freetsa_tsa.crt`) 与根证书 (`freetsa_cacert.pem`)。 / ECDSA-signed CMS `TimeStampResp` + bundled signing cert and Root CA.
- **DigiCert** (`SHA256SUMS.txt.digicert.tsr`): RSA-4096 签名 CMS `TimeStampResp`（内嵌 DigiCert 应答证书）。 / RSA-4096 signed CMS `TimeStampResp` with embedded DigiCert responder cert.

## 独立验签命令 / Independent Verification Commands

```bash
# 1. 校验全仓所有受控文件的 SHA-256 完整性 / Verify SHA-256 integrity of every tracked repository file
sha256sum -c SHA256SUMS.txt   # (Windows PowerShell / Python 亦可逐行比对)

# 2. 校验 FreeTSA RFC 3161 时间戳（摘要 + ECDSA 签名 + 根证书链） / Verify FreeTSA timestamp
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.freetsa.tsr --cert timestamps/freetsa_tsa.crt --ca-cert timestamps/freetsa_cacert.pem

# 3. 校验 DigiCert RFC 3161 时间戳（摘要 + RSA-4096 CMS 签名） / Verify DigiCert timestamp
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.digicert.tsr
```
