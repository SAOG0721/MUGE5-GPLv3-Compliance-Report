# RFC 3161 Cryptographic Timestamps (Dual-TSA Sealed)

This directory contains dual-TSA RFC 3161 cryptographic timestamp tokens sealing `../SHA256SUMS.txt`:
- **FreeTSA** (`SHA256SUMS.txt.freetsa.tsr`): ECDSA-signed CMS TimeStampResp + bundled signing cert (`freetsa_tsa.crt`) and Root CA (`freetsa_cacert.pem`).
- **DigiCert** (`SHA256SUMS.txt.digicert.tsr`): RSA-4096 signed CMS TimeStampResp (with embedded DigiCert responder certificate).

## Independent Verification Commands

```bash
# 1. Verify SHA-256 integrity of every repository file
sha256sum -c SHA256SUMS.txt   # (or PowerShell / Python equivalent)

# 2. Verify FreeTSA RFC 3161 timestamp (messageImprint + ECDSA signature + Root CA chain)
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.freetsa.tsr --cert timestamps/freetsa_tsa.crt --ca-cert timestamps/freetsa_cacert.pem

# 3. Verify DigiCert RFC 3161 timestamp (messageImprint + RSA-4096 CMS signature)
python stamp_rfc3161.py verify SHA256SUMS.txt timestamps/SHA256SUMS.txt.digicert.tsr
```
