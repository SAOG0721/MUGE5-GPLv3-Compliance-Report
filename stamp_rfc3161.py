#!/usr/bin/env python3
"""
RFC 3161 Trusted Timestamping (TSA) & Local Cryptographic Verification Utility.

Supports BOTH RSA and ECDSA TSA certificates (works around rfc3161ng 2.1.3's
RSA-only assumption when verifying FreeTSA's ECDSA certificate).

Applies cryptographic RFC 3161 timestamps to evidence manifests (e.g. SHA256SUMS.txt)
or arbitrary files using public TSAs (FreeTSA + DigiCert), saves DER-encoded `.tsr`
tokens alongside TSA certificates, and performs full local CMS/RFC-3161 verification:
  1. TSTInfo.messageImprint == SHA-256(target_file)
  2. SignerInfo.signedAttrs[messageDigest] == digest(encapContentInfo.eContent)
  3. Cryptographic signature verification (RSA PKCS#1 v1.5 or ECDSA) over DER(signedAttrs)
     using the TSA certificate's public key (from supplied cert or embedded CMS certs)
  4. Optional CA certificate signature verification when CA cert is supplied (e.g. FreeTSA).

Dependencies:
    pip install rfc3161ng pyasn1 pyasn1-modules cryptography
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import rfc3161ng
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.type import univ
from pyasn1_modules import rfc2315, rfc3161, rfc5652

TSA_PRESETS: Dict[str, Dict[str, Optional[str]]] = {
    "freetsa": {
        "url": "https://freetsa.org/tsr",
        "tsa_cert_url": "https://freetsa.org/files/tsa.crt",
        "ca_cert_url": "https://freetsa.org/files/cacert.pem",
    },
    "digicert": {
        "url": "http://timestamp.digicert.com",
        "tsa_cert_url": None,
        "ca_cert_url": None,
    },
}

HASH_OID_MAP = {
    "1.3.14.3.2.26": ("sha1", hashes.SHA1()),
    "2.16.840.1.101.3.4.2.1": ("sha256", hashes.SHA256()),
    "2.16.840.1.101.3.4.2.2": ("sha384", hashes.SHA384()),
    "2.16.840.1.101.3.4.2.3": ("sha512", hashes.SHA512()),
}

OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"


def download_if_missing(url: str, dest: Path) -> Path:
    if not dest.is_file() or dest.stat().st_size == 0:
        dest.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "rfc3161-evidence-stamper/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            dest.write_bytes(resp.read())
    return dest


def load_cert_file(path: Path) -> x509.Certificate:
    raw = path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return x509.load_pem_x509_certificate(raw)
    return x509.load_der_x509_certificate(raw)


def verify_cert_signed_by_ca(leaf: x509.Certificate, ca: x509.Certificate) -> bool:
    pub = ca.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), leaf.signature_hash_algorithm)
        return True
    if isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))
        return True
    raise ValueError(f"Unsupported CA public key type: {type(pub).__name__}")


def verify_cms_signature(
    tsr_der: bytes,
    target_data: bytes,
    tsa_cert_path: Optional[Path] = None,
    ca_cert_path: Optional[Path] = None,
) -> Dict[str, Any]:
    tsr, _ = der_decoder.decode(tsr_der, asn1Spec=rfc3161ng.TimeStampResp())
    status_val = int(tsr["status"]["status"])
    if status_val not in (0, 1):
        raise ValueError(f"TSA returned non-granted status: {status_val}")

    tst = tsr["timeStampToken"]
    gen_time = rfc3161ng.get_timestamp(tst)
    tst_der = der_encoder.encode(tst)

    # Decode CMS ContentInfo -> SignedData (RFC 5652)
    ci, _ = der_decoder.decode(tst_der, asn1Spec=rfc5652.ContentInfo())
    sd, _ = der_decoder.decode(bytes(ci["content"]), asn1Spec=rfc5652.SignedData())

    # 1) Decode TSTInfo & verify messageImprint == SHA-256(target_data)
    econtent_bytes = bytes(sd["encapContentInfo"]["eContent"])
    tst_info, _ = der_decoder.decode(econtent_bytes, asn1Spec=rfc3161.TSTInfo())
    imprint_oid = str(tst_info["messageImprint"]["hashAlgorithm"]["algorithm"])
    imprint_hash_name, _ = HASH_OID_MAP[imprint_oid]
    imprint_bytes = bytes(tst_info["messageImprint"]["hashedMessage"])
    expected_imprint = hashlib.new(imprint_hash_name, target_data).digest()
    if imprint_bytes != expected_imprint:
        raise ValueError("RFC 3161 messageImprint does NOT match target file hash!")

    # 2) Collect candidate TSA certificates (explicitly supplied + embedded CMS certs)
    candidate_certs: List[Tuple[str, x509.Certificate]] = []
    if tsa_cert_path and tsa_cert_path.is_file():
        candidate_certs.append(("supplied_tsa_cert", load_cert_file(tsa_cert_path)))
    if sd["certificates"].isValue:
        for cert_choice in sd["certificates"]:
            if cert_choice.getName() == "certificate":
                c_der = der_encoder.encode(cert_choice["certificate"])
                candidate_certs.append(("embedded_cms_cert", x509.load_der_x509_certificate(c_der)))

    # 3) Verify SignerInfo digest & cryptographic signature (RSA or ECDSA)
    signer = sd["signerInfos"][0]
    dig_oid = str(signer["digestAlgorithm"]["algorithm"])
    dig_name, dig_algo = HASH_OID_MAP[dig_oid]
    sig_bytes = bytes(signer["signature"])

    signed_attrs = signer["signedAttrs"]
    if not signed_attrs.isValue:
        raise ValueError("CMS SignerInfo missing signedAttrs")

    # Verify messageDigest attribute equals digest(econtent_bytes)
    attr_digest_matched = False
    for attr in signed_attrs:
        if str(attr["attrType"]) == OID_MESSAGE_DIGEST:
            md_octets, _ = der_decoder.decode(bytes(attr["attrValues"][0]), asn1Spec=univ.OctetString())
            if bytes(md_octets) == hashlib.new(dig_name, econtent_bytes).digest():
                attr_digest_matched = True
            break
    if not attr_digest_matched:
        raise ValueError("CMS signedAttrs messageDigest mismatch!")

    # RFC 5652 §5.4: re-encode signedAttrs with EXPLICIT SET OF tag (0x31) instead of IMPLICIT [0] (0xA0)
    sa_der = bytearray(der_encoder.encode(signed_attrs))
    sa_der[0] = 0x31
    signed_data_to_verify = bytes(sa_der)

    verified_cert: Optional[x509.Certificate] = None
    verified_source = None
    key_type = None
    for src, cert in candidate_certs:
        pub = cert.public_key()
        try:
            if isinstance(pub, rsa.RSAPublicKey):
                pub.verify(sig_bytes, signed_data_to_verify, padding.PKCS1v15(), dig_algo)
                verified_cert, verified_source, key_type = cert, src, "RSA"
                break
            if isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(sig_bytes, signed_data_to_verify, ec.ECDSA(dig_algo))
                verified_cert, verified_source, key_type = cert, src, "ECDSA"
                break
        except Exception:
            continue

    if verified_cert is None:
        raise ValueError("CMS cryptographic signature verification failed against all candidate TSA certs!")

    ca_chain_verified = False
    if ca_cert_path and ca_cert_path.is_file():
        ca_cert = load_cert_file(ca_cert_path)
        ca_chain_verified = verify_cert_signed_by_ca(verified_cert, ca_cert)

    return {
        "verified": True,
        "imprint_hash_algorithm": imprint_hash_name,
        "imprint_matches_file": True,
        "cms_message_digest_matches": True,
        "cms_signature_verified": True,
        "cms_signature_key_type": key_type,
        "signer_cert_source": verified_source,
        "signer_cert_subject": verified_cert.subject.rfc4514_string(),
        "signer_cert_issuer": verified_cert.issuer.rfc4514_string(),
        "ca_chain_verified": ca_chain_verified,
        "tsa_utc_timestamp": (
            gen_time.replace(tzinfo=timezone.utc).isoformat()
            if gen_time.tzinfo is None
            else gen_time.isoformat()
        ),
    }


def stamp_file(
    target: Path,
    out_dir: Path,
    provider: str = "freetsa",
    tsa_url: Optional[str] = None,
) -> Dict[str, Any]:
    if not target.is_file():
        raise FileNotFoundError(f"Target file not found: {target}")

    preset = TSA_PRESETS.get(provider, {})
    url = tsa_url or preset.get("url")
    if not url:
        raise ValueError(f"Unknown TSA provider '{provider}' and no --tsa-url specified")

    data = target.read_bytes()
    file_sha256 = hashlib.sha256(data).hexdigest()
    out_dir.mkdir(parents=True, exist_ok=True)

    tsa_cert_path: Optional[Path] = None
    ca_cert_path: Optional[Path] = None
    if preset.get("tsa_cert_url"):
        tsa_cert_path = download_if_missing(preset["tsa_cert_url"], out_dir / f"{provider}_tsa.crt")
    if preset.get("ca_cert_url"):
        ca_cert_path = download_if_missing(preset["ca_cert_url"], out_dir / f"{provider}_cacert.pem")

    # Request TSR (without passing ECDSA cert into rfc3161ng's RSA-only verifier)
    rt = rfc3161ng.RemoteTimestamper(
        url,
        hashname="sha256",
        include_tsa_certificate=True,
    )
    tsr = rt(data=data, return_tsr=True)
    tsr_der = der_encoder.encode(tsr)

    tsr_path = out_dir / f"{target.name}.{provider}.tsr"
    tsr_path.write_bytes(tsr_der)

    verify_result = verify_cms_signature(
        tsr_der,
        target_data=data,
        tsa_cert_path=tsa_cert_path,
        ca_cert_path=ca_cert_path,
    )

    meta = {
        "target_file": target.name,
        "target_size_bytes": len(data),
        "target_sha256": file_sha256,
        "tsa_provider": provider,
        "tsa_url": url,
        "tsr_file": tsr_path.name,
        "tsr_sha256": hashlib.sha256(tsr_der).hexdigest(),
        "tsr_size_bytes": len(tsr_der),
        "tsa_cert_file": tsa_cert_path.name if tsa_cert_path else None,
        "ca_cert_file": ca_cert_path.name if ca_cert_path else None,
        "stamped_at_local_utc": datetime.now(timezone.utc).isoformat(),
        "verification": verify_result,
    }
    meta_path = out_dir / f"{target.name}.{provider}.tsr.json"
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return meta


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    ap = argparse.ArgumentParser(description="RFC 3161 Trusted Timestamping & Local Verification tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_stamp = sub.add_parser("stamp", help="Request and cryptographically verify RFC 3161 timestamp(s)")
    p_stamp.add_argument("target", type=Path, help="File to timestamp (e.g. SHA256SUMS.txt)")
    p_stamp.add_argument("--out-dir", type=Path, default=Path("."), help="Output directory for .tsr and certs")
    p_stamp.add_argument(
        "--providers",
        nargs="+",
        default=["freetsa", "digicert"],
        choices=["freetsa", "digicert"],
        help="TSA providers to stamp against (default: freetsa digicert)",
    )

    p_verify = sub.add_parser("verify", help="Cryptographically verify an existing .tsr token against a target file")
    p_verify.add_argument("target", type=Path, help="Original stamped file")
    p_verify.add_argument("tsr", type=Path, help="DER-encoded .tsr file")
    p_verify.add_argument("--cert", type=Path, default=None, help="Optional TSA certificate (.crt/.pem)")
    p_verify.add_argument("--ca-cert", type=Path, default=None, help="Optional CA certificate (.pem)")

    args = ap.parse_args()
    if args.cmd == "stamp":
        results = []
        for prov in args.providers:
            meta = stamp_file(args.target, args.out_dir, provider=prov)
            v = meta["verification"]
            print(
                f"[OK] {prov:8s} | {meta['tsr_file']} | TSA UTC: {v['tsa_utc_timestamp']} | "
                f"sig={v['cms_signature_verified']} ({v['cms_signature_key_type']}) | ca_chain={v['ca_chain_verified']}"
            )
            results.append(meta)
        return 0 if all(r["verification"]["verified"] for r in results) else 1

    if args.cmd == "verify":
        v = verify_cms_signature(
            args.tsr.read_bytes(),
            target_data=args.target.read_bytes(),
            tsa_cert_path=args.cert,
            ca_cert_path=args.ca_cert,
        )
        print(json.dumps(v, indent=2, ensure_ascii=False))
        return 0 if v["verified"] else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
