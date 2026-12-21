"""純唯讀 TCP/TLS 憑證到期日探測器（支援 vCenter 6.5 與 ESXi 6.5 舊版 Cipher）。"""

from __future__ import annotations

import logging
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)


def build_ssl_context(
    *,
    verify_ssl: bool = False,
    ca_bundle_path: str = "",
    allow_legacy_tls: bool = True,
) -> ssl.SSLContext:
    """建立支援 vSphere 6.5 相容性（OpenSSL 3 SECLEVEL=1）的 SSLContext。"""
    if verify_ssl:
        ctx = ssl.create_default_context(cafile=ca_bundle_path or None)
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    if allow_legacy_tls:
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
        except ssl.SSLError:
            pass
        # 允許連線仍使用 TLS 1.2（或較舊 ESXi 6.5）的端點
        if hasattr(ssl, "TLSVersion"):
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            except (ssl.SSLError, ValueError):
                pass
        # OpenSSL 3 連舊版 vCenter 6.5 時偶需啟用 legacy renegotiation
        if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
            ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return ctx


def _parse_der_cert(der_bytes: bytes) -> dict[str, Any]:
    """解析 DER 編碼 X.509 憑證的到期日與 Subject。"""
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der_bytes)
        not_after = getattr(cert, "not_valid_after_utc", None)
        if not_after is None:
            not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        days = int((not_after - now).total_seconds() // 86400)
        subject = cert.subject.rfc4514_string()
        return {
            "ok": True,
            "days_remaining": days,
            "not_after": not_after.isoformat(timespec="seconds"),
            "subject": subject,
        }
    except ImportError:
        return {"ok": False, "error": "cryptography 未安裝，無法解析 DER 憑證"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def check_tls_certificate(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    allow_legacy_tls: bool = True,
) -> dict[str, Any]:
    """透過純唯讀 TLS 握手取得目標主機（vCenter / ESXi）的憑證到期資訊。"""
    if not host:
        return {"ok": False, "error": "未提供主機位址"}
    ctx = build_ssl_context(verify_ssl=False, allow_legacy_tls=allow_legacy_tls)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                tls_ver = ssock.version() or ""
                cipher = ssock.cipher()
                if not der:
                    return {"ok": False, "error": "未收到伺服器憑證", "tls_version": tls_ver}
                parsed = _parse_der_cert(der)
                parsed["tls_version"] = tls_ver
                parsed["cipher"] = cipher[0] if cipher else ""
                return parsed
    except Exception as exc:
        logger.debug("TLS 憑證檢查失敗 (%s:%s): %s", host, port, exc)
        return {"ok": False, "error": str(exc)}


def check_certificates_batch(
    targets: list[tuple[str, int]],
    *,
    timeout: float = 4.0,
    allow_legacy_tls: bool = True,
    max_workers: int = 6,
) -> dict[str, dict[str, Any]]:
    """平行檢查多台主機（vCenter + 各 ESXi）的 TLS 憑證。"""
    results: dict[str, dict[str, Any]] = {}
    unique_targets = list(dict.fromkeys(t for t in targets if t[0]))
    if not unique_targets:
        return results

    with ThreadPoolExecutor(max_workers=min(max_workers, len(unique_targets))) as pool:
        fut_map = {
            pool.submit(check_tls_certificate, h, p, timeout, allow_legacy_tls): h
            for h, p in unique_targets
        }
        for fut in as_completed(fut_map):
            host = fut_map[fut]
            try:
                results[host] = fut.result()
            except Exception as exc:
                results[host] = {"ok": False, "error": str(exc)}
    return results
