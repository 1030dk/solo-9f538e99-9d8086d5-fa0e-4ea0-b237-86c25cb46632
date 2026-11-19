"""设备认证报文编解码（HMAC-SHA256）。

报文格式（大端）::

    | 0..3   | 4..7        | 8..15 | 16    | 17 .. 17+len-1 | ...    | 末 32 字节 |
    | magic  | key_version | seq   | len   | device_id      | payload| HMAC-SHA256 |
    | "TMA1" | uint32      | uint64| uint8 | UTF-8          | 任意   | 32B        |

- 签名覆盖 **tag 之前的全部字节**，因此设备号、序号、负载、密钥版本
  （以及 magic 与设备号长度）全部被 HMAC 绑定，任何一处被篡改都会验签失败；
- 设备号按 UTF-8 编码，长度 1..255 字节；
- 序号为无符号 64 位整数；
- 密钥为任意非空字符串，按 UTF-8 编码后作为 HMAC 密钥。

本模块只负责编解码与验签，不保存任何密钥。
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

MAGIC = b"TMA1"
_HEADER = struct.Struct("!4sIQB")  # magic, key_version, seq, device_id_len
HEADER_SIZE = _HEADER.size  # 17
TAG_SIZE = hashlib.sha256().digest_size  # 32
MAX_DEVICE_ID_BYTES = 255
MAX_UDP_PAYLOAD = 65507
UINT32_MAX = 2**32 - 1
UINT64_MAX = 2**64 - 1
AUTH_PORT_DEFAULT = 9998


@dataclass(frozen=True)
class AuthPacket:
    """已解析（但尚未验签）的设备报文。"""

    device_id: str
    key_version: int
    seq: int
    payload: bytes
    signed_data: bytes  # tag 之前的原始字节（验签输入）
    tag: bytes

    @property
    def payload_digest(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()


def _key_bytes(key: str) -> bytes:
    if not isinstance(key, str) or key == "":
        raise ValueError("密钥必须是非空字符串")
    return key.encode("utf-8")


def _sign(signed_data: bytes, key: str) -> bytes:
    return hmac.new(_key_bytes(key), signed_data, hashlib.sha256).digest()


def build_auth_packet(
    device_id: str,
    key_version: int,
    seq: int,
    payload: bytes,
    key: str,
) -> bytes:
    """构造一条已签名的设备报文。

    ``payload`` 为原始字节；字符串负载请调用方自行 ``encode("utf-8")``。
    """
    if not isinstance(device_id, str) or device_id == "":
        raise ValueError("设备号不能为空")
    did = device_id.encode("utf-8")
    if len(did) > MAX_DEVICE_ID_BYTES:
        raise ValueError(f"设备号编码后不能超过 {MAX_DEVICE_ID_BYTES} 字节")
    if not isinstance(key_version, int) or not 1 <= key_version <= UINT32_MAX:
        raise ValueError("密钥版本必须是 1..2^32-1 的整数")
    if not isinstance(seq, int) or not 0 <= seq <= UINT64_MAX:
        raise ValueError("序号必须是 0..2^64-1 的整数")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("负载必须是字节串")
    signed_data = _HEADER.pack(MAGIC, key_version, seq, len(did)) + did + bytes(payload)
    total = len(signed_data) + TAG_SIZE
    if total > MAX_UDP_PAYLOAD:
        raise ValueError(f"报文长度 {total} 超过 UDP 负载上限 {MAX_UDP_PAYLOAD}")
    return signed_data + _sign(signed_data, key)


def parse_auth_packet(data: bytes) -> AuthPacket | None:
    """尽力解析报文；格式非法（magic/长度/UTF-8）时返回 ``None``。

    注意：本函数 **不验签**，验签由 :func:`signature_matches` 完成。
    """
    if not isinstance(data, (bytes, bytearray)):
        return None
    data = bytes(data)
    if len(data) < HEADER_SIZE + 1 + TAG_SIZE:
        return None
    magic, key_version, seq, did_len = _HEADER.unpack_from(data, 0)
    if magic != MAGIC or did_len == 0:
        return None
    did_end = HEADER_SIZE + did_len
    if did_end + TAG_SIZE > len(data):
        return None
    try:
        device_id = data[HEADER_SIZE:did_end].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if device_id == "":
        return None
    signed_data = data[:-TAG_SIZE]
    return AuthPacket(
        device_id=device_id,
        key_version=key_version,
        seq=seq,
        payload=data[did_end:-TAG_SIZE],
        signed_data=signed_data,
        tag=data[-TAG_SIZE:],
    )


def signature_matches(packet: AuthPacket, key: str) -> bool:
    """使用给定密钥（对应报文中的密钥版本）校验 HMAC-SHA256。"""
    try:
        expected = _sign(packet.signed_data, key)
    except ValueError:
        return False
    return hmac.compare_digest(expected, packet.tag)


def packet_size_for(device_id: str, payload_len: int) -> int:
    """计算某设备号 + 负载长度会产生多长的 UDP 负载（便于调用方校验上限）。"""
    if not isinstance(device_id, str) or device_id == "":
        raise ValueError("设备号不能为空")
    did = device_id.encode("utf-8")
    if len(did) > MAX_DEVICE_ID_BYTES:
        raise ValueError(f"设备号编码后不能超过 {MAX_DEVICE_ID_BYTES} 字节")
    if payload_len < 0:
        raise ValueError("负载长度不能为负")
    return HEADER_SIZE + len(did) + payload_len + TAG_SIZE
