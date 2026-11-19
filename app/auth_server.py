"""遥测设备报文认证 UDP 接收端。

独立于探测回显端（``ECHO_PORT``），默认监听 ``AUTH_PORT``（9998/udp）。
每收到一条报文：

1. 解析设备报文格式（magic / 设备号 / 版本 / 序号 / 负载 / HMAC）；
2. 交给 :class:`~app.auth_state.AuthRegistry` 做验签、版本过渡、去重与计数；
3. 向发送方回一条 8 字节回执：``b"TMR1" | 状态码 | 已接受(bool)``，
   回执仅用于测试/联调确认，接收判定以服务端记录为准。

非法报文（magic/长度/编码非法的裸数据）不会归属到任何设备，也不影响
其他设备的状态；异常被捕获并记录，接收端继续服务。
"""
from __future__ import annotations

import asyncio
import logging
import struct
from typing import Optional

from .auth_state import CODE_TO_STATUS, STATUS_TO_CODE, AuthRegistry

log = logging.getLogger(__name__)

REPLY_MAGIC = b"TMR1"
_REPLY = struct.Struct("!4sBB")
REPLY_SIZE = _REPLY.size


class AuthProtocol(asyncio.DatagramProtocol):
    def __init__(self, registry: AuthRegistry) -> None:
        self.registry = registry
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.received = 0
        self.accepted = 0
        self.rejected = 0
        self.errors = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001
        self.received += 1
        try:
            decision = self.registry.process(data)
        except Exception:  # noqa: BLE001 - 单条报文异常不得击垮接收端
            self.errors += 1
            log.exception("处理来自 %s 的报文时发生未预期错误", addr)
            return
        if decision.status == "accepted":
            self.accepted += 1
        else:
            self.rejected += 1
        if self.transport is not None:
            reply = _REPLY.pack(
                REPLY_MAGIC,
                STATUS_TO_CODE[decision.status],
                1 if decision.status == "accepted" else 0,
            )
            self.transport.sendto(reply, addr)

    def error_received(self, exc: Exception) -> None:  # pragma: no cover
        log.debug("接收端 socket 错误: %s", exc)


def decode_reply(data: bytes) -> Optional[str]:
    """解析接收端回执，返回判定状态（测试与手工联调用）。"""
    if len(data) != REPLY_SIZE:
        return None
    magic, code, _accepted = _REPLY.unpack(data)
    if magic != REPLY_MAGIC:
        return None
    return CODE_TO_STATUS.get(code)
