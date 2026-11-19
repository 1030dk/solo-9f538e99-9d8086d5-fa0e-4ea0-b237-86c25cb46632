"""从 API 侧实际发送一条已签名的设备报文（UDP），并等待接收端回执。"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Optional

from .auth_packets import build_auth_packet
from .auth_server import decode_reply


@dataclass
class SendOutcome:
    packet: bytes
    reply_status: Optional[str]
    rtt_ms: Optional[float]
    error: Optional[str] = None


class _ReplyProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[tuple[str, object]] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001
        self.queue.put_nowait(("data", data))

    def error_received(self, exc: Exception) -> None:
        self.queue.put_nowait(("error", exc))


async def send_signed(
    device_id: str,
    key_version: int,
    seq: int,
    payload: bytes,
    key: str,
    target: tuple[str, int],
    timeout_ms: int,
) -> SendOutcome:
    packet = build_auth_packet(device_id, key_version, seq, payload, key)
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(
        _ReplyProtocol, remote_addr=target
    )
    try:
        t_send = time.monotonic()
        transport.sendto(packet)
        deadline = t_send + timeout_ms / 1000.0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return SendOutcome(packet=packet, reply_status=None, rtt_ms=None,
                                   error="等待接收端回执超时")
            try:
                kind, obj = await asyncio.wait_for(proto.queue.get(), remaining)
            except asyncio.TimeoutError:
                return SendOutcome(packet=packet, reply_status=None, rtt_ms=None,
                                   error="等待接收端回执超时")
            if kind == "error":
                exc = obj
                return SendOutcome(
                    packet=packet, reply_status=None, rtt_ms=None,
                    error=f"{type(exc).__name__}: {exc}",
                )
            status = decode_reply(obj)  # type: ignore[arg-type]
            if status is None:
                continue  # 非本服务回执，忽略继续等
            rtt = (time.monotonic() - t_send) * 1000.0
            return SendOutcome(packet=packet, reply_status=status, rtt_ms=round(rtt, 3))
    finally:
        transport.close()
