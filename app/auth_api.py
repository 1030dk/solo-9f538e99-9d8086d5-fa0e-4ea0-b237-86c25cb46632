"""设备报文认证 API：密钥登记/轮换、实际发送 UDP 报文、按设备统计。"""
from __future__ import annotations

import base64
import os
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import auth_client
from .auth_packets import (
    MAX_DEVICE_ID_BYTES,
    MAX_UDP_PAYLOAD,
    UINT32_MAX,
    UINT64_MAX,
    packet_size_for,
)
from .auth_state import (
    AUTH_PORT_DEFAULT,
    AuthRegistry,
    KeyVersionConflict,
    PersistenceError,
)

AUTH_HOST = os.environ.get("AUTH_HOST", "0.0.0.0")
AUTH_PORT = int(os.environ.get("AUTH_PORT", str(AUTH_PORT_DEFAULT)))
AUTH_SEND_TARGET_HOST = os.environ.get("AUTH_SEND_TARGET_HOST", "127.0.0.1")
AUTH_SEND_TARGET_PORT = os.environ.get("AUTH_SEND_TARGET_PORT")
AUTH_SEND_TIMEOUT_MS = int(os.environ.get("AUTH_SEND_TIMEOUT_MS", "1000"))

router = APIRouter(prefix="/auth", tags=["设备报文认证"])


# ---------------------------------------------------------------------------
# 模型
# ---------------------------------------------------------------------------


class RegisterDeviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: str = Field(..., min_length=1, max_length=MAX_DEVICE_ID_BYTES,
                           description="设备号（UTF-8，编码后 ≤ 255 字节）")
    key: str = Field(..., min_length=1, description="设备密钥（HMAC-SHA256 密钥）")
    version: int = Field(..., ge=1, le=UINT32_MAX,
                         description="密钥版本；换钥时必须递增为新版本")


class SendPacketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: str = Field(..., min_length=1, max_length=MAX_DEVICE_ID_BYTES,
                           description="设备号")
    seq: int = Field(..., ge=0, le=UINT64_MAX, description="序号（uint64）")
    payload: Optional[str] = Field(None, description="负载文本（UTF-8），缺省为空")
    payload_base64: Optional[str] = Field(
        None, description="负载的 base64 编码（与 payload 二选一，优先本字段）")
    key_version: Optional[int] = Field(
        None, ge=1, le=UINT32_MAX,
        description="用哪个版本的密钥签名；缺省当前版本，可指定仍在保存的上一版")
    signing_key: Optional[str] = Field(
        None, min_length=1,
        description="仅供负向测试：改用该密钥签名（用于观察签名错误计数），"
        "留空则使用登记密钥")
    target_host: Optional[str] = Field(None, description="接收端地址，缺省为本地接收端")
    target_port: Optional[int] = Field(None, ge=1, le=65535, description="接收端端口")
    timeout_ms: Optional[int] = Field(
        None, ge=20, le=30000, description="等待接收端回执超时（毫秒），缺省取服务配置"
    )

    @model_validator(mode="after")
    def _check_payload(self) -> "SendPacketRequest":
        if self.payload is not None and self.payload_base64 is not None:
            raise ValueError("payload 与 payload_base64 只能填写一个")
        return self

    def payload_bytes(self) -> bytes:
        if self.payload_base64 is not None:
            try:
                return base64.b64decode(self.payload_base64, validate=True)
            except Exception as exc:  # noqa: BLE001
                raise ValueError(f"payload_base64 不是合法 base64: {exc}") from exc
        if self.payload is not None:
            return self.payload.encode("utf-8")
        return b""


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------


def _registry(request: Request) -> AuthRegistry:
    return request.app.state.auth_registry


def _stats_view(registry: AuthRegistry) -> dict[str, Any]:
    return {
        "malformed": registry.malformed_count(),
        "devices": [registry.device_view(d) for d in registry.device_ids()],
    }


@router.get("/devices", summary="按设备查看密钥状态与接收统计")
async def list_devices(request: Request) -> dict[str, Any]:
    return _stats_view(_registry(request))


@router.get("/devices/{device_id}", summary="查看单个设备的密钥状态与接收统计")
async def get_device(device_id: str, request: Request) -> dict[str, Any]:
    registry = _registry(request)
    if device_id not in registry.device_ids():
        raise HTTPException(status_code=404, detail="设备不存在（未登记且无接收记录）")
    return registry.device_view(device_id)


@router.put("/devices", summary="登记或轮换设备密钥及版本")
async def register_device(
    req: RegisterDeviceRequest, request: Request
) -> dict[str, Any]:
    registry = _registry(request)
    try:
        view, rotated = registry.register(req.device_id, req.key, req.version)
    except KeyVersionConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"换钥未生效，已沿用原密钥与过渡期限: {exc}",
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"rotated": rotated, "device": view}


@router.post("/send", summary="按当前登记密钥签名并实际发送 UDP 报文")
async def send_packet(req: SendPacketRequest, request: Request) -> dict[str, Any]:
    registry = _registry(request)
    try:
        payload = req.payload_bytes()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        key, version = registry.resolve_signing_key(req.device_id, req.key_version)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=exc.args[0]) from exc
    if req.signing_key is not None:
        # 负向测试：仍按目标版本封装报文，但用指定（错误）密钥签名
        key = req.signing_key
    try:
        size = packet_size_for(req.device_id, len(payload))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if size > MAX_UDP_PAYLOAD:
        raise HTTPException(
            status_code=422,
            detail=f"设备号 + 负载 + 报文头超过 UDP 负载上限 {MAX_UDP_PAYLOAD} 字节",
        )

    # 运行期配置（lifespan 读取环境变量），使 /auth/send 与实际接收端一致
    runtime = getattr(request.app.state, "auth_config", {}) or {}
    host = req.target_host or runtime.get("target_host") or AUTH_SEND_TARGET_HOST
    port = req.target_port or runtime.get("target_port") or AUTH_PORT
    try:
        outcome = await auth_client.send_signed(
            req.device_id, version, req.seq, payload, key,
            (host, port), req.timeout_ms or runtime.get("timeout_ms") or AUTH_SEND_TIMEOUT_MS,
        )
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"无法发送: {exc}") from exc

    return {
        "sent": True,
        "device_id": req.device_id,
        "key_version": version,
        "seq": req.seq,
        "payload": req.payload,
        "payload_base64": base64.b64encode(payload).decode("ascii"),
        "payload_bytes": len(payload),
        "packet_size": len(outcome.packet),
        "target": f"{host}:{port}",
        "receiver_status": outcome.reply_status,
        "rtt_ms": outcome.rtt_ms,
        "error": outcome.error,
    }


@router.get("/stats", summary="所有设备的接收计数（接受/签名错误/版本过期/重复）")
async def get_stats(request: Request) -> dict[str, Any]:
    return _stats_view(_registry(request))


@router.get("/stats/{device_id}", summary="单个设备的接收计数")
async def get_device_stats(device_id: str, request: Request) -> dict[str, Any]:
    registry = _registry(request)
    if device_id not in registry.device_ids():
        raise HTTPException(status_code=404, detail="设备不存在（未登记且无接收记录）")
    return registry.device_view(device_id)
