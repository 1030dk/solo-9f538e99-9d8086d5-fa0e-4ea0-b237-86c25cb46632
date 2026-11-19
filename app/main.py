"""FastAPI 入口：探测 API + 本地回显端 + 设备报文认证接收端。

探测（原有能力）：
- ``GET  /echo/config``     查看回显端当前配置与 epoch
- ``PUT  /echo/config``     设置丢弃阈值 / 断联（校验失败保留原状态）
- ``POST /probe``           发起一次探测（默认范围 576~1400 字节）
- ``GET  /probe/{id}``      查询历史探测结论
- ``GET  /probes``          历史探测结论列表

设备报文认证（HMAC-SHA256）：
- ``PUT  /auth/devices``    登记或轮换设备密钥及版本
- ``GET  /auth/devices``    按设备查看密钥状态与接收统计
- ``POST /auth/send``       用登记密钥签名并实际发送 UDP 报文
- ``GET  /auth/stats``      按设备查看接受/签名错误/版本过期/重复计数

交互式文档见 ``/docs``。
"""
from __future__ import annotations

import asyncio
import os
import socket
from collections import OrderedDict
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Request

from .auth_api import router as auth_router
from .auth_packets import AUTH_PORT_DEFAULT
from .auth_server import AuthProtocol
from .auth_state import DEFAULT_TRANSITION_SECONDS, AuthRegistry
from .echo_server import EchoConfig, EchoProtocol, EchoState
from .netutil import set_dont_fragment
from .prober import ProbeRequest, ProbeResult, Prober

ECHO_HOST = os.environ.get("ECHO_HOST", "0.0.0.0")
ECHO_PORT = int(os.environ.get("ECHO_PORT", "9999"))
PROBE_TARGET_HOST = os.environ.get("PROBE_TARGET_HOST", "127.0.0.1")

DEFAULT_AUTH_STATE_PATH = "/data/auth_state.json"

MAX_RESULTS = 200  # 内存中保留的探测结论条数上限


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    state = EchoState()

    # 回显端 socket：设置 DF，回包同样禁止 IP 分片
    echo_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    set_dont_fragment(echo_sock)
    echo_sock.bind((ECHO_HOST, ECHO_PORT))
    echo_sock.setblocking(False)

    loop = asyncio.get_running_loop()
    echo_protocol = EchoProtocol(state)
    echo_transport, _ = await loop.create_datagram_endpoint(
        lambda: echo_protocol, sock=echo_sock
    )

    # 设备认证接收端：独立端口，状态持久化（密钥 / 过渡期限 / 接收记录）
    auth_host = os.environ.get("AUTH_HOST", "0.0.0.0")
    auth_port = int(os.environ.get("AUTH_PORT", str(AUTH_PORT_DEFAULT)))
    transition_seconds = float(
        os.environ.get("AUTH_TRANSITION_SECONDS", str(DEFAULT_TRANSITION_SECONDS))
    )
    auth_state_path = os.environ.get("AUTH_STATE_PATH", DEFAULT_AUTH_STATE_PATH)
    registry = AuthRegistry(auth_state_path, transition_seconds=transition_seconds)

    auth_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    auth_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    auth_sock.bind((auth_host, auth_port))
    auth_sock.setblocking(False)
    auth_protocol = AuthProtocol(registry)
    auth_transport, _ = await loop.create_datagram_endpoint(
        lambda: auth_protocol, sock=auth_sock
    )

    app.state.echo_state = state
    app.state.echo_protocol = echo_protocol
    app.state.prober = Prober(state, (PROBE_TARGET_HOST, ECHO_PORT))
    app.state.results = OrderedDict()  # probe_id -> ProbeResult
    app.state.auth_registry = registry
    app.state.auth_protocol = auth_protocol
    app.state.auth_config = {
        "port": auth_port,
        # 发送端默认目标：容器内即本地接收端；宿主手工验证可用 API 参数覆盖
        "target_host": os.environ.get("AUTH_SEND_TARGET_HOST", "127.0.0.1"),
        "target_port": int(os.environ.get("AUTH_SEND_TARGET_PORT", str(auth_port))),
        "timeout_ms": int(os.environ.get("AUTH_SEND_TIMEOUT_MS", "1000")),
        "transition_seconds": transition_seconds,
        "state_path": str(registry.path),
    }
    try:
        yield
    finally:
        auth_transport.close()
        # 退出时落盘：确保接收记录与最近计数不丢失（失败只记录，不阻止退出）
        try:
            registry.save()
        except Exception:  # noqa: BLE001
            pass
        echo_transport.close()


app = FastAPI(
    title="遥测网关 UDP 最大负载探测",
    version="2.0.0",
    description=(
        "小包能到回显端、大包却超时？用本服务确认遥测网关可用的最大 UDP 负载；"
        "同时提供遥测接收端的设备报文认证。\n\n"
        "**探测（原有能力）**\n"
        "- 探测报文带 DF 位（禁止 IP 分片）与本次探测编号，只有对应回包才算成功；\n"
        "- 大包超时/发送失败先用小包复核，小包也失败则报告链路不确定；\n"
        "- 在下方 `PUT /echo/config` 设置丢弃阈值或断联，再 `POST /probe` 验证。\n\n"
        "**设备报文认证**\n"
        "- 报文格式 `TMA1 | 版本 | 序号 | 设备号长度 | 设备号 | 负载 | HMAC-SHA256`，"
        "签名覆盖版本、序号、设备号与负载；\n"
        "- `PUT /auth/devices` 登记或轮换密钥，换钥后 30 秒内上一版仍可验签接收；\n"
        "- `POST /auth/send` 按登记密钥签名并实际发 UDP 报文到本地接收端；\n"
        "- `GET /auth/stats` 按设备查看接受 / 签名错误 / 版本过期 / 重复计数。"
    ),
    lifespan=lifespan,
)
app.include_router(auth_router)


@app.get("/", summary="服务简介")
async def index() -> dict:
    return {
        "service": "telemetry-gateway-udp-probe",
        "docs": "/docs",
        "endpoints": {
            "config": ["GET /echo/config", "PUT /echo/config"],
            "probe": ["POST /probe", "GET /probes", "GET /probe/{probe_id}"],
            "auth": [
                "PUT /auth/devices",
                "GET /auth/devices",
                "GET /auth/devices/{device_id}",
                "POST /auth/send",
                "GET /auth/stats",
                "GET /auth/stats/{device_id}",
            ],
        },
        "udp": {
            "echo": ECHO_PORT,
            "auth": os.environ.get("AUTH_PORT", str(AUTH_PORT_DEFAULT)),
        },
    }


@app.get("/echo/config", summary="查看回显端配置")
async def get_config(request: Request) -> dict:
    state: EchoState = request.app.state.echo_state
    proto: EchoProtocol = request.app.state.echo_protocol
    return {
        "epoch": state.epoch,
        "config": state.config,
        "stats": {"echoed": proto.echoed, "dropped": proto.dropped},
    }


@app.put("/echo/config", summary="设置丢弃阈值或断联")
async def put_config(cfg: EchoConfig, request: Request) -> dict:
    # 入参先经 Pydantic 校验；校验失败直接 422，不会进入这里，原状态保持不变
    state: EchoState = request.app.state.echo_state
    epoch = state.apply(cfg)
    return {"epoch": epoch, "config": state.config}


@app.post("/probe", response_model=ProbeResult, summary="发起一次最大负载探测")
async def run_probe(req: ProbeRequest, request: Request) -> ProbeResult:
    prober: Prober = request.app.state.prober
    try:
        result = await prober.probe(req)
    except OSError as exc:
        # 目标地址无法解析/不可达等，探测未能发起
        raise HTTPException(status_code=400, detail=f"无法发起探测: {exc}") from exc
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    results[result.probe_id] = result
    while len(results) > MAX_RESULTS:
        results.popitem(last=False)
    return result


@app.get("/probe/{probe_id}", response_model=ProbeResult, summary="查询历史探测结论")
async def get_probe(probe_id: str, request: Request) -> ProbeResult:
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    try:
        return results[probe_id]
    except KeyError:
        raise HTTPException(status_code=404, detail="probe_id 不存在或已被淘汰") from None


@app.get("/probes", summary="历史探测结论列表")
async def list_probes(request: Request) -> list[dict]:
    results: OrderedDict[str, ProbeResult] = request.app.state.results
    return [
        {
            "probe_id": r.probe_id,
            "status": r.status,
            "max_confirmed_size": r.max_confirmed_size,
            "reason": r.reason,
            "finished_at": r.finished_at,
        }
        for r in reversed(list(results.values()))
    ]
