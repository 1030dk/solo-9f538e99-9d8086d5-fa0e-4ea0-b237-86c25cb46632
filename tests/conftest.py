"""测试公共夹具：每个用例独立的认证状态文件与 UDP 端口。"""
from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient

from app.main import app


def _free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


@pytest.fixture()
def auth_port() -> int:
    return _free_udp_port()


@pytest.fixture(autouse=True)
def _isolated_auth_env(auth_port, tmp_path, monkeypatch):
    """服务在 lifespan 中读取这些变量；每个用例互不影响。"""
    monkeypatch.setenv("AUTH_STATE_PATH", str(tmp_path / "auth_state.json"))
    monkeypatch.setenv("AUTH_HOST", "127.0.0.1")
    monkeypatch.setenv("AUTH_PORT", str(auth_port))
    monkeypatch.setenv("AUTH_SEND_TARGET_HOST", "127.0.0.1")
    monkeypatch.setenv("AUTH_SEND_TARGET_PORT", str(auth_port))
    monkeypatch.setenv("AUTH_SEND_TIMEOUT_MS", "1000")
    monkeypatch.setenv("AUTH_TRANSITION_SECONDS", "30")


@pytest.fixture()
def client(_isolated_auth_env):
    """每个用例一套全新 lifespan：回显端、接收端、密钥/统计状态都重置。"""
    with TestClient(app) as c:
        yield c
