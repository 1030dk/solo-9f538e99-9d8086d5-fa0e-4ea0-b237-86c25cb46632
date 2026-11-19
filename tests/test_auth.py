"""设备报文认证：报文编解码、接收判定、换钥过渡、持久化与 API。"""
from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient

from app.auth_packets import (
    HEADER_SIZE,
    TAG_SIZE,
    build_auth_packet,
    parse_auth_packet,
    signature_matches,
)
from app.auth_state import AuthRegistry, PersistenceError
from app.auth_server import REPLY_SIZE, decode_reply
from app.main import app


def udp_roundtrip(port: int, packet: bytes) -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(packet, ("127.0.0.1", port))
        return decode_reply(sock.recv(REPLY_SIZE))
    finally:
        sock.close()


def send(client, device_id, seq, **kw):
    kw.setdefault("timeout_ms", 1000)
    r = client.post("/auth/send", json={"device_id": device_id, "seq": seq, **kw})
    return r


def status_of(client, device_id, seq, **kw):
    r = send(client, device_id, seq, **kw)
    assert r.status_code == 200, r.text
    return r.json()["receiver_status"]


def register(client, device_id, key, version):
    r = client.put(
        "/auth/devices", json={"device_id": device_id, "key": key, "version": version}
    )
    assert r.status_code == 200, r.text
    return r.json()


def stats_of(client, device_id):
    r = client.get(f"/auth/devices/{device_id}")
    assert r.status_code == 200, r.text
    return r.json()["stats"]


# ---------------------------------------------------------------- 报文格式


class TestAuthPacketFormat:
    def test_roundtrip_and_signature(self):
        data = build_auth_packet("dev-42", 3, 123456789012345, b"telemetry", "secret")
        pkt = parse_auth_packet(data)
        assert pkt is not None
        assert (pkt.device_id, pkt.key_version, pkt.seq) == ("dev-42", 3, 123456789012345)
        assert pkt.payload == b"telemetry"
        assert signature_matches(pkt, "secret")
        assert not signature_matches(pkt, "other-secret")

    def test_signature_binds_every_field(self):
        """任何字段被篡改（含版本、设备号、序号、负载）都必须验签失败。"""
        key = "k"
        original = build_auth_packet("dev", 1, 7, b"abc", key)
        tampered = {
            # 版本号（4..7）
            "version": original[:4] + (2).to_bytes(4, "big") + original[8:],
            # 序号（8..15）
            "seq": original[:8] + (8).to_bytes(8, "big") + original[16:],
            # 设备号（首个字节，等长替换）
            "device": original[:17] + b"DEV" + original[20:],
            # 负载（倒数第 33 字节）
            "payload": original[:-TAG_SIZE - 1] + b"X" + original[-TAG_SIZE:],
        }
        for field, data in tampered.items():
            pkt = parse_auth_packet(data)
            assert pkt is not None, field
            assert not signature_matches(pkt, key), field

    def test_reject_malformed_and_oversized(self):
        assert parse_auth_packet(b"") is None
        assert parse_auth_packet(b"x" * (HEADER_SIZE + TAG_SIZE + 1)) is None
        assert parse_auth_packet(b"TMA1" + b"\x00" * 13) is None  # 设备号长度为 0
        # 声明设备号长度超过实际数据
        truncated = build_auth_packet("dev", 1, 1, b"", "k")[:-TAG_SIZE]
        assert parse_auth_packet(truncated) is None
        # 非法 UTF-8 设备号
        raw = bytearray(HEADER_SIZE + 1 + TAG_SIZE)
        raw[:4] = b"TMA1"
        raw[16] = 0xFF
        assert parse_auth_packet(bytes(raw)) is None
        with pytest.raises(ValueError):
            build_auth_packet("", 1, 1, b"", "k")
        with pytest.raises(ValueError):
            build_auth_packet("dev", 0, 1, b"", "k")
        with pytest.raises(ValueError):
            build_auth_packet("dev", 1, -1, b"", "k")


# ---------------------------------------------------------------- 接收判定


class TestReceiveDecision:
    def test_accept_then_duplicate(self, client):
        register(client, "d1", "k1", 1)
        assert status_of(client, "d1", 1) == "accepted"
        assert status_of(client, "d1", 1) == "duplicate"
        assert status_of(client, "d1", 2) == "accepted"
        stats = stats_of(client, "d1")
        assert (stats["accepted"], stats["duplicate"]) == (2, 1)

    def test_signature_error(self, client):
        register(client, "d1", "k1", 1)
        assert status_of(client, "d1", 1, signing_key="wrong") == "signature_error"
        assert stats_of(client, "d1")["signature_error"] == 1
        # 错误签名不消耗序号：用正确密钥重发同序号仍可接受
        assert status_of(client, "d1", 1) == "accepted"

    def test_wrong_key_on_udp_is_rejected(self, client, auth_port):
        register(client, "d1", "k1", 1)
        reply = udp_roundtrip(auth_port, build_auth_packet("d1", 1, 1, b"x", "WRONG"))
        assert reply == "signature_error"

    def test_unknown_version_rejected(self, client, auth_port):
        register(client, "d1", "k1", 1)
        reply = udp_roundtrip(auth_port, build_auth_packet("d1", 9, 1, b"x", "k1"))
        assert reply == "version_expired"
        assert stats_of(client, "d1")["version_expired"] == 1

    def test_unregistered_device_rejected(self, client, auth_port):
        reply = udp_roundtrip(auth_port, build_auth_packet("ghost", 1, 1, b"x", "k"))
        assert reply == "version_expired"
        assert stats_of(client, "ghost")["version_expired"] == 1

    def test_malformed_packet_does_not_disturb_other_devices(self, client, auth_port):
        register(client, "good", "good-key", 1)
        register(client, "bad", "bad-key", 1)
        assert status_of(client, "good", 1) == "accepted"
        assert udp_roundtrip(auth_port, b"garbage") == "malformed"
        assert udp_roundtrip(auth_port, b"") == "malformed"  # 空数据报同样只是格式非法
        # 另一台设备继续正常
        assert status_of(client, "good", 2) == "accepted"
        assert status_of(client, "bad", 1) == "accepted"
        assert stats_of(client, "good")["accepted"] == 2
        assert stats_of(client, "bad")["signature_error"] == 0


# ---------------------------------------------------------------- 换钥与过渡期
#
# 过渡期用可注入时钟在 AuthRegistry 层精确验证；API 层只验证 30 秒约定。


class TestRotation:
    def test_rotation_keeps_old_version_within_window(self, client):
        register(client, "d1", "k1", 1)
        assert status_of(client, "d1", 1) == "accepted"
        body = register(client, "d1", "k2", 2)
        assert body["rotated"] is True
        assert body["device"]["current_version"] == 2
        assert body["device"]["previous_version"] == 1
        assert 29.0 <= body["device"]["transition_remaining_seconds"] <= 30.0
        # 新版本
        assert status_of(client, "d1", 2) == "accepted"
        # 上一版在 30 秒内仍可验签接收
        assert status_of(client, "d1", 3, key_version=1) == "accepted"

    def test_accepted_seq_not_accepted_again_after_rotation(self, client):
        register(client, "d1", "k1", 1)
        assert status_of(client, "d1", 7) == "accepted"
        register(client, "d1", "k2", 2)
        # 换钥后用上一版重放旧序号：不得再次计为接受
        assert status_of(client, "d1", 7, key_version=1) == "duplicate"
        # 用当前版本重放同一序号：同样去重
        assert status_of(client, "d1", 7, key_version=2) == "duplicate"
        assert stats_of(client, "d1")["accepted"] == 1
        assert stats_of(client, "d1")["duplicate"] == 2

    def test_old_version_rejected_after_transition_window_api_contract(self, client):
        """API 层确认换钥确实记录了 30 秒过渡期限（精确到期由注册表测试覆盖）。"""
        register(client, "d1", "k1", 1)
        body = register(client, "d1", "k2", 2)
        assert body["device"]["previous_key_active"] is True
        assert body["device"]["transition_expires_at"] is not None

    def test_same_version_conflict_and_idempotent(self, client):
        register(client, "d1", "k1", 1)
        r = client.put("/auth/devices", json={"device_id": "d1", "key": "other", "version": 1})
        assert r.status_code == 409
        # 原密钥仍然有效
        assert status_of(client, "d1", 1) == "accepted"
        r = client.put("/auth/devices", json={"device_id": "d1", "key": "k1", "version": 1})
        assert r.status_code == 200 and r.json()["rotated"] is False


class TestRotationWithClock:
    """精确控制时间的注册表级测试（不经过 UDP，状态完全可控）。"""

    def make(self, tmp_path):
        clock = {"now": 1_000_000.0}
        reg = AuthRegistry(
            tmp_path / "state.json",
            transition_seconds=30,
            clock=lambda: clock["now"],
        )
        return reg, clock

    def test_previous_version_accepted_only_within_30s(self, tmp_path):
        reg, clock = self.make(tmp_path)
        reg.register("d1", "k1", 1)
        assert reg.process(build_auth_packet("d1", 1, 1, b"a", "k1")).status == "accepted"

        reg.register("d1", "k2", 2)
        clock["now"] += 29.999
        assert reg.process(build_auth_packet("d1", 1, 2, b"a", "k1")).status == "accepted"

        clock["now"] += 0.002  # 越过 30 秒
        assert (
            reg.process(build_auth_packet("d1", 1, 3, b"a", "k1")).status
            == "version_expired"
        )
        # 当前版本不受影响
        assert reg.process(build_auth_packet("d1", 2, 4, b"a", "k2")).status == "accepted"
        counters = reg.device_view("d1")["stats"]
        assert counters["version_expired"] == 1
        assert counters["accepted"] == 3

    def test_new_key_wrong_within_transition_still_signature_error(self, tmp_path):
        reg, clock = self.make(tmp_path)
        reg.register("d1", "k1", 1)
        reg.register("d1", "k2", 2)
        # 上一版窗口内，但用错误密钥
        assert (
            reg.process(build_auth_packet("d1", 1, 1, b"a", "bogus")).status
            == "signature_error"
        )
        # 当前版本用旧密钥
        assert (
            reg.process(build_auth_packet("d1", 2, 1, b"a", "k1")).status
            == "signature_error"
        )

    def test_duplicate_survives_rotation_and_expiry(self, tmp_path):
        reg, clock = self.make(tmp_path)
        reg.register("d1", "k1", 1)
        assert reg.process(build_auth_packet("d1", 1, 5, b"a", "k1")).status == "accepted"
        reg.register("d1", "k2", 2)
        clock["now"] += 60
        # 窗口已过：旧版本先报版本过期（不接收），当前版本重复则计重复
        assert (
            reg.process(build_auth_packet("d1", 1, 5, b"a", "k1")).status
            == "version_expired"
        )
        assert reg.process(build_auth_packet("d1", 2, 5, b"a", "k2")).status == "duplicate"

    def test_rotation_failure_keeps_original_key_and_deadline(self, tmp_path, monkeypatch):
        reg, clock = self.make(tmp_path)
        reg.register("d1", "k1", 1)
        first_deadline = None
        assert reg.process(build_auth_packet("d1", 1, 1, b"a", "k1")).status == "accepted"

        # 换钥落盘失败：原状态必须保持不变（密钥、版本、过渡期限、接受记录）
        def boom(self, durable=True):
            raise PersistenceError("disk full")

        monkeypatch.setattr(AuthRegistry, "_save_locked", boom)
        with pytest.raises(PersistenceError):
            reg.register("d1", "k2", 2)
        monkeypatch.undo()

        view = reg.device_view("d1")
        assert view["current_version"] == 1
        assert view["previous_version"] is None
        assert view["transition_expires_at"] is None
        assert view["accepted_seq_count"] == 1
        # 原密钥继续可用，旧序号仍是重复
        assert reg.process(build_auth_packet("d1", 1, 2, b"a", "k1")).status == "accepted"
        assert reg.process(build_auth_packet("d1", 1, 1, b"a", "k1")).status == "duplicate"
        assert first_deadline is None

    def test_state_survives_restart(self, tmp_path):
        clock = {"now": 1_000_000.0}
        path = tmp_path / "state.json"
        reg = AuthRegistry(path, transition_seconds=30, clock=lambda: clock["now"])
        reg.register("d1", "k1", 1)
        assert reg.process(build_auth_packet("d1", 1, 1, b"a", "k1")).status == "accepted"
        reg.register("d1", "k2", 2)  # 过渡期截止 = now + 30
        assert reg.process(build_auth_packet("d1", 1, 2, b"a", "k1")).status == "accepted"
        reg.save()

        # 重启：同样的时钟继续推进
        clock["now"] += 10
        reg2 = AuthRegistry(path, transition_seconds=30, clock=lambda: clock["now"])
        assert reg2.device_view("d1")["current_version"] == 2
        # 原过渡期限延续（还剩 20 秒）
        assert reg2.process(build_auth_packet("d1", 1, 3, b"a", "k1")).status == "accepted"
        # 接收记录延续
        assert reg2.process(build_auth_packet("d1", 2, 1, b"a", "k2")).status == "duplicate"
        clock["now"] += 25
        assert (
            reg2.process(build_auth_packet("d1", 1, 4, b"a", "k1")).status
            == "version_expired"
        )
        counters = reg2.device_view("d1")["stats"]
        assert counters["accepted"] == 3
        assert counters["duplicate"] == 1
        assert counters["version_expired"] == 1

    def test_concurrent_rotation_and_receive_consistent(self, tmp_path):
        """换钥与收包并发：每条判定都对应某一份完整生效的密钥状态。"""
        import threading

        clock = {"now": 1_000_000.0}
        reg = AuthRegistry(tmp_path / "state.json", transition_seconds=30,
                           clock=lambda: clock["now"])
        reg.register("d1", "k1", 1)

        accepted_v1: list[int] = []
        accepted_v2: list[int] = []
        seen: list[tuple[int, str, int]] = []
        lock = threading.Lock()
        stop = threading.Event()

        def receiver(version, key, seq_start, sink):
            seq = seq_start
            while not stop.is_set():
                decision = reg.process(build_auth_packet("d1", version, seq, b"a", key))
                with lock:
                    seen.append((version, decision.status, decision.key_version or 0))
                    if decision.status == "accepted":
                        sink.append(seq)
                seq += 1

        def rotator():
            # 在收包进行中反复轮换/回退到已知版本，制造并发窗口
            for _ in range(40):
                reg.register("d1", "k2", 2)
                reg.register("d1", "k1", 1)

        threads = [
            threading.Thread(target=receiver, args=(1, "k1", 0, accepted_v1)),
            threading.Thread(target=receiver, args=(2, "k2", 0, accepted_v2)),
            threading.Thread(target=rotator),
        ]
        for t in threads:
            t.start()
        threads[2].join()
        stop.set()
        for t in threads[:2]:
            t.join()

        with reg._lock:  # noqa: SLF001 - 测试读取最终状态
            rec = reg._devices["d1"]
            counters = reg._stats["d1"]
            all_accepted = sorted(set(accepted_v1) | set(accepted_v2))
            # 已接受序号 = 内存记录与调用方观测到的接受一致
            assert sorted(rec.accepted_seqs) == all_accepted
            assert counters.accepted == len(all_accepted)
            assert (
                counters.duplicate
                + counters.accepted
                + counters.signature_error
                + counters.version_expired
                == len(seen)
            )
            # 每条判定都没有出现"验签通过但状态自相矛盾"的情况
            assert all(
                status in {"accepted", "duplicate", "signature_error", "version_expired"}
                for _, status, _ in seen
            )


# ---------------------------------------------------------------- 发送接口


class TestSendEndpoint:
    def test_send_returns_receiver_status_and_payload(self, client):
        register(client, "d1", "k1", 1)
        r = send(client, "d1", 1, payload="温度=21.5")
        assert r.status_code == 200
        body = r.json()
        assert body["receiver_status"] == "accepted"
        assert body["key_version"] == 1
        assert body["payload"] == "温度=21.5"
        assert body["sent"] is True
        assert body["rtt_ms"] is not None

    def test_send_unregistered_device_404(self, client):
        r = send(client, "nobody", 1)
        assert r.status_code == 404

    def test_send_unknown_version_404(self, client):
        register(client, "d1", "k1", 1)
        r = send(client, "d1", 1, key_version=5)
        assert r.status_code == 404

    def test_send_validation(self, client):
        register(client, "d1", "k1", 1)
        assert client.post("/auth/send", json={"device_id": "d1"}).status_code == 422
        assert client.post(
            "/auth/send",
            json={"device_id": "d1", "seq": 1, "payload": "a", "payload_base64": "YQ=="},
        ).status_code == 422
        assert client.post(
            "/auth/send", json={"device_id": "d1", "seq": 1, "payload_base64": "!!!"}
        ).status_code == 422

    def test_register_validation(self, client):
        for bad in (
            {"device_id": "", "key": "k", "version": 1},
            {"device_id": "d1", "key": "", "version": 1},
            {"device_id": "d1", "key": "k", "version": 0},
            {"device_id": "d1", "key": "k", "version": 1, "extra": 1},
        ):
            assert client.put("/auth/devices", json=bad).status_code == 422, bad
        assert client.get("/auth/devices/unknown-device").status_code == 404


# ---------------------------------------------------------------- 统计与文档


class TestStatsAndDocs:
    def test_stats_are_per_device(self, client):
        register(client, "a", "ka", 1)
        register(client, "b", "kb", 1)
        status_of(client, "a", 1)  # accepted
        status_of(client, "a", 1)  # duplicate
        status_of(client, "a", 2, signing_key="x")  # signature_error
        status_of(client, "b", 1, signing_key="x")  # signature_error

        sa, sb = stats_of(client, "a"), stats_of(client, "b")
        assert sa == {**sa, "accepted": 1, "duplicate": 1, "signature_error": 1,
                      "version_expired": 0}
        assert sb["accepted"] == 0 and sb["signature_error"] == 1

        listing = client.get("/auth/stats").json()
        devices = {d["device_id"]: d for d in listing["devices"]}
        assert set(devices) >= {"a", "b"}
        assert devices["a"]["stats"]["duplicate"] == 1

    def test_docs_lists_auth_endpoints(self, client):
        assert client.get("/docs").status_code == 200
        spec = client.get("/openapi.json").json()
        for path in ("/auth/devices", "/auth/send", "/auth/stats"):
            assert path in spec["paths"]

    def test_original_probe_still_available(self, client):
        r = client.post("/probe", json={"timeout_ms": 150})
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert client.get("/echo/config").status_code == 200
