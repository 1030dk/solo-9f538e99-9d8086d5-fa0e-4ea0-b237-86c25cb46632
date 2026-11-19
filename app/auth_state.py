"""设备密钥状态与报文接收判定。

核心规则
--------
- 每个设备同一时刻只有 **一个当前密钥版本**；验签通过且序号未被该设备
  接受过，报文才计为 ``accepted``。
- 换钥时原版本降为"上一版"，在过渡期（默认 30 秒，``AUTH_TRANSITION_SECONDS``）
  内仍可用上一版密钥验签接收；过渡期按 **绝对时间点** 判定，重启后沿用。
- 去重以"设备 + 序号"为键，跨密钥版本生效：同一设备已接受过的序号，
  换钥后再次到达计为 ``duplicate``，不会再次计为接受。
- 单次 :meth:`AuthRegistry.process` 从取快照到验签、去重、计数、落盘全程
  串行（锁 + 无 await），换钥与收包并发时各次判定都基于同一份已生效状态。
- 换钥是事务性的：只有新状态成功落盘才生效；落盘失败恢复原记录，
  原密钥与过渡期限保持不变。
- 状态文件（密钥、上一版及过渡截止时间、已接受序号、计数）原子写入，
  重启后原样恢复。
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Optional

from .auth_packets import (
    AUTH_PORT_DEFAULT,
    MAX_DEVICE_ID_BYTES,
    UINT32_MAX,
    AuthPacket,
    parse_auth_packet,
    signature_matches,
)

log = logging.getLogger(__name__)

DecisionStatus = Literal[
    "accepted", "signature_error", "version_expired", "duplicate", "malformed"
]

# UDP 回执状态码（与 auth_server 共用）
REPLY_ACCEPTED = 0
REPLY_SIGNATURE_ERROR = 1
REPLY_VERSION_EXPIRED = 2
REPLY_DUPLICATE = 3
REPLY_MALFORMED = 4
STATUS_TO_CODE = {
    "accepted": REPLY_ACCEPTED,
    "signature_error": REPLY_SIGNATURE_ERROR,
    "version_expired": REPLY_VERSION_EXPIRED,
    "duplicate": REPLY_DUPLICATE,
    "malformed": REPLY_MALFORMED,
}
CODE_TO_STATUS = {v: k for k, v in STATUS_TO_CODE.items()}

SCHEMA_VERSION = 1
MAX_TRACKED_DEVICES = 4096  # 未登记设备的统计条目上限（LRU 淘汰）
DEFAULT_TRANSITION_SECONDS = 30.0


class PersistenceError(RuntimeError):
    """状态落盘失败。换钥失败时调用方必须保持原状态。"""


class KeyVersionConflict(ValueError):
    """同一版本号已登记了不同密钥。"""


def validate_device_id(device_id: str) -> str:
    if not isinstance(device_id, str) or device_id == "":
        raise ValueError("设备号不能为空")
    try:
        encoded = device_id.encode("utf-8")
    except UnicodeEncodeError as exc:  # pragma: no cover - 极少见
        raise ValueError("设备号不是合法 UTF-8 字符串") from exc
    if len(encoded) > MAX_DEVICE_ID_BYTES:
        raise ValueError(f"设备号编码后不能超过 {MAX_DEVICE_ID_BYTES} 字节")
    return device_id


def validate_key(key: str) -> str:
    if not isinstance(key, str) or key == "":
        raise ValueError("密钥必须是非空字符串")
    key.encode("utf-8")
    return key


def validate_version(version: int) -> int:
    if not isinstance(version, int) or isinstance(version, bool):
        raise ValueError("版本必须是整数")
    if not 1 <= version <= UINT32_MAX:
        raise ValueError(f"版本必须是 1..{UINT32_MAX} 的整数")
    return version


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


@dataclass
class Counters:
    accepted: int = 0
    signature_error: int = 0
    version_expired: int = 0
    duplicate: int = 0
    last_seen_at: Optional[float] = None

    def bump(self, status: DecisionStatus, now: float) -> None:
        if status in ("accepted", "signature_error", "version_expired", "duplicate"):
            setattr(self, status, getattr(self, status) + 1)
        self.last_seen_at = now

    def as_dict(self) -> dict[str, Any]:
        """API 视图：时间为 ISO 字符串。"""
        return {
            "accepted": self.accepted,
            "signature_error": self.signature_error,
            "version_expired": self.version_expired,
            "duplicate": self.duplicate,
            "last_seen_at": _iso(self.last_seen_at),
        }

    def to_state(self) -> dict[str, Any]:
        """持久化视图：时间为 epoch 秒（浮点）。"""
        return {
            "accepted": self.accepted,
            "signature_error": self.signature_error,
            "version_expired": self.version_expired,
            "duplicate": self.duplicate,
            "last_seen_at": self.last_seen_at,
        }

    @classmethod
    def from_state(cls, raw: Any) -> "Counters":
        if not isinstance(raw, dict):
            return cls()
        last = raw.get("last_seen_at")
        return cls(
            accepted=int(raw.get("accepted", 0)),
            signature_error=int(raw.get("signature_error", 0)),
            version_expired=int(raw.get("version_expired", 0)),
            duplicate=int(raw.get("duplicate", 0)),
            last_seen_at=float(last) if last is not None else None,
        )


@dataclass(frozen=True)
class Decision:
    status: DecisionStatus
    device_id: Optional[str] = None
    key_version: Optional[int] = None
    seq: Optional[int] = None
    reason: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "device_id": self.device_id,
            "key_version": self.key_version,
            "seq": self.seq,
            "reason": self.reason,
        }


@dataclass
class DeviceRecord:
    device_id: str
    current_version: int
    current_key: str
    previous_version: Optional[int] = None
    previous_key: Optional[str] = None
    transition_expires_at: Optional[float] = None
    registered_at: float = 0.0
    updated_at: float = 0.0
    accepted_seqs: dict[int, str] = field(default_factory=dict)
    last_accepted_seq: Optional[int] = None
    last_accepted_at: Optional[float] = None
    last_decision_at: Optional[float] = None

    # -- 序列化 ---------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "current_version": self.current_version,
            "current_key": self.current_key,
            "previous_version": self.previous_version,
            "previous_key": self.previous_key,
            "transition_expires_at": self.transition_expires_at,
            "registered_at": self.registered_at,
            "updated_at": self.updated_at,
            "accepted_seqs": [[seq, digest] for seq, digest in self.accepted_seqs.items()],
            "last_accepted_seq": self.last_accepted_seq,
            "last_accepted_at": self.last_accepted_at,
            "last_decision_at": self.last_decision_at,
        }

    @classmethod
    def from_dict(cls, device_id: str, raw: dict[str, Any]) -> "DeviceRecord":
        seqs: dict[int, str] = {}
        for item in raw.get("accepted_seqs", []) or []:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                seqs[int(item[0])] = str(item[1])
        return cls(
            device_id=device_id,
            current_version=int(raw["current_version"]),
            current_key=str(raw["current_key"]),
            previous_version=(
                int(raw["previous_version"])
                if raw.get("previous_version") is not None
                else None
            ),
            previous_key=raw.get("previous_key"),
            transition_expires_at=raw.get("transition_expires_at"),
            registered_at=float(raw.get("registered_at", 0.0)),
            updated_at=float(raw.get("updated_at", 0.0)),
            accepted_seqs=seqs,
            last_accepted_seq=raw.get("last_accepted_seq"),
            last_accepted_at=raw.get("last_accepted_at"),
            last_decision_at=raw.get("last_decision_at"),
        )


class AuthRegistry:
    """设备密钥登记、UDP 报文判定与持久化。

    线程安全：``_lock`` 为可重入锁。事件循环内的收包回调与 API 线程共用
    :class:`AuthRegistry`；``process`` / ``register`` 的"取状态 → 验签 →
    去重 → 计数 → 落盘"整段在锁内完成，故并发换钥不会让某条报文看到
    "一半新、一半旧"的密钥状态。
    """

    def __init__(
        self,
        state_path: str | os.PathLike[str],
        transition_seconds: float = DEFAULT_TRANSITION_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if transition_seconds < 0:
            raise ValueError("过渡期不能为负")
        self.path = Path(state_path)
        self.transition_seconds = float(transition_seconds)
        self._clock = clock
        self._devices: dict[str, DeviceRecord] = {}
        self._stats: dict[str, Counters] = {}
        self._malformed = 0
        self._lock = threading.RLock()
        self._load()

    # ------------------------------------------------------------ 持久化
    def _serialize(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "malformed": self._malformed,
            "devices": {d: rec.to_dict() for d, rec in self._devices.items()},
            "stats": {d: c.to_state() for d, c in self._stats.items()},
        }

    def _save_locked(self, durable: bool = True) -> None:
        """原子落盘；失败抛出 PersistenceError（调用方决定回滚）。

        调用方必须持有 ``self._lock``。唯一临时文件名 + ``os.replace``
        保证并发/崩溃时不会出现半截状态文件。

        ``durable=False`` 用于高频收包路径：仍写入完整状态并原子替换，
        进程重启（含被 kill）后记录不丢，只是不等待物理介质刷盘；
        登记/换钥与退出等关键写入使用 ``durable=True``。
        """
        data = json.dumps(self._serialize(), ensure_ascii=False)
        tmp = self.path.with_name(
            f".{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(data)
                fh.flush()
                if durable:
                    os.fsync(fh.fileno())
            try:
                os.chmod(tmp, 0o600)
            except OSError:  # pragma: no cover - 非 POSIX
                pass
            os.replace(tmp, self.path)
            if durable:
                self._fsync_parent_dir()
        except Exception as exc:  # noqa: BLE001 - 统一转成持久化失败
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise PersistenceError(f"状态文件写入失败: {exc}") from exc

    def _fsync_parent_dir(self) -> None:
        """让 rename 本身也持久化（尽力而为，不支持则忽略）。"""
        try:
            fd = os.open(self.path.parent, os.O_RDONLY)
        except OSError:  # pragma: no cover
            return
        try:
            os.fsync(fd)
        except OSError:  # pragma: no cover
            pass
        finally:
            os.close(fd)

    def _persist_or_log(self) -> None:
        """在锁内保存当前内存状态（收包高频路径，非 fsync 级持久化）。"""
        try:
            self._save_locked(durable=False)
        except PersistenceError:
            log.exception("状态落盘失败；内存状态继续生效，将在下次变更/退出时重试")

    def _load(self) -> None:
        self.path = Path(self.path)
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            log.exception("状态文件 %s 无法读取，按空状态启动", self.path)
            return
        if not isinstance(raw, dict) or raw.get("schema") != SCHEMA_VERSION:
            log.warning("状态文件 %s schema 不匹配，按空状态启动", self.path)
            return
        self._malformed = int(raw.get("malformed", 0) or 0)
        for device_id, rec_raw in (raw.get("devices") or {}).items():
            try:
                self._devices[device_id] = DeviceRecord.from_dict(device_id, rec_raw)
            except Exception:  # noqa: BLE001 - 单条损坏不影响其他设备
                log.exception("设备 %s 的状态记录损坏，已跳过", device_id)
        for device_id, stat_raw in (raw.get("stats") or {}).items():
            try:
                self._stats[device_id] = Counters.from_state(stat_raw)
            except Exception:  # noqa: BLE001
                log.exception("设备 %s 的统计记录损坏，已跳过", device_id)

    def save(self) -> None:
        """显式持久化（服务退出时调用）。"""
        with self._lock:
            self._save_locked(durable=True)

    # ------------------------------------------------------------ 查询
    def counters(self, device_id: str) -> Counters:
        with self._lock:
            return self._stats.get(device_id, Counters())

    def malformed_count(self) -> int:
        with self._lock:
            return self._malformed

    def device(self, device_id: str) -> Optional[DeviceRecord]:
        with self._lock:
            return self._devices.get(device_id)

    def device_ids(self) -> list[str]:
        with self._lock:
            return sorted(set(self._devices) | set(self._stats))

    def device_view(self, device_id: str, now: Optional[float] = None) -> dict[str, Any]:
        now = self._clock() if now is None else now
        with self._lock:
            rec = self._devices.get(device_id)
            counters = self._stats.get(device_id, Counters())
            view: dict[str, Any] = {
                "device_id": device_id,
                "registered": rec is not None,
                "stats": counters.as_dict(),
            }
            if rec is None:
                return view
            remaining = 0.0
            if rec.transition_expires_at is not None:
                remaining = max(0.0, rec.transition_expires_at - now)
            view.update(
                {
                    "current_version": rec.current_version,
                    "previous_version": rec.previous_version,
                    "transition_expires_at": _iso(rec.transition_expires_at),
                    "transition_remaining_seconds": round(remaining, 3),
                    "previous_key_active": bool(
                        rec.previous_key is not None
                        and rec.transition_expires_at is not None
                        and now < rec.transition_expires_at
                    ),
                    "registered_at": _iso(rec.registered_at),
                    "updated_at": _iso(rec.updated_at),
                    "accepted_seq_count": len(rec.accepted_seqs),
                    "last_accepted_seq": rec.last_accepted_seq,
                    "last_accepted_at": _iso(rec.last_accepted_at),
                    "last_decision_at": _iso(rec.last_decision_at),
                }
            )
            return view

    def resolve_signing_key(
        self, device_id: str, key_version: Optional[int]
    ) -> tuple[str, int]:
        """为发送端挑选密钥：缺省当前版本；也允许用仍在保存的上一版密钥发送。"""
        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None:
                raise KeyError(f"设备 {device_id!r} 未登记密钥")
            if key_version is None:
                return rec.current_key, rec.current_version
            if key_version == rec.current_version:
                return rec.current_key, rec.current_version
            if key_version == rec.previous_version and rec.previous_key is not None:
                return rec.previous_key, rec.previous_version
            raise KeyError(
                f"设备 {device_id!r} 没有版本 {key_version} 的可用密钥"
                "（仅当前版本与上一版可用）"
            )

    # ------------------------------------------------------------ 登记/换钥
    def register(
        self, device_id: str, key: str, version: int
    ) -> tuple[dict[str, Any], bool]:
        """登记或轮换密钥。

        返回 ``(设备视图, 是否发生了换钥)``。
        - 新设备：直接登记；
        - 同版本同密钥：幂等，不改动状态；
        - 同版本不同密钥：``KeyVersionConflict``（调用方返回 409）；
        - 不同版本：换钥，原版本进入过渡期；落盘失败则回滚并抛出
          ``PersistenceError``，原密钥与过渡期限保持不变。
        """
        device_id = validate_device_id(device_id)
        key = validate_key(key)
        version = validate_version(version)
        now = self._clock()
        with self._lock:
            old = self._devices.get(device_id)
            if old is not None and version == old.current_version:
                if key == old.current_key:
                    return self.device_view(device_id, now), False
                raise KeyVersionConflict(
                    f"设备 {device_id!r} 的版本 {version} 已登记了不同密钥，"
                    "请使用新版本号轮换"
                )
            previous_version = previous_key = None
            transition_expires_at = None
            if old is not None:
                previous_version = old.current_version
                previous_key = old.current_key
                if self.transition_seconds > 0:
                    transition_expires_at = now + self.transition_seconds
            record = DeviceRecord(
                device_id=device_id,
                current_version=version,
                current_key=key,
                previous_version=previous_version,
                previous_key=previous_key,
                transition_expires_at=transition_expires_at,
                registered_at=old.registered_at if old is not None else now,
                updated_at=now,
                accepted_seqs=dict(old.accepted_seqs) if old is not None else {},
                last_accepted_seq=old.last_accepted_seq if old is not None else None,
                last_accepted_at=old.last_accepted_at if old is not None else None,
                last_decision_at=old.last_decision_at if old is not None else None,
            )
            self._devices[device_id] = record
            created_stats = device_id not in self._stats
            self._stats.setdefault(device_id, Counters())
            try:
                self._save_locked()
            except PersistenceError:
                # 事务回滚：原密钥、原过渡期限、原记录全部恢复
                if old is None:
                    self._devices.pop(device_id, None)
                    if created_stats:
                        self._stats.pop(device_id, None)
                else:
                    self._devices[device_id] = old
                raise
            return self.device_view(device_id, now), True

    # ------------------------------------------------------------ 收包判定
    def process(self, data: bytes, now: Optional[float] = None) -> Decision:
        """判定一条 UDP 报文。全程持有锁，取得的状态快照在本次判定内不变。"""
        now = self._clock() if now is None else now
        packet: Optional[AuthPacket] = parse_auth_packet(data)
        with self._lock:
            if packet is None:
                self._malformed += 1
                self._persist_or_log()
                return Decision(
                    "malformed", reason="magic / 长度 / 设备号编码非法，未归属任何设备"
                )

            device_id = packet.device_id
            rec = self._devices.get(device_id)
            stats = self._stats.get(device_id)
            if stats is None:
                stats = self._new_stats_entry(device_id, rec is not None)

            if rec is None:
                status: DecisionStatus = "version_expired"
                reason = f"设备 {device_id!r} 未登记任何密钥，版本 {packet.key_version} 不可接受"
            else:
                key = self._active_key(rec, packet, now)
                if key is None:
                    status = "version_expired"
                    if (
                        rec.previous_version == packet.key_version
                        and rec.transition_expires_at is not None
                        and now >= rec.transition_expires_at
                    ):
                        reason = (
                            f"版本 {packet.key_version} 的过渡期已于 "
                            f"{_iso(rec.transition_expires_at)} 结束，"
                            f"当前版本为 {rec.current_version}"
                        )
                    else:
                        reason = (
                            f"版本 {packet.key_version} 不是当前有效版本"
                            f"（当前 {rec.current_version}"
                            + (
                                f"，过渡期上一版 {rec.previous_version}"
                                if rec.previous_version is not None
                                and rec.previous_key is not None
                                and rec.transition_expires_at is not None
                                and now < rec.transition_expires_at
                                else ""
                            )
                            + "）"
                        )
                elif not signature_matches(packet, key):
                    status = "signature_error"
                    reason = (
                        f"版本 {packet.key_version} 的 HMAC-SHA256 验签失败"
                        "（设备号/序号/负载/版本或密钥不匹配）"
                    )
                elif packet.seq in rec.accepted_seqs:
                    status = "duplicate"
                    reason = (
                        f"设备 {device_id!r} 已接受过序号 {packet.seq}，"
                        "同一序号不重复计为接受"
                    )
                else:
                    status = "accepted"
                    rec.accepted_seqs[packet.seq] = packet.payload_digest
                    rec.last_accepted_seq = packet.seq
                    rec.last_accepted_at = now
                    rec.last_decision_at = now
                    reason = None

            stats.bump(status, now)
            if rec is not None:
                rec.last_decision_at = now
            self._persist_or_log()
            return Decision(
                status,
                device_id=device_id,
                key_version=packet.key_version,
                seq=packet.seq,
                reason=reason,
            )

    def _new_stats_entry(self, device_id: str, registered: bool) -> Counters:
        if not registered and len(self._stats) >= MAX_TRACKED_DEVICES:
            # 只淘汰未登记设备，且不影响其接收判定（仅统计条目丢失）
            for candidate in list(self._stats):
                if candidate not in self._devices:
                    self._stats.pop(candidate, None)
                    break
        counters = Counters()
        self._stats[device_id] = counters
        return counters

    @staticmethod
    def _active_key(
        rec: DeviceRecord, packet: AuthPacket, now: float
    ) -> Optional[str]:
        if packet.key_version == rec.current_version:
            return rec.current_key
        if (
            rec.previous_key is not None
            and packet.key_version == rec.previous_version
            and rec.transition_expires_at is not None
            and now < rec.transition_expires_at
        ):
            return rec.previous_key
        return None
