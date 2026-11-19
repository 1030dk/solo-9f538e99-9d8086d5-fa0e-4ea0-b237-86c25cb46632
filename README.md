# 遥测网关 UDP 最大负载探测 + 接收端设备报文认证

小包能到回显端、大包却超时？本服务为值班员确认遥测网关**可用的最大 UDP 负载**：
FastAPI + asyncio 实现的探测 API 与本地回显端，默认探测范围 **576～1400 字节**，
二分搜索收敛，当次返回最大确认长度、各次探测结果及无法判定原因。

同一服务还内置**遥测接收端的设备报文认证**（HMAC-SHA256）：在 `/docs` 登记或轮换
设备密钥及版本，填入设备号/序号/负载即可向本地接收端实际发送 UDP 报文，并按设备
查看接受、签名错误、版本过期与重复计数。探测接口保持原有行为不变。

## 快速开始

### Docker Compose（推荐）

```bash
docker compose up --build
# 打开 http://localhost:8000/docs
```

### 本地运行

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### 运行测试

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

## 值班流程（/docs 内即可操作）

1. **设置回显端行为**：`PUT /echo/config`
   - `{"mode": "normal", "drop_threshold": 1000}` — UDP 负载超过 1000 字节即丢弃；
   - `{"mode": "disconnect", "drop_threshold": null}` — 断联，丢弃一切报文；
   - 入参校验失败返回 422，**原配置保持不变**。
2. **发起探测**：`POST /probe`（Body 可全部缺省）

   ```json
   {"min_size": 576, "max_size": 1400, "timeout_ms": 500, "small_size": 64}
   ```
3. **读取结论**：

   | `status` | 含义 | `max_confirmed_size` |
   |---|---|---|
   | `ok` | 已确认最大可用负载 | 确认值（等于 `max_size` 时 `reached_range_max=true`，实际上限可能更高） |
   | `below_range` | 链路正常，但范围下限都确认不了 | `null` |
   | `undetermined` | 大包失败后小包复核也失败，**链路不确定** | 此前已确认的下界（无则 `null`），**绝不把故障当作尺寸上限** |
   | `invalidated` | 探测期间回显端配置被修改，**本次结论作废** | `null` |

   `attempts[]` 列出每次探测（`probe`）与小包复核（`link-verify`）的尺寸、结果与 RTT。
4. 历史结论：`GET /probes`、`GET /probe/{probe_id}`（内存保留最近 200 条）。

## 判定规则与需求对应

- **禁止 IP 分片**：探测与回显 socket 均设置 `IP_MTU_DISCOVER/IP_PMTUDISC_DO`（DF=1），
  结果中 `df_enabled` 如实上报；超过路径 MTU 时发送直接失败（EMSGSIZE），按发送失败处理。
- **报文带本次探测编号**：每次运行生成 UUID，连同序号写入 28 字节报文头
  （`magic | UUID | seq | size | 填充`）；只有 magic/编号/序号/长度**全部对应**的回包才算成功。
- **大包失败小包复核**：大包超时或发送失败 → 立即用 `small_size`（默认 64B）复核链路；
  小包通 = 确为尺寸受限，继续二分；小包也不通 = `undetermined`，故障不记为尺寸上限。
- **配置改变结论作废**：回显端配置带单调递增的 `epoch`，探测开始/每步/结束比对，
  不一致即 `invalidated`。
- **并发与迟到回包隔离**：每次探测运行使用独立临时端口 socket 并 connect 到回显端，
  其他运行的回包在内核层就被过滤；迟到的本次回包按序号拒收并计入 `stray_replies`。
- **配置失败保留原状态**：配置先经 Pydantic 校验，通过才原子替换并递增 epoch。

## 设备报文认证（/docs 内「设备报文认证」分组）

接收端监听独立的 UDP 端口（默认 `9998`），与探测回显端互不影响。

### 报文格式

```
| magic  | key_version | seq      | len    | device_id | payload | HMAC-SHA256 |
| "TMA1" | uint32      | uint64   | uint8  | UTF-8     | 任意    | 32 字节     |
```

签名覆盖 **tag 之前的全部字节**，因此设备号、序号、负载和密钥版本都被绑定：
任一字段被篡改、或密钥不符，验签都会失败。

### 值班流程

1. **登记 / 轮换密钥**：`PUT /auth/devices`

   ```json
   {"device_id": "dev-001", "key": "s3cret", "version": 2}
   ```

   新设备直接登记；同版本同密钥为幂等；同版本不同密钥返回 **409**（请用新版本号）。
   换钥成功后，原版本作为"上一版"保留，**30 秒**内仍可用上一版密钥验签接收
   （`AUTH_TRANSITION_SECONDS` 可调）。已接受的序号跨版本去重：换钥后同一序号
   再次到达计为 `duplicate`，不会再次计为接受。
2. **发送报文**：`POST /auth/send`

   ```json
   {"device_id": "dev-001", "seq": 1001, "payload": "温度=21.5"}
   ```

   - 缺省当前版本密钥签名；`key_version` 可指定仍在保存的上一版；
   - `payload`（文本）与 `payload_base64`（二进制）二选一；
   - `target_host/target_port` 可覆盖目标，缺省发往本地接收端；
   - 返回 `receiver_status`（接收端实际判定）与 RTT。
3. **按设备查看计数**：`GET /auth/stats`、`GET /auth/stats/{device_id}`，
   或在 `/auth/devices` 一并查看密钥状态与 `accepted / signature_error /
   version_expired / duplicate` 计数。

### 接收判定

| `receiver_status` | 含义 |
|---|---|
| `accepted` | 当前版本验签通过（或过渡期内上一版验签通过），且该序号此前未被接受 |
| `signature_error` | 版本正确但 HMAC 校验失败（设备号/序号/负载/密钥任一不符） |
| `version_expired` | 版本不是当前有效版本：过期的上一版、未知版本或未登记设备 |
| `duplicate` | 该设备此前已接受过同一序号（跨密钥版本） |
| `malformed` | magic / 长度 / 设备号编码非法，不归属任何设备 |

- **并发一致**：每次判定的取状态、验签、去重、计数在同一把锁内完成，换钥无法
  插入到半途；换钥与收包并发时，结果必然对应某一份完整生效的密钥状态。
- **换钥失败保留原状态**：新状态落盘成功才生效；失败则回滚，原密钥、原过渡期限、
  原接收记录一律不变，接口返回 500 并说明"换钥未生效"。
- **重启延续**：密钥、上一版及过渡截止时间（绝对时间点）、已接受序号、计数都写入
  `AUTH_STATE_PATH`（默认 `/data/auth_state.json`，docker compose 用命名卷持久化），
  重启后仍按原密钥状态、原过渡期限和接收记录判定。
- **隔离**：格式非法或验签失败的报文只影响其所属设备（无法归属时仅计入全局
  `malformed`），不会影响其他设备，也不会中断接收端。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `ECHO_HOST` | `0.0.0.0` | 回显端监听地址 |
| `ECHO_PORT` | `9999` | 回显端 UDP 端口 |
| `PROBE_TARGET_HOST` | `127.0.0.1` | 探测默认目标（`POST /probe` 可用 `target_host/target_port` 覆盖，指向真实网关） |
| `AUTH_HOST` / `AUTH_PORT` | `0.0.0.0` / `9998` | 设备认证接收端监听地址与 UDP 端口 |
| `AUTH_SEND_TARGET_HOST` / `AUTH_SEND_TARGET_PORT` | `127.0.0.1` / `AUTH_PORT` | `POST /auth/send` 默认目标 |
| `AUTH_TRANSITION_SECONDS` | `30` | 换钥后上一版仍可验签接收的过渡秒数 |
| `AUTH_STATE_PATH` | `/data/auth_state.json` | 密钥/过渡期限/接收记录持久化文件 |

## 项目结构

```
app/
  main.py        # FastAPI 路由与生命周期（探测 + 认证接收端）
  echo_server.py # 本地回显端（阈值丢弃/断联，epoch）
  prober.py      # 二分探测引擎（DF、探测编号、小包复核、作废判定）
  packets.py     # 探测报文编解码
  netutil.py     # DF 位设置
  auth_packets.py# 设备认证报文编解码与 HMAC-SHA256 验签
  auth_state.py  # 密钥/版本/过渡期限/去重/计数 + 原子持久化
  auth_server.py # 认证 UDP 接收端协议
  auth_client.py # /auth/send 的实际 UDP 发送
  auth_api.py    # /auth/* 路由与模型
tests/test_api.py   # 探测与回显端
tests/test_auth.py  # 报文格式、验签、换钥过渡、重启、并发、统计
Dockerfile / docker-compose.yml
```
