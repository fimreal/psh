# 终端会话与 WebSocket 协议

- 状态：部分实现
- 最后核对：`d3bf9f8`

## 需求

浏览器通过一条 WebSocket 连接完成终端交互：把用户输入送到后端会话、把会话输出送回浏览器、并在窗口尺寸变化时同步终端大小。

## 目标与范围

**范围内**

- `/ws/terminal` 的连接建立、鉴权、Origin 校验、并发限制
- 客户端 → 服务端、服务端 → 客户端的消息格式
- 保活、超时、消息大小限制
- 连接生命周期与资源释放

**范围外**

- 本地 Shell 的行编辑与命令（见 `04-本地 Shell 与 SSH 连接.md`）
- 审计日志内容（见 `05-审计日志.md`）
- 前端如何产生消息（见 `07-Web 前端界面.md`）

## 行为约定

### 连接建立

1. 端点 `GET /ws/terminal`（`internal/server/server.go:114`）。
2. 非 dev 模式先过鉴权中间件与 WebSocket 并发限制中间件；dev 模式跳过鉴权（`internal/server/server.go:108-114`）。
3. 处理器自身再取一次 Token：先读 `psh_token` Cookie，缺失时读 `?token=` 查询参数；都没有返回 `401`（`internal/server/websocket.go:82-91`）。
4. Token 无效返回 `401`；会话数超限返回 `429`（`internal/server/websocket.go:93-107`）。
5. 升级参数：读写缓冲各 1024 字节，开启 `permessage-deflate` 压缩（`internal/server/websocket.go:29-42`）。
6. Origin 校验：请求无 `Origin` 头视为同源放行；否则要求 `Origin` 在允许列表中，或允许列表含 `*`（`internal/server/websocket.go:33-41`）。允许列表来自 `--allowed-origins`，为空时按 `*` 处理（`internal/server/server.go:81-89`）。
7. 升级成功后生成 UUID 作为 `session_id`；`host` 取自 `?host=` 查询参数，仅用于日志与审计（`internal/server/websocket.go:130-132`）。
8. 升级失败时由 `gorilla/websocket` 写出 HTTP 错误响应，处理器只记日志，不返回 JSON 错误体（`internal/server/websocket.go:111-115`）。

### 超时与限制

| 项 | 值 | 位置 |
|----|----|------|
| 单条消息上限 | 64KB | `internal/server/websocket.go:55,124` |
| 读超时（等待 pong） | 60 秒 | `internal/server/websocket.go:49,123` |
| 心跳间隔（服务端 ping） | 30 秒 | `internal/server/websocket.go:52,356-375` |
| 写超时 | 10 秒 | `internal/server/websocket.go:46,349,366` |

收到 pong 时重置读超时（`internal/server/websocket.go:125-128`）。ping 发送失败即退出心跳 goroutine（`internal/server/websocket.go:369-372`）。

### 客户端 → 服务端

消息为 JSON 文本帧（`internal/server/handlers.go:271-276`）：

| `type` | 字段 | 处理 |
|--------|------|------|
| `input` | `data`：base64（标准编码） | 解码后写入会话；非密码输入态同时送入审计命令缓冲 |
| `resize` | `cols`、`rows`：整数 | 调整会话终端尺寸 |
| 其他 | — | 解析成功后被忽略（`switch` 无 `default`） |

补充行为：

1. 帧不是合法 JSON 时，整帧原样写入会话（`internal/server/websocket.go:202-211`）。
2. `input` 的 base64 解码失败只记日志，不写会话（`internal/server/websocket.go:234-238`）。
3. 会话处于 SSH 密码输入态（`IsAwaitingPassword()`）时清空 `commandBuf` 并跳过 `processInput`，避免密码进入审计日志（`internal/server/websocket.go:240-246`、`internal/shell/session.go:139-143`）。
4. `resize` 的 `cols` 或 `rows` 为 0 时分别回落到 `80`、`24`（`internal/server/websocket.go:295-302`）。
5. `resize` 在会话尚未建立 SSH 时更新本地尺寸并重排本地编辑行，不报错（`internal/shell/session.go:925-967`）。
6. 客户端发送的 `{"type":"connect",...}`（`static/app.js:318-324`）服务端不识别，直接忽略；实际页面不发送该消息。

### 服务端 → 客户端

消息为 JSON 文本帧（`internal/server/handlers.go:279-285`）：

| `type` | 字段 | 触发 |
|--------|------|------|
| `output` | `data`：base64 | 会话有输出时（`internal/server/websocket.go:331-336`） |
| `connected` | `session_id`、`host` | SSH 连接建立成功时（`internal/server/websocket.go:167-173`） |
| `error` | `message` | **当前无任何发送方**；字段与前端分支都保留 |

`output` 的 `data` 由服务端按 4096 字节缓冲读取后整块 base64 编码（`internal/server/websocket.go:314-338`）。前端必须按 UTF-8 安全方式解码（`static/index.html:349-356`）。

### 连接生命周期

1. 进入消息循环前：注册会话计数、创建带共享 `HistoryStore` 的本地 Shell 会话并打印欢迎语、设置 SSH 连接回调、记录审计 `connection` 事件、启动输出读取与心跳两个 goroutine（`internal/server/websocket.go:150-188`）。
2. 消息循环读取直到出错或对端关闭；非预期关闭错误记日志（`internal/server/websocket.go:190-217`）。
3. 退出循环后：关闭 `done` 通道、扣减会话计数、关闭会话、记录审计 `disconnection` 事件（`internal/server/websocket.go:218-228`）。
4. 连接对象在处理器返回时关闭（`internal/server/websocket.go:116-120`）。
5. 会话内部 `exit` 命令会关闭会话的 `done` 通道，输出读取 goroutine 随之返回，但 WebSocket 连接本身不会由服务端主动关闭（`internal/shell/session.go:388-390`、`internal/server/websocket.go:314-338`）。

### 资源释放

1. WebSocket 并发槽位在消息循环的 `defer` 中释放（`internal/server/websocket.go:155-159`）。
2. 鉴权失败、会话数超限、升级失败这三条路径都在进入消息循环之前返回，**槽位不会释放**（`internal/server/websocket.go:88-115`）。持续失败的客户端会逐步占满该 IP 的并发额度。

## 接口与数据结构

`WSMessage`（客户端 → 服务端，`internal/server/handlers.go:271-276`）：

```json
{ "type": "input",  "data": "<base64>" }
{ "type": "resize", "cols": 120, "rows": 40 }
```

`WSResponse`（服务端 → 客户端，`internal/server/handlers.go:279-285`）：

```json
{ "type": "output",    "data": "<base64>" }
{ "type": "connected", "session_id": "<uuid>", "host": "<ssh host>" }
```

查询参数：`token`（鉴权回退）、`host`（仅用于日志与审计）。

## 验收标准

- [x] 无 Cookie 且无 `?token=` 时连接返回 `401`
- [x] 非 JSON 帧被原样写入会话
- [x] `resize` 传 `cols=0` 时按 80 列处理
- [x] 30 秒无交互时服务端仍发 ping，连接保持
- [x] 超过 64KB 的单条消息导致连接被关闭
- [x] SSH 连接成功后客户端收到 `connected` 消息

## 任务清单

- [ ] 修掉「鉴权失败/升级失败不释放 WebSocket 槽位」的泄漏（`internal/server/websocket.go:88-115`）
- [ ] 决定 `error` 消息类型：补发送方，或从 `WSResponse` 与前端分支中删除
- [ ] README 的 WebSocket 协议章节补 `connected` 消息与 `?token=` 鉴权方式
- [ ] 让前端在建立连接时带上 `?host=`，使审计日志能记录主机名
- [ ] 明确会话 `exit` 后 WebSocket 的关闭策略（服务端主动关闭，或前端收到信号后关闭）

## 已知缺口

- 服务端不发送 `error` 消息，README 描述的该消息类型与实现不符。
- 审计用的 `host` 依赖前端传 `?host=`，当前页面不传，审计日志里主机名为空。
- 消息循环退出后的清理是串行的；`session.Close()` 之后输出 goroutine 已返回，不存在并发写冲突，但 `pingLoop` 与 `sendMessage` 共享 `mu`，写超时到期后连接可能处于半开状态。
- 输出按 4096 字节分块，不保证按 UTF-8 字符边界切分，前端需能处理跨块字符（当前前端用 `decodeURIComponent(escape(atob(...)))`，跨块多字节字符会抛异常并退化为整帧原样写出，见 `static/index.html:756-770`）。

## 源码与文档位置

- `internal/server/websocket.go:21-375` — 升级、鉴权、消息循环、输出、心跳
- `internal/server/handlers.go:271-296` — 消息结构与 base64 编解码
- `internal/server/middleware_ratelimit.go:100-176` — WebSocket 并发限制
- `internal/server/server.go:81-114` — Origin 配置与路由注册
- `internal/shell/session.go:890-984` — 会话读取、尺寸调整、关闭
- `static/index.html:745-780` — 前端连接与消息处理
- `README.md:308-345` — WebSocket 协议文档（与实现部分不一致）
