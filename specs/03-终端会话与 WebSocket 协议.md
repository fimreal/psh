# 终端会话与 WebSocket 协议

- 状态：已核对（QEST-280）
- 最后核对：QEST-280 工作区变更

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

消息为 JSON 文本帧（`internal/server/handlers.go:262-269`）：

| `type` | 字段 | 处理 |
|--------|------|------|
| `input` | `data`：base64（标准编码） | 解码后写入会话；非密码输入态同时送入审计命令缓冲 |
| `resize` | `cols`、`rows`：整数 | 调整会话终端尺寸 |
| `history_sync` | `history`：字符串数组 | 将当前浏览器本地缓存的命令历史导入**仅本会话**的内存历史（每条连接最多接受一次，且仅在未建立 SSH 阶段生效；服务端逐条过滤敏感命令、控制字符与超长条目，不落盘、不写入审计日志） |
| 其他 | — | 解析成功后被忽略（`switch` 无 `default`） |

补充行为：

1. 帧不是合法 JSON 时，整帧原样写入会话（`internal/server/websocket.go:202-211`）。
2. `input` 的 base64 解码失败只记日志，不写会话（`internal/server/websocket.go:234-238`）。
3. 会话处于 SSH 密码输入态（`IsAwaitingPassword()`）时清空 `commandBuf` 并跳过 `processInput`，避免密码进入审计日志（`internal/server/websocket.go:240-246`、`internal/shell/session.go:139-143`）。
4. `resize` 的 `cols` 或 `rows` 为 0 时分别回落到 `80`、`24`（`internal/server/websocket.go:295-302`）。
5. `resize` 在会话尚未建立 SSH 时更新本地尺寸并重排本地编辑行，不报错（`internal/shell/session.go:925-967`）。
6. `connect` 不是协议消息；SSH 连接从终端通过 `ssh` 命令发起。

### 服务端 → 客户端

消息为 JSON 文本帧（`internal/server/handlers.go:271-279`）：

| `type` | 字段 | 触发 |
|--------|------|------|
| `output` | `data`：base64 | 会话有输出时（`internal/server/websocket.go:356-360`） |
| `connected` | `session_id`、`host` | SSH 连接建立成功时（`internal/server/websocket.go:158-164`） |
| `history_add` | `command`：字符串 | 本地 Shell 提交通过敏感过滤的非空命令时（不含 `history -c`/`--clear`），通知当前浏览器追加到本地 `localStorage`（`internal/server/websocket.go:165-170`） |
| `history_clear` | — | 本地 Shell 执行 `history -c` / `history --clear` 时，通知当前浏览器清空本地 `localStorage` 历史（`internal/server/websocket.go:171-175`） |
| `error` | `message` | **当前无任何发送方**；字段与前端分支都保留 |

`output` 的 `data` 由服务端按 4096 字节缓冲读取后整块 base64 编码（`internal/server/websocket.go:314-338`）。前端必须按 UTF-8 安全方式解码（`static/index.html:349-356`）。

### 连接生命周期

1. 进入消息循环前：注册会话计数、创建**独立单会话纯内存历史**的本地 Shell 会话（`NewSessionWithHistoryMax`）、绑定 SSH 连接回调与 `OnHistoryAdd` / `OnHistoryClear` 回调并打印欢迎语、记录审计 `connection` 事件、启动输出读取与心跳两个 goroutine（`internal/server/websocket.go:151-194`）。
2. 消息循环读取直到出错或对端关闭；非预期关闭错误记日志（`internal/server/websocket.go:190-217`）。
3. 退出循环后：关闭 `done` 通道、扣减会话计数、关闭会话、记录审计 `disconnection` 事件（`internal/server/websocket.go:218-228`）。
4. 连接对象在处理器返回时关闭（`internal/server/websocket.go:116-120`）。
5. 会话内部 `exit` 命令会关闭会话的 `done` 通道，输出读取 goroutine 随之返回，但 WebSocket 连接本身不会由服务端主动关闭（`internal/shell/session.go:388-390`、`internal/server/websocket.go:314-338`）。

### 资源释放

WebSocket 并发限制中间件按 IP 申请槽位，且仅在申请成功时注册一次 `defer`。处理器退出即释放，无论是鉴权失败、会话数超限、升级失败，还是正常关闭。申请失败的请求不会释放别的请求所占的槽位。

## 接口与数据结构

`WSMessage`（客户端 → 服务端，`internal/server/handlers.go:262-269`）：

```json
{ "type": "input",        "data": "<base64>" }
{ "type": "resize",       "cols": 120, "rows": 40 }
{ "type": "history_sync", "history": ["help", "ssh user@host"] }
```

`WSResponse`（服务端 → 客户端，`internal/server/handlers.go:271-279`）：

```json
{ "type": "output",        "data": "<base64>" }
{ "type": "connected",     "session_id": "<uuid>", "host": "<ssh host>" }
{ "type": "history_add",   "command": "ssh user@host" }
{ "type": "history_clear" }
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

- [x] 将槽位释放移至中间件，覆盖所有退出路径
- [x] README 补全 `connected`、Cookie/query token 与 Bearer 两层鉴权说明
- [x] 审计主机名当前为空；不改变前端连接方式
- [x] 记录 `error` 消息与 exit 关闭策略为现状/未实现事项，不扩展协议

## 已知缺口

- 服务端不发送 `error` 消息；该字段与前端分支保留，但不属于现行协议。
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
