# 本地 Shell 与 SSH 连接

- 状态：已核对（QEST-280）
- 最后核对：QEST-280 工作区变更
- 说明：本 spec 记录当前已实现行为；QEST-280 已移除服务端历史持久化与跨会话共享，改为单会话内存隔离 + 浏览器本地 `localStorage` 缓存。

## 需求

用户打开终端后先进入 psh 自己的本地 Shell，在其中输入 `ssh` 命令连接目标主机；连接成功后终端直通远端 Shell。未登录（未建立 SSH）阶段的输入、历史与快捷键体验由 psh 自己实现。

## 目标与范围

**范围内**

- 本地 Shell 的欢迎语、提示符、命令集
- 未登录阶段的行编辑、命令历史、本地缓存与快捷键
- `ssh` 参数解析、目标解析、密钥与密码认证
- SSH 黑名单、主机密钥校验、PTY 与窗口尺寸
- 密码输入阶段的行为

**范围外**

- WebSocket 传输与消息格式（见 `03-终端会话与 WebSocket 协议.md`）
- 审计日志记录（见 `05-审计日志.md`）

## 行为约定

### 会话建立

1. 每个 WebSocket 连接创建一个 `shell.Session`，默认 `cols=80`、`rows=24`（`internal/shell/session.go:97-118`）。
2. 构造时读取 `$HOME/.ssh/config`，解析结果存入 `hosts` 映射（`internal/shell/session.go:116,238-307`）。
3. 每个会话独占一个空的纯内存 `HistoryStore`（上限 `--history-max` / `PSH_HISTORY_MAX`，默认 500），**不从服务端磁盘加载、不与其他会话共享**；浏览器连接建立后通过 `history_sync` 经 `Session.LoadHistory` 仅向本会话导入该浏览器自己的本地缓存（`internal/shell/session.go:103-146`）。
4. `Start()` 打印欢迎语、命令与快捷键帮助文本与提示符（`internal/shell/session.go:190-212`）：
   - `psh - WebSSH Shell`
   - 可用命令列表与快捷键列表
   - 提示符 `$ `（无用户名、无路径，`internal/shell/editor.go:12-15`）

### 本地命令集

| 输入 | 行为 | 位置 |
|------|------|------|
| `help` / `?` | 打印帮助；若 `~/.ssh/config` 有主机则列出 `name user@hostname:port`；打印示例；回到提示符 | `internal/shell/session.go:393-394,455-483` |
| `exit` / `quit` / `logout` | 打印 `Goodbye!` 并关闭会话 | `internal/shell/session.go:395-397` |
| `history` | 按 `  序号  命令` 逐条列出当前会话内存中的历史；无历史打印 `(no history)` | `internal/shell/session.go:421-460` |
| `history -c` / `history --clear` | 清空当前会话内存历史并通过 `OnHistoryClear` 通知前端清除本浏览器 `localStorage` 缓存，打印 `History cleared.` | `internal/shell/session.go:445-458` |
| `ssh …` | 解析参数并发起连接 | `internal/shell/session.go:400-414` |
| `clear` | 发送 `\x1b[2J\x1b[H` 清屏并回到提示符 | `internal/shell/session.go:415-417` |
| 空行 | 只打印提示符 | `internal/shell/editor.go:1141-1146` |
| 其他 | 打印 `Unknown command: <首词>` 与 `Type 'help' for available commands`，回到提示符 | `internal/shell/session.go:418-421` |

命令用 `strings.Fields` 按空白切分，第一个词决定分支；`history` 和 `ssh` 使用剩余参数，其余内置命令忽略参数（`internal/shell/session.go:385-422`）。

### 行编辑（未登录阶段）

输入处理在 `Session.Write`（`internal/shell/session.go:284-374`），先经流式解析器 `inputParser.Feed` 转成 `inputEvent`，再由 `handleNormalEvent` 分发（`internal/shell/editor.go:81-179,1167-1225`）。

解析器行为（`internal/shell/editor.go:81-179,207-327`）：

1. 支持跨帧到达的 UTF-8 字节与不完整转义序列（`pending` 缓冲，最长 64 字节）；非法字节丢弃。
2. `CRLF` 合并为一次回车；CSI/SS3 序列识别方向键、`Home`/`End`、`Delete`、`Alt+方向键` 与括号粘贴（`CSI 200~`/`201~`）；其余 OSC/未知转义序列丢弃。
3. 括号粘贴期间只保留可打印字符与换行，忽略控制字符（`Tab` 转空格）。

快捷键映射（`internal/shell/editor.go:331-377,1167-1225`）：

| 按键 | 行为 |
|------|------|
| `Up` / `Down`、`Ctrl+P` / `Ctrl+N` | 命令历史前后导航（`navigateHistory`，`internal/shell/editor.go:766-811`） |
| `Left` / `Right`、`Ctrl+B` / `Ctrl+F` | 按 rune 移动光标 |
| `Alt+B` / `Alt+F` | 按词移动光标 |
| `Home` / `End`、`Ctrl+A` / `Ctrl+E` | 移到行首 / 行尾 |
| `Backspace` / `Ctrl+H`、`Delete` | 删除光标前 / 后一个 rune |
| `Ctrl+W` | 删除光标前一个词并放入 kill 缓冲 |
| `Alt+Backspace` / `Alt+D` | 删除前一个 / 后一个字母数字词 |
| `Ctrl+U` / `Ctrl+K` | 删除到行首 / 行尾并放入 kill 缓冲 |
| `Ctrl+Y` | yank：粘贴最近一次 kill 内容 |
| `Ctrl+T` | 交换光标前两个字符 |
| `Ctrl+_` | 撤销最近一次编辑（最多 50 步，`internal/shell/editor.go:13-15,498-524`） |
| `Ctrl+R` / `Ctrl+S` | 反向 / 正向增量历史搜索；`Ctrl+G` 取消，`Ctrl+C` 取消，编辑键或 `Enter` 接受（`internal/shell/editor.go:813-991`） |
| `Tab` | 补全内置命令或 `ssh` 主机（`~/.ssh/config` 名称与历史里的 ssh 目标）；重复 Tab 列出候选（`internal/shell/editor.go:993-1103`） |
| `Ctrl+L` | 清屏并保留当前行重绘 |
| `Ctrl+C` | 输出 `^C`、清空当前行与撤销栈、复位历史索引（`internal/shell/editor.go:1105-1123`） |
| `Ctrl+D` | 当前行为空时打印 `Goodbye!` 并关闭会话；否则删除光标后字符 |

重绘按 Unicode 显示宽度（含 CJK 双宽字符）与终端列数计算光标位置并处理折行，避免多字节字符残留（`internal/shell/editor.go:379-496`）。`Resize` 在列数变化时按新宽度重排本地编辑行（`internal/shell/session.go:925-967`）。

### 命令历史与客户端隔离缓存

1. **服务端严格单会话内存隔离**：每个 WebSocket 连接通过 `NewSessionWithHistoryMax` 独占一份纯内存 `HistoryStore`；服务端不持久化任何历史文件，不在会话之间共享历史，连接关闭后该会话内存历史即释放（`internal/shell/history.go:1-125`、`internal/shell/session.go:103-118`、`internal/server/websocket.go:156-176`）。
2. **客户端浏览器本地缓存**：持久化完全由浏览器自己的 `localStorage`（键 `psh_cmd_history`）承担。建连时前端通过 `history_sync` 发送本浏览器缓存（总载荷上限 32KB，仅接受一次且仅在未连接 SSH 前有效）；本地 Shell 提交非敏感命令时，服务端通过 `history_add` 通知当前浏览器写入 `localStorage`；执行 `history -c` / `history --clear` 时通过 `history_clear` 通知当前浏览器删除 `localStorage`（`internal/server/websocket.go:165-175,232-240`、`static/index.html:358-451,846-865`）。
3. **跨浏览器与重启隔离**：换浏览器、开无痕窗口或服务端重启后，新会话没有其他浏览器的历史；同一浏览器刷新后通过自己的 `localStorage` 保留本地缓存。
4. 最大条数由 `--history-max` / `PSH_HISTORY_MAX`（默认 500）限制单会话内存上限，前端 `localStorage` 同步上限 500 条；超出时丢弃最旧条目，去重时将相同命令移到末尾（`internal/shell/history.go:111-126`）。
5. 提交命令时先过滤并写入当前会话 `HistoryStore`、触发 `OnHistoryAdd`（`history -c`/`--clear` 不触发 `OnHistoryAdd`），再更新 `cmdHistory` 与 `historyIdx`（`internal/shell/editor.go:1120-1159`）。
6. 敏感与非法命令过滤：`shell.IsSensitiveCommand` 复用 `audit.IsSensitiveCommand`（`internal/audit/sensitive.go`），在提交、`history_sync` 导入与审计日志记录三侧保持一致，过滤前导空白（HISTCONTROL `ignorespace` 约定）、空行、NUL、换行/ANSI/OSC 等 C0/C1 控制字符、超长命令（>4096 字节）、PEM 私钥头、`Authorization:`/`Bearer `、URL 内嵌凭据、`sshpass`，以及含 `password`/`token`/`secret`/`api_key`/`private_key` 等关键字的参数与赋值（`internal/shell/history.go`、`internal/audit/sensitive.go`）。
7. `navigateHistory` 在离开底部槽位时保存当前草稿 `savedLine`，索引等于 `len(cmdHistory)` 时恢复；切换用 `redraw()` 原子重绘（`internal/shell/editor.go:756-801`）。

### SSH 参数解析

`parseSSHArgs`（`internal/shell/session.go:484-504`）支持：

- `ssh host`
- `ssh user@host`
- `ssh host:port`
- `ssh user@host:port`
- `ssh -p port host`
- `ssh -pport host`

`-p` 的端口解析失败时回落为 0（表示未指定）。不以 `-` 开头的最后一个参数作为目标。缺少目标时打印用法并回到提示符（`internal/shell/session.go:400-410`）。

### 目标解析

1. 目标命中 `~/.ssh/config` 中的 `Host` 名：使用配置里的 `User`、`Hostname`、`Port`、`IdentityFile`；显式 `-p` 覆盖配置端口（`internal/shell/session.go:519-534`）。
2. 否则按 `user@host[:port]` 解析；未给用户时默认 `root`；未给端口时默认 `22`；显式 `-p` 覆盖（`internal/shell/session.go:535-558`）。
3. `~/.ssh/config` 只识别 `Host`、`HostName`、`User`、`Port`、`IdentityFile` 五个关键字，关键字大小写不敏感；不支持 `Match`、`Include`、通配 `Host` 模式、多值列表（`internal/shell/session.go:240-278`）。
4. 解析到的主机按 `Host` 行的第一个词作为键存入映射，同名后者覆盖前者（`internal/shell/session.go:244-250,278-280`）。

### 黑名单

1. 连接前检查目标是否命中黑名单（`internal/shell/session.go:566-571`）。
2. 目标是 IP 时直接判断；是主机名时用 `net.LookupIP` 解析，**只取第一个 IP** 判断（`internal/shell/session.go:170-188`）。
3. 命中时打印 `Error: SSH to this address is not allowed (blacklisted)` 并回到提示符。
4. 黑名单在会话创建时解析为 `*net.IPNet`，非法 CIDR 只记警告并跳过（`internal/shell/session.go:152-168`）。

### 认证

1. 密钥候选顺序：配置里的 `IdentityFile`（若有），然后 `$HOME/.ssh/id_ed25519`、`id_rsa`、`id_ecdsa`（`internal/shell/session.go:573-581`）。
2. 逐个读文件并 `ssh.ParsePrivateKey`；解析失败（含带口令的私钥）跳过该文件（`internal/shell/session.go:583-590`）。
3. 有可用密钥时先尝试公钥认证（`internal/shell/session.go:599-603`）；无可用密钥时直接进入密码输入（`internal/shell/session.go:605`）。
4. 公钥认证失败且错误信息含 `unable to authenticate` 时，回退到密码输入（`internal/shell/session.go:671-675,693-697`）。
5. 密码认证只尝试一次，失败后直接报错回到提示符，不再回退（`internal/shell/session.go:617-631,633-755`）。

### 密码输入阶段

1. 打印 `Password: `，进入 `awaitingPassword` 状态（`internal/shell/session.go:608-615`）。
2. 该状态下输入不回显；`Enter` 提交密码并输出 `\r\n`，`Ctrl+C`/`Ctrl+D` 取消并回到提示符，`Backspace` 删除一个 rune，`Ctrl+U` 清空密码缓冲（`internal/shell/session.go:318-354`）。
3. 提交时清空 `savedLine` 防止密码进入历史恢复路径，并在 goroutine 中发起连接（`internal/shell/session.go:322-331`）。
4. WebSocket 层在 `IsAwaitingPassword()` 为真时清空 `commandBuf`、跳过审计命令采集（`internal/server/websocket.go:240-246`）。

### 连接建立

1. TCP 拨号使用 `net.Dialer.DialContext`；拨号和 SSH 握手共用 10 秒超时，握手期间上下文取消会关闭 TCP 连接（`internal/shell/session.go:633-641,662-686`）。
2. 连接中收到 `Ctrl+C`（`0x03`）时取消连接，打印 `Connection cancelled.` 并回到提示符（`internal/shell/session.go:304-315,560-564,664-670,687-692`）。
3. 握手失败打印 `SSH handshake failed: <err>`；会话创建失败打印 `Session error: <err>`；PTY 请求失败打印 `PTY request failed: <err>`；启动 Shell 失败打印 `Shell start failed: <err>`；每种失败都回到提示符（`internal/shell/session.go:698-737`）。
4. PTY 请求：`xterm-256color`，参数顺序为 `(rows, cols)`，终端模式为空（`internal/shell/session.go:718-730`）。
5. 成功后打印 `Connected!`，触发 `OnSSHConnect` 回调（前端据此收到 `connected` 消息），启动输出读取 goroutine（`internal/shell/session.go:744-755`）。
6. 建立 SSH 后，用户输入整段透传到远端 stdin，本地行编辑不再介入（`internal/shell/session.go:294-302`）。

### 主机密钥校验

1. 定位并读取 `$HOME/.ssh/known_hosts`（`internal/shell/session.go:802-804,823-831`）。
2. `--show-host-key` 为真时先打印 `Host key: <type> <SHA256 指纹>`（`internal/shell/session.go:806-811`）。
3. 文件不存在、读不到、或未找到该主机条目时：
   - `--strict-host-key=true`：报错并拒绝连接；
   - 否则自动接受并追加到 `known_hosts`（`internal/shell/session.go:813-831,856-866`）。
4. 条目存在且公钥一致：放行（`internal/shell/session.go:833-848`）。
5. 条目存在但公钥不一致：打印红色 `WARNING: HOST KEY MISMATCH!` 与 MITM 提示，拒绝连接（`internal/shell/session.go:849-855`）。
6. 追加格式为 `<hostname> <keytype> <base64>`，文件权限 `0600`，目录 `0700`（`internal/shell/session.go:869-888`）。按回调传入的 `hostname` 原样写入，不做哈希或端口规范化。此处回调地址为 `host:port`（`internal/shell/session.go:653-655,659-660,685`）。

### 远端会话与断开

1. 输出读取 goroutine 循环读取远端 stdout 并推入输出通道（`internal/shell/session.go:757-782`）。
2. 读取出错时断开 SSH，打印 `SSH session closed.` 并回到本地提示符（`internal/shell/session.go:774-780`）。
3. 远端 stderr 未接入管道，因此远端错误输出不会出现在终端（`internal/shell/session.go:714-715`）。
4. `Resize` 更新本地 `cols`/`rows`；已建立 SSH 时调用 `WindowChange(rows, cols)`（`internal/shell/session.go:925-967`）。
5. `Close()` 通过 `sync.Once` 幂等关闭 `done` 通道、取消进行中的连接并断开 SSH（`internal/shell/session.go:132-137,969-980`）。

## 接口与数据结构

`HostConfig`（`internal/shell/session.go:23-29`）：

| 字段 | 类型 | 来源 |
|------|------|------|
| `Name` | `string` | `Host` 行第一个词 |
| `Hostname` | `string` | `HostName`，缺省等于 `Name` |
| `User` | `string` | `User` |
| `Port` | `int` | `Port`，缺省 22 |
| `IdentityFile` | `string` | `IdentityFile`，支持 `~` 展开 |

`HistoryStore`（`internal/shell/history.go:14-126`）：纯内存、单会话专用，无磁盘 I/O；提供 `NewHistoryStore(maxSize int) *HistoryStore`、`MaxSize() int`、`Snapshot() []string`、`Len() int`、`Add(rawCmd string) (string, bool)`、`Prepend(entries []string) int`、`Clear()`；以及 `IsSensitiveCommand(raw string) bool`。

`Session` 对外方法（`internal/shell/session.go:31-146,215-218,915-1009`）：

| 方法 | 说明 |
|------|------|
| `NewSession(blacklist []string, strictHostKey, showHostKeyDigest bool) *Session` | 创建会话并加载 SSH 配置（单会话默认 500 条内存历史） |
| `NewSessionWithHistoryMax(blacklist []string, strictHostKey, showHostKeyDigest bool, historyMaxSize int) *Session` | 创建会话并指定单会话内存历史上限（不跨会话共享、不落盘） |
| `LoadHistory(entries []string) int` | 仅在未建立 SSH 前向当前会话导入并过滤客户端历史 |
| `Start()` | 打印欢迎语 |
| `Write(data []byte) error` | 处理用户输入 |
| `Read(buf []byte) (int, error)` | 从输出通道读取；先排空缓冲再返回 `io.EOF` |
| `Resize(cols, rows int) error` | 调整终端尺寸并重排本地编辑行 |
| `Close() error` | 关闭会话 |
| `Done() <-chan struct{}` | 会话结束信号 |
| `IsAwaitingPassword() bool` | 当前是否处于密码输入态 |
| `OnSSHConnect func(host string)` | SSH 连接成功回调 |
| `OnHistoryAdd func(cmd string)` | 本地 Shell 记录非敏感命令回调（同步至当前浏览器） |
| `OnHistoryClear func()` | 本地 Shell 执行 `history -c`/`--clear` 回调（通知当前浏览器清空） |

输出通道容量 256（`internal/shell/session.go:101`）。

## 验收标准

- [x] `help` 列出 `~/.ssh/config` 中的主机与快捷键
- [x] `ssh user@host:2222` 使用 2222 端口
- [x] `ssh -p 2222 host` 覆盖 `~/.ssh/config` 里的端口
- [x] 目标命中黑名单时拒绝连接并回到提示符
- [x] 无可用密钥时进入密码输入且输入不回显，`Ctrl+C` 可取消
- [x] 连接过程中按 `Ctrl+C` 取消连接
- [x] `--strict-host-key` 下未知主机被拒绝
- [x] 主机密钥与 `known_hosts` 不一致时拒绝连接并打印警告
- [x] `Up/Down` 历史导航、`Ctrl+R/S` 增量搜索、`Ctrl+W/Y/U/K` kill/yank、`Ctrl+A/E` 光标移动、`Tab` 补全、`Ctrl+C` 清行生效
- [x] 命令历史严格隔离在客户端浏览器 `localStorage` 与单会话内存中，不同浏览器/无痕窗口互不可见，服务端不生成历史文件
- [x] 含密码、token 或控制字符的命令不写入历史缓存，`history -c` 同时清空当前会话与当前浏览器本地缓存

## 任务清单

- [x] QEST-252 交付后，按其结果同步「行编辑」「命令历史」两节，并更新 `最后核对`
- [ ] 明确 `~/.ssh/config` 的支持边界（不支持 `Match`/`Include`/通配模式），写进 README
- [ ] 决定是否把远端 stderr 接入输出通道
- [ ] 决定是否支持带口令的私钥
- [ ] 为 `parseSSHArgs`、黑名单判断、主机密钥校验补单元测试

## 已知缺口

- `~/.ssh/config` 解析不支持通配与条件匹配；`Port` 用 `fmt.Sscanf` 解析，非数字回落 22。
- 黑名单对主机名只检查解析出的第一个 IP。
- 远端 stderr 不显示。
- 带口令的私钥被静默跳过。
- `known_hosts` 追加的条目不带端口，非 22 端口的主机在同一文件里可能与 OpenSSH 写法不一致。
- 浏览器隐私模式或禁用 `localStorage` 时前端静默降级为仅单次 WebSocket 会话内存有效。

## 源码与文档位置

- `internal/shell/session.go` — 数据结构、单会话历史导入、SSH 配置解析与连接
- `internal/shell/editor.go` — 流式输入解析、重绘、行编辑、历史导航、增量搜索、Tab 补全与提交
- `internal/shell/history.go` — 纯内存单会话 `HistoryStore` 与敏感/控制字符过滤
- `internal/server/websocket.go` — 会话生命周期与 `history_sync`/`history_add`/`history_clear` 桥接
- `static/index.html` — 浏览器 `localStorage` 历史缓存同步
- `README.md:94-97` — `PSH_HISTORY_MAX` 说明与客户端隔离说明
