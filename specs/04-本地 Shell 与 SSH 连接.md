# 本地 Shell 与 SSH 连接

- 状态：部分实现
- 最后核对：`1a88ef4`
- 说明：本 spec 只记录**当前已实现行为**作为基线。QEST-252 正在改造未登录伪终端的行编辑、历史与快捷键，交付后需按其结果同步本文件，不要在此预判。

## 需求

用户打开终端后先进入 psh 自己的本地 Shell，在其中输入 `ssh` 命令连接目标主机；连接成功后终端直通远端 Shell。未登录（未建立 SSH）阶段的输入、历史与快捷键体验由 psh 自己实现。

## 目标与范围

**范围内**

- 本地 Shell 的欢迎语、提示符、命令集
- 未登录阶段的行编辑、命令历史、按键处理（当前实现）
- `ssh` 参数解析、目标解析、密钥与密码认证
- SSH 黑名单、主机密钥校验、PTY 与窗口尺寸
- 密码输入阶段的行为

**范围外**

- WebSocket 传输与消息格式（见 `03-终端会话与 WebSocket 协议.md`）
- 审计日志记录（见 `05-审计日志.md`）

## 行为约定

### 会话建立

1. 每个 WebSocket 连接创建一个 `shell.Session`，默认 `cols=80`、`rows=24`（`internal/shell/session.go:71-85`）。
2. 构造时读取 `$HOME/.ssh/config`，解析结果存入 `hosts` 映射（`internal/shell/session.go:83,139-207`）。
3. `Start()` 打印欢迎语、帮助文本与提示符（`internal/shell/session.go:122-137`）：
   - `psh - WebSSH Shell`
   - 可用命令列表
   - 提示符 `$ `（无用户名、无路径）

### 本地命令集

| 输入 | 行为 | 位置 |
|------|------|------|
| `help` / `?` | 打印帮助；若 `~/.ssh/config` 有主机则列出 `name user@hostname:port`；打印示例；回到提示符 | `internal/shell/session.go:389-390,412-429` |
| `exit` / `quit` / `logout` | 打印 `Goodbye!` 并关闭会话 | `internal/shell/session.go:391-393` |
| `ssh …` | 解析参数并发起连接 | `internal/shell/session.go:394-401` |
| `clear` | 发送 `\x1b[2J\x1b[H` 清屏并回到提示符 | `internal/shell/session.go:402-404` |
| 空行 | 只打印提示符 | `internal/shell/session.go:288-290` |
| 其他 | 打印 `Unknown command: <首词>` 与 `Type 'help' for available commands`，回到提示符 | `internal/shell/session.go:405-409` |

命令按空白切分，只看第一个词；参数不进入本地命令分支（`internal/shell/session.go:382-388`）。

### 行编辑（未登录阶段，当前实现）

输入处理在 `Session.Write`（`internal/shell/session.go:210-334`），按字节逐个处理：

1. 可打印 ASCII（`32..126`）：写入行缓冲并回显（`internal/shell/session.go:305-309`）。
2. 多字节 UTF-8（首字节 ≥ `0x80`）：按首字节推断长度 2/3/4，凑齐则整字符写入并回显，凑不齐则丢弃该字节（`internal/shell/session.go:310-327`）。
3. 回车（`\r`/`\n`）：取出行缓冲、去首尾空白、清空缓冲、重置历史索引与 `savedLine`；非空则追加历史并在 goroutine 中执行命令，空则只打印提示符（`internal/shell/session.go:276-291`）。
4. 退格（`127`/`8`）：删除行缓冲最后一个 UTF-8 字符并回显 `\b \b`；缓冲为空时无动作（`internal/shell/session.go:292-304`）。
5. 上/下方向键（`ESC [ A` / `ESC [ B`，恰好 3 字节）：进入历史导航（`internal/shell/session.go:257-267`）。
6. 其他以 `ESC` 开头的输入：整段丢弃，不回显、不写入缓冲（`internal/shell/session.go:268-271`）。这意味着左/右方向键、`Ctrl+A`、`Ctrl+E`、`Ctrl+W`、`Ctrl+U`、`Ctrl+K`、`Ctrl+R`、`Ctrl+Y` 等当前都无效。
7. 其他控制字符（如 `Ctrl+C`=`0x03`，非连接中）：走到兜底分支被忽略，不清空行缓冲（`internal/shell/session.go:328-330`）。
8. 提示符固定为 `\r\n$ `（`internal/shell/session.go:820-822`）。

### 命令历史（当前实现）

1. 历史保存在会话内存 `cmdHistory`，与上一条相同则不重复追加（`internal/shell/session.go:282-287`）。
2. 首次导航时把当前行存入 `savedLine`（`internal/shell/session.go:343-345`）。
3. 索引范围 `[0, len(cmdHistory)]`，越界即夹紧；索引未变化时直接返回（`internal/shell/session.go:347-358`）。
4. 切换时先按**行缓冲字节数**逐字节发送 `\b \b` 清行，再写入新内容并整段回显（`internal/shell/session.go:360-378`）。
5. 索引等于 `len(cmdHistory)` 时恢复 `savedLine`（`internal/shell/session.go:369-374`）。
6. 历史不落盘，会话结束即丢失；刷新页面后历史为空。

已知实现问题（作为基线记录，不在本 spec 内修）：清行按字节数而非显示宽度，多字节字符会导致残留；`Ctrl+C` 不清空当前行；除上下方向键外的行编辑键位缺失。

### SSH 参数解析

`parseSSHArgs`（`internal/shell/session.go:433-453`）支持：

- `ssh host`
- `ssh user@host`
- `ssh host:port`
- `ssh user@host:port`
- `ssh -p port host`
- `ssh -pport host`

`-p` 的端口解析失败时回落为 0（表示未指定）。不以 `-` 开头的最后一个参数作为目标。缺少目标时打印用法并回到提示符（`internal/shell/session.go:395-399`）。

### 目标解析

1. 目标命中 `~/.ssh/config` 中的 `Host` 名：使用配置里的 `User`、`Hostname`、`Port`、`IdentityFile`；显式 `-p` 覆盖配置端口（`internal/shell/session.go:460-469`）。
2. 否则按 `user@host[:port]` 解析；未给用户时默认 `root`；未给端口时默认 `22`；显式 `-p` 覆盖（`internal/shell/session.go:470-493`）。
3. `~/.ssh/config` 只识别 `Host`、`HostName`、`User`、`Port`、`IdentityFile` 五个关键字，关键字大小写不敏感；不支持 `Match`、`Include`、通配 `Host` 模式、多值列表（`internal/shell/session.go:166-201`）。
4. 解析到的主机按 `Host` 行的第一个词作为键存入映射，同名后者覆盖前者（`internal/shell/session.go:170-178,204-206`）。

### 黑名单

1. 连接前检查目标是否命中黑名单（`internal/shell/session.go:495-500`）。
2. 目标是 IP 时直接判断；是主机名时用 `net.LookupIP` 解析，**只取第一个 IP** 判断（`internal/shell/session.go:102-119`）。
3. 命中时打印 `Error: SSH to this address is not allowed (blacklisted)` 并回到提示符。
4. 黑名单在会话创建时解析为 `*net.IPNet`，非法 CIDR 只记警告并跳过（`internal/shell/session.go:88-99`）。

### 认证

1. 密钥候选顺序：配置里的 `IdentityFile`（若有），然后 `$HOME/.ssh/id_ed25519`、`id_rsa`、`id_ecdsa`（`internal/shell/session.go:502-510`）。
2. 逐个读文件并 `ssh.ParsePrivateKey`；解析失败（含带口令的私钥）跳过该文件（`internal/shell/session.go:512-519`）。
3. 有可用密钥时先尝试公钥认证（`internal/shell/session.go:528-532`）；无可用密钥时直接进入密码输入（`internal/shell/session.go:534`）。
4. 公钥认证失败且错误信息含 `unable to authenticate` 时，回退到密码输入（`internal/shell/session.go:601-606,620-624`）。
5. 密码认证只尝试一次，失败后直接报错回到提示符，不再回退（`internal/shell/session.go:544-555,561-681`）。

### 密码输入阶段

1. 打印 `Password: `，进入 `awaitingPassword` 状态（`internal/shell/session.go:537-542`）。
2. 该状态下输入不回显；退格删除缓冲最后一个字节，同样不回显（`internal/shell/session.go:244-252`）。
3. 回车提交密码，输出 `\r\n` 并在 goroutine 中发起连接；同时清空 `savedLine` 防止密码进入历史恢复路径（`internal/shell/session.go:237-243`）。
4. 只收集 `>= 32` 的字节；控制字符被忽略（`internal/shell/session.go:249-252`）。

### 连接建立

1. 使用 `net.Dialer.DialContext`，整体 10 秒超时（`internal/shell/session.go:561-594`）。
2. 连接中收到 `Ctrl+C`（单字节 `0x03`）时取消连接，打印 `Connection cancelled.` 并回到提示符（`internal/shell/session.go:214-223,595-600,615-619`）。
3. 握手失败打印 `SSH handshake failed: <err>`；会话创建失败打印 `Session error: <err>`；PTY 请求失败打印 `PTY request failed: <err>`；启动 Shell 失败打印 `Shell start failed: <err>`；每种失败都回到提示符（`internal/shell/session.go:612-664`）。
4. PTY 请求：`xterm-256color`，参数顺序为 `(rows, cols)`，终端模式为空（`internal/shell/session.go:644-656`）。
5. 成功后打印 `Connected!`，触发 `OnSSHConnect` 回调（前端据此收到 `connected` 消息），启动输出读取 goroutine（`internal/shell/session.go:673-680`）。
6. 建立 SSH 后，用户输入整段透传到远端 stdin，本地行编辑不再介入（`internal/shell/session.go:225-232`）。

### 主机密钥校验

1. 读取 `$HOME/.ssh/known_hosts`（`internal/shell/session.go:723-725`）。
2. `--show-host-key` 为真时先打印 `Host key: <type> <SHA256 指纹>`（`internal/shell/session.go:727-732`）。
3. 文件不存在、读不到、或未找到该主机条目时：
   - `--strict-host-key=true`：报错并拒绝连接；
   - 否则自动接受并追加到 `known_hosts`（`internal/shell/session.go:734-755,785-796`）。
4. 条目存在且公钥一致：放行（`internal/shell/session.go:760-773`）。
5. 条目存在但公钥不一致：打印红色 `WARNING: HOST KEY MISMATCH!` 与 MITM 提示，拒绝连接（`internal/shell/session.go:774-781`）。
6. 追加格式为 `<hostname> <keytype> <base64>`，文件权限 `0600`，目录 `0700`（`internal/shell/session.go:799-818`）。主机名按回调传入的 `hostname` 原样写入，不做哈希，也不带端口。

### 远端会话与断开

1. 输出读取 goroutine 循环读取远端 stdout 并推入输出通道（`internal/shell/session.go:683-705`）。
2. 读取出错时断开 SSH，打印 `SSH session closed.` 并回到本地提示符（`internal/shell/session.go:697-702`）。
3. 远端 stderr 未接入管道，因此远端错误输出不会出现在终端（`internal/shell/session.go:641-642`）。
4. `Resize` 更新本地 `cols`/`rows`；已建立 SSH 时调用 `WindowChange(rows, cols)`（`internal/shell/session.go:834-846`）。
5. `Close()` 关闭 `done` 通道（幂等）并断开 SSH（`internal/shell/session.go:848-858`）。

## 接口与数据结构

`HostConfig`（`internal/shell/session.go:22-28`）：

| 字段 | 类型 | 来源 |
|------|------|------|
| `Name` | `string` | `Host` 行第一个词 |
| `Hostname` | `string` | `HostName`，缺省等于 `Name` |
| `User` | `string` | `User` |
| `Port` | `int` | `Port`，缺省 22 |
| `IdentityFile` | `string` | `IdentityFile`，支持 `~` 展开 |

`Session` 对外方法（`internal/shell/session.go:30-68,824-862`）：

| 方法 | 说明 |
|------|------|
| `NewSession(blacklist []string, strictHostKey, showHostKeyDigest bool) *Session` | 创建会话并加载 SSH 配置 |
| `Start()` | 打印欢迎语 |
| `Write(data []byte) error` | 处理用户输入 |
| `Read(buf []byte) (int, error)` | 从输出通道读取；会话关闭返回 `io.EOF` |
| `Resize(cols, rows int) error` | 调整终端尺寸 |
| `Close() error` | 关闭会话 |
| `Done() <-chan struct{}` | 会话结束信号 |
| `OnSSHConnect func(host string)` | SSH 连接成功回调 |

输出通道容量 256（`internal/shell/session.go:73`）。

## 验收标准

- [x] `help` 列出 `~/.ssh/config` 中的主机
- [x] `ssh user@host:2222` 使用 2222 端口
- [x] `ssh -p 2222 host` 覆盖 `~/.ssh/config` 里的端口
- [x] 目标命中黑名单时拒绝连接并回到提示符
- [x] 无可用密钥时进入密码输入且输入不回显
- [x] 连接过程中按 `Ctrl+C` 取消连接
- [x] `--strict-host-key` 下未知主机被拒绝
- [x] 主机密钥与 `known_hosts` 不一致时拒绝连接并打印警告

## 任务清单

- [ ] QEST-252 交付后，按其结果同步「行编辑」「命令历史」两节，并更新 `最后核对`
- [ ] 明确 `~/.ssh/config` 的支持边界（不支持 `Match`/`Include`/通配模式），写进 README
- [ ] 决定是否把远端 stderr 接入输出通道
- [ ] 决定是否支持带口令的私钥
- [ ] 为 `parseSSHArgs`、黑名单判断、主机密钥校验补单元测试

## 已知缺口

- 行编辑只支持上下方向键与退格，其余常用键位（`Ctrl+A/E/U/K/W/Y/R`、左右方向键、Home/End）当前无效；`Ctrl+C` 在未连接时不清空当前行。
- 历史清行按字节数计算，多字节字符会残留。
- 历史不持久化，无本地缓存。
- `~/.ssh/config` 解析不支持通配与条件匹配；`Port` 用 `fmt.Sscanf` 解析，非数字回落 22。
- 黑名单对主机名只检查解析出的第一个 IP。
- 远端 stderr 不显示。
- 带口令的私钥被静默跳过。
- `known_hosts` 追加的条目不带端口，非 22 端口的主机在同一文件里可能与 OpenSSH 写法不一致。

## 源码与文档位置

- `internal/shell/session.go:22-207` — 数据结构、会话创建、SSH 配置解析
- `internal/shell/session.go:210-334` — 输入处理与行编辑
- `internal/shell/session.go:337-379` — 命令历史导航
- `internal/shell/session.go:381-453` — 命令分发与 SSH 参数解析
- `internal/shell/session.go:455-555` — 目标解析、黑名单、认证准备、密码输入
- `internal/shell/session.go:557-681` — 连接建立与回退
- `internal/shell/session.go:683-721` — 远端输出与断开
- `internal/shell/session.go:723-818` — 主机密钥校验与写入
- `internal/shell/session.go:820-862` — 提示符、读取、尺寸、关闭
- `internal/server/websocket.go:148-225` — 会话在 WebSocket 生命周期中的接入
- `README.md:97-121` — SSH 配置说明（未写支持边界）
