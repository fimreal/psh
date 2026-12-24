# Web 前端界面

- 状态：已核对（QEST-280）
- 最后核对：QEST-280 工作区变更
- 说明：本 spec 描述 `static/index.html` 内联脚本实现的实际页面。`static/app.js` 已在 QEST-257 移除。

## 需求

用户在浏览器里登录 psh、打开多个终端标签、在标签间切换与关闭、调整字号，并在桌面与移动端都能正常输入和操作。

## 目标与范围

**范围内**

- 页面结构与样式（`static/index.html`）
- 登录与验证码交互
- 标签页的创建、切换、关闭、重命名、拖拽排序
- 终端初始化、字号设置、尺寸同步
- 移动端虚拟按键栏与触摸处理
- 桌面端右键菜单
- 输入采集（含 iOS 输入法补偿）

**范围外**

- 后端接口行为（见 `02-认证与会话管理.md`、`03-终端会话与 WebSocket 协议.md`）
- 未登录伪终端的行编辑行为（见 `04-本地 Shell 与 SSH 连接.md`）

## 行为约定

### 页面结构

1. 单页应用，结构为：顶栏（logo、标签栏、`+` 新建按钮、字号下拉）→ 内容区（终端容器）→ 移动端虚拟按键栏（`static/index.html:283-322`）。
2. 样式全部内联在 `<style>` 中，无外部 CSS（除 `/static/xterm/xterm.css`）（`static/index.html:7-280`）。
3. 逻辑为 `<script type="module">` 内联脚本，带 CSP nonce（`static/index.html:342`）。
4. 终端库从 `/static/xterm/xterm.esm.js` 与 `/static/xterm/xterm-addon-fit.esm.js` 以 ES module 导入（`static/index.html:343-344`）。
5. 存在一个 `#welcome` 占位容器，初始为激活态；创建第一个会话后取消激活（`static/index.html:302-308,665`）。

### 启动流程

1. `init()` 绑定事件、设置触摸行为、初始化虚拟按键栏与字号面板，并把字号滑块/显示值与 `localStorage.psh_fontSize` 同步（夹紧到 8–32，默认 14）（`static/index.html:488-585,540-544`）。
2. 请求 `GET /api/auth/verify`（带 Cookie）；`authenticated` 为假时显示登录对话框与遮罩（`static/index.html:580-588`）。
3. 已认证时不自动创建会话，页面停在欢迎占位；登录成功后才自动创建第一个会话（`static/index.html:612-618`）。
4. 使用 `visualViewport` 时把 `#app` 高度设为可视视口高度，并在视口变化 100ms 后派发 `resize` 事件让终端重新适配（`static/index.html:491-506`）。

### 登录

1. 提交 `POST /api/auth/login`，请求体 `{password}`；有验证码时附加 `captcha_key` 与整数 `captcha_answer`（`static/index.html:591-606`）。
2. 响应 `ok`：隐藏对话框与遮罩、清空验证码状态、创建第一个会话（`static/index.html:612-618`）。
3. 响应含 `captcha_needed`：显示验证码输入框、题干与 key，聚焦答案框，隐藏错误提示（`static/index.html:619-626`）。
4. 其他错误：显示 `data.error` 或 `Authentication failed`，并重置验证码状态（`static/index.html:627-635`）。
5. 密码框与验证码框按 Enter 均触发登录（`static/index.html:531-533`）。
6. 页面没有登出入口，调用 `POST /api/auth/logout` 只能手动发起。

### 会话与标签页

1. 点击 `+` 创建会话（`static/index.html:535`）；会话 ID 为自增序号 `s<N>`（`static/index.html:636-638`）。
2. 每个标签含状态点、标题 `Shell <N>`、关闭按钮 `×`（`static/index.html:644`）。
3. 点击标签切换会话；点击 `×` 关闭会话（`static/index.html:645-648`）。
4. 双击标签重命名：标题替换为输入框，失焦或 Enter 提交，Escape 还原；空值保留原名（`static/index.html:650-653,908-932`）。重命名只改显示，不影响后端会话。
5. 标签可拖拽排序：`draggable=true`，拖动时在标签栏内按指针位置插入（`static/index.html:557-576,655-662`）。排序只改 DOM 顺序，不改变会话 ID 与切换逻辑（切换按 ID 查表）。
6. 切换会话：取消旧标签与容器的 `active`，激活新标签与容器，滚动到可见，聚焦终端，并在下一帧调用 `fitAndSyncSize` 同步尺寸（`static/index.html:886-906`）。
7. 关闭会话：关闭 WebSocket（仅 `OPEN` 时）、销毁终端、断开 ResizeObserver、移除 `window` 的 resize 监听、移除 DOM、从表里删除；随后优先切到右侧标签，其次左侧，都没有则回到欢迎占位（`static/index.html:934-980`）。
8. 状态点：`connected` 消息时加 `connected`、去 `disconnected`；连接关闭时反过来（`static/index.html:762-764,770-774`）。
9. **没有标签页键盘快捷键**：README 写的「快捷键切换」在当前页面未实现（差异 #13）。

### 终端

1. xterm 配置：主题只设 `background`/`foreground`/`cursor`；字体 `Menlo, Monaco, monospace`；字号取 `localStorage.psh_fontSize`，默认 14；`cursorBlink`；`scrollback: 10000`；`allowTransparency: true`；`disableStdin: false`（`static/index.html:676-688`）。
2. 打开后立即 `fit()`，并把行数减 1（为 macOS 圆角留白）（`static/index.html:690-699`）。
3. 尺寸统一由 `fitAndSyncSize` 处理：`fitAddon.fit()` → `proposeDimensions()` → 行数减 1（>1 时）→ `term.resize(cols, rows)` → WebSocket 处于 `OPEN` 时发送 `resize` 消息；`ws.onopen`、字号变更、容器/`window` 的 50ms 防抖 resize、以及切换标签都调用它（`static/index.html:464-473,749-752,860-868,901-903`）。
4. 字号滑块范围 8–32，值写入 `localStorage.psh_fontSize`；应用字号时对**所有**会话调用 `fitAndSyncSize`（`static/index.html:475-481,545-549`）。
5. 字号面板点击外部区域自动关闭（`static/index.html:551-555`）。

### 输入采集

1. `term.onData` 把输入 base64 编码后作为 `input` 消息发送（`static/index.html:825-856`）。
2. base64 编解码按 UTF-8 安全方式处理：`btoa(unescape(encodeURIComponent(s)))` 与 `decodeURIComponent(escape(atob(s)))`（`static/index.html:349-356`）。
3. `attachCustomKeyEventHandler` 拦截浏览器对 `Ctrl+A/B/D/E/F/G/K/L/N/P/R/S/T/U/W/Y` 的默认快捷键，保留给终端处理（`static/index.html:812-823`）。
4. 虚拟 CTRL 激活且输入为单个字母（大小写均可，兼容软键盘自动大写）时，转成对应控制字符发送并复位修饰键（`static/index.html:834-843`）。
5. 虚拟 ALT 激活且输入为单字符时，前面加 `ESC` 发送并复位修饰键（`static/index.html:845-850`）。
6. iOS 输入法补偿：在 `.xterm-helper-textarea` 上监听 `input` 事件，`inputType === 'insertText'` 且有 `data` 时，若该数据未在最近 100ms 内通过 `onData`/`sendInput` 发送过，则补发一次（`static/index.html:778-809`）。

### 输出渲染与客户端命令历史缓存

1. `output` 消息：base64 解码后 `term.write`（`static/index.html:856-857`）。
2. `connected` 消息：更新状态点（`static/index.html:858-860`）。
3. `history_add` 消息：将服务端校验通过的命令追加并去重写入当前浏览器 `localStorage["psh_cmd_history"]`（写入前重读最新存储避免复活其他标签页已清空的历史；上限 500 条、单条上限 2048 字符，过滤控制字符）（`static/index.html:414-425,861-862`）。
4. `history_clear` 消息：移除当前浏览器 `localStorage["psh_cmd_history"]`（`static/index.html:427-433,863-864`）。
5. WebSocket 打开（`ws.onopen`）时，前端从 `localStorage["psh_cmd_history"]` 取最新一批总大小不超过 32KB（UTF-8 字节计数，留足空间低于服务端 64KB 帧上限）的历史条目，发送一次 `{"type":"history_sync","history":[...]}`；隐私模式或存储受限时静默降级（`static/index.html:435-451,846-850`）。
6. `error` 消息：红字打印 `Error: <message>`；服务端当前不发该类型（`static/index.html:865-866`）。
7. JSON 解析失败时把整帧原样 `term.write`（`static/index.html:867-869`）。跨块的多字节 UTF-8 字符会让解码抛异常并落到该分支。
8. 连接关闭时打印黄字 `Connection closed.`；出错时打印红字 `WebSocket error`（`static/index.html:870-876`）。

### 移动端

1. 虚拟按键栏仅在 `(pointer: coarse)` 下显示（`static/index.html:275-279`）。
2. 按键：`⌨`（切换软键盘）、`ESC`、`TAB`、`CTRL`、`ALT`、`◀`、`▲`、`▼`、`▶`（`static/index.html:311-321`）。
3. `ESC`/`TAB`/方向键发送固定序列：`\x1b`、`\t`、`\x1b[A`–`\x1b[D`；ALT 激活时先发一个 `ESC`（`static/index.html:366-373,428-434`）。
4. `CTRL`、`ALT` 为开关式修饰键，激活时高亮，发送一次按键后复位（`static/index.html:407-414,382-391`）。
5. 按键栏整体 `touchstart` 阻止默认行为并重新聚焦输入框，避免软键盘收起；按键本身用 `touchstart` 触发（`static/index.html:392-402,444-454`）。
6. 桌面端用 `click` 兜底，但 `CTRL`/`ALT` 在桌面 `click` 下不触发（`static/index.html:456-459`）。
7. 全局 `touchmove` 只允许 `.xterm-viewport` 与 `.tab-bar` 滚动；全局 `touchstart` 允许终端视口、标签栏、按钮、标签、输入框、虚拟按键，其余阻止默认行为（`static/index.html:509-528`）。
8. 响应式断点：768px、480px、360px、横屏、触摸设备各一组样式（`static/index.html:174-234`）。

### 桌面端右键菜单

1. 在终端容器上右键：阻止默认菜单，弹出「复制 / 全选 / 粘贴」（`static/index.html:702-744`）。
2. 复制：把当前选区写入 `navigator.clipboard`（选区为空则不动作）。
3. 全选：调用 `term.selectAll()`。
4. 粘贴：`navigator.clipboard.readText()` 成功后作为输入发送，失败静默忽略。
5. 菜单位置按视口边界修正；点击任意处关闭菜单。

## 接口与数据结构

前端使用的后端接口：

| 用途 | 请求 |
|------|------|
| 校验登录态 | `GET /api/auth/verify`，`credentials: include` |
| 登录 | `POST /api/auth/login`，JSON `{password, captcha_key?, captcha_answer?}` |
| 终端 | `WebSocket <ws|wss>://<host>/ws/terminal` |

WebSocket 发送的消息：`{"type":"resize","cols":N,"rows":M}`、`{"type":"input","data":"<base64>"}`、`{"type":"history_sync","history":[...]}`（建连时仅在本地存在历史时发送）。**不发送** `host` 查询参数，也不发送 `connect` 消息。

WebSocket 接收的扩展消息：除 `output` / `connected` 外，接收 `{"type":"history_add","command":"..."}` 与 `{"type":"history_clear"}` 维护本浏览器历史缓存。

本地存储：
- `localStorage["psh_fontSize"]`（整数，默认 14）
- `localStorage["psh_cmd_history"]`（JSON 字符串数组，当前浏览器独享的本地伪终端命令历史，最多 500 条）

## 验收标准

- [x] 未登录时显示登录对话框，登录成功后自动打开第一个终端
- [x] 连续失败触发验证码后，页面显示算术题并能提交答案
- [x] 多个标签可创建、切换、关闭，关闭后焦点落到相邻标签
- [x] 双击标签可重命名，Escape 取消
- [x] 拖拽标签可调整顺序
- [x] 调整字号后所有会话同步生效，刷新页面后字号保持
- [x] 触摸设备显示虚拟按键栏，桌面端不显示
- [x] 桌面端右键可复制选区、全选、粘贴
- [x] 窗口尺寸变化后终端重新适配并向后端发送 `resize`
- [x] 同浏览器刷新后通过 `localStorage["psh_cmd_history"]` 恢复本浏览器命令历史；新浏览器/无痕窗口不共享历史；`history -c` 清空本浏览器缓存

## 任务清单

- [x] 从 README 删除未实现的标签页快捷键与主机列表宣传；多标签表示多个会话
- [x] 不增加 host query、登出 UI 或 WebSocket error 协议；既有技术限制见已知缺口
- [x] 与 QEST-252 的伪终端改造对齐输入采集路径（`onData` + `input` 事件补偿、浏览器快捷键拦截、虚拟 CTRL 大小写兼容）

## 已知缺口

- 无标签页快捷键，与 README 描述不符。
- 无登出入口；Token 过期后只能刷新页面重新登录。
- 拖拽排序只改 DOM 顺序，不持久化；`Ctrl+数字` 类按序切换的逻辑（若后续补上）需以 DOM 顺序为准。
- 输出按 4096 字节分块，跨块多字节字符会走「整帧原样写出」的兜底分支，可能产生乱码。
- 桌面端 `click` 兜底不触发 `CTRL`/`ALT` 修饰键。
- 移动端虚拟按键栏没有 `Ctrl+W`/`Ctrl+R` 等组合键入口，只能通过 `CTRL` + 软键盘字母实现。
- 无前端构建与测试，逻辑全部内联在 HTML 中。

## 源码与文档位置

- `static/index.html:8-280` — 样式与响应式断点
- `static/index.html:283-341` — 页面结构与对话框
- `static/index.html:342-585` — 初始化、触摸处理、字号面板、拖拽排序、登录态检查
- `static/index.html:591-635` — 登录流程
- `static/index.html:636-880` — 会话创建、终端、输入采集、右键菜单、尺寸同步
- `static/index.html:886-980` — 切换、重命名、关闭
- `static/app.js:59-593` — 未被引用的历史实现
- `docs/MOBILE_TOUCH_ISSUES.md` — 移动端方案与已完成项
- `README.md:11-19` — 功能特性（与实现部分不一致）
