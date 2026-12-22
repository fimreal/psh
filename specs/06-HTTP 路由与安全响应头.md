# HTTP 路由与安全响应头

- 状态：基线
- 最后核对：`d3bf9f8`

## 需求

psh 以单进程提供页面、静态资源、认证接口与 WebSocket 端点，并需要在响应上带齐安全头与跨域策略。

## 目标与范围

**范围内**

- 全部 HTTP 路由及其鉴权、限流挂载
- 安全响应头与 CSP
- CORS 策略与 WebSocket Origin 校验的来源
- 静态资源服务与缓存策略
- 静态资源的嵌入方式

**范围外**

- 认证接口的详细行为（见 `02-认证与会话管理.md`）
- WebSocket 消息协议（见 `03-终端会话与 WebSocket 协议.md`）

## 行为约定

### 路由表

注册顺序与中间件（`internal/server/server.go:74-114`）：

| 方法 | 路径 | 鉴权 | 限流 | 处理 |
|------|------|:----:|:----:|------|
| `GET` | `/` | 无 | 无 | 渲染 `index.html` 模板 |
| `GET` | `/api/auth/verify` | 无 | 每 IP 每分钟 `MaxRequestPerMin` | 校验凭据 |
| `POST` | `/api/auth/login` | 无 | 每 IP 每分钟 `MaxRequestPerMin` | 登录 |
| `POST` | `/api/auth/logout` | 无 | 无 | 登出 |
| `GET` | `/static/*path` | 无 | 无 | 嵌入式静态资源 |
| `GET` | `/ws/terminal` | 非 dev 模式需要 | 每 IP 并发 `MaxWSConnsPerMin` | WebSocket 终端 |

1. 全局中间件顺序：`gin.Recovery()` → `SecurityMiddleware()` → `CORSMiddleware(origins)`（`internal/server/server.go:75-90`）。
2. dev 模式下 `/ws/terminal` 不挂鉴权中间件，只打印警告（`internal/server/server.go:109-113`）。
3. 未列出的路径由 gin 返回 `404`。
4. **不存在** `GET /api/hosts` 路由；`static/app.js` 依赖它（见 `00-现状盘点与差异清单.md` 差异 #14、#15）。

### Gin 运行模式

非 `--debug` 时设为 `ReleaseMode`（`internal/server/server.go:71-74`）。

### 安全响应头

`SecurityMiddleware` 对每个请求（`internal/server/middleware.go:22-57`）：

1. 生成 16 字节随机 base64 nonce，存入 context 的 `csp-nonce`，供 `index.html` 模板使用。
2. 固定头：
   - `X-Frame-Options: DENY`
   - `X-Content-Type-Options: nosniff`
   - `X-XSS-Protection: 1; mode=block`
   - `Referrer-Policy: strict-origin-when-cross-origin`
3. `Content-Security-Policy`：
   - `default-src 'self'`
   - `script-src 'self' 'nonce-<nonce>'`
   - `style-src 'self' 'unsafe-inline'`（xterm.js 需要内联样式）
   - `connect-src 'self' ws: wss:`
   - `font-src 'self' data:`、`img-src 'self' data:`
   - `object-src 'none'`、`base-uri 'self'`、`form-action 'self'`
4. 请求走 TLS 时追加 `Strict-Transport-Security: max-age=31536000; includeSubDomains`（`internal/server/middleware.go:51-53`）。
5. nonce 每请求生成，页面内联脚本通过模板变量 `{{.nonce}}` 注入（`static/index.html:342`、`internal/server/handlers.go:45-55`）。

### CORS

1. 允许来源来自 `--allowed-origins`；为空时按 `["*"]` 处理（`internal/server/server.go:81-89`）。
2. 请求无 `Origin` 头时直接放行（`internal/server/middleware.go:64-68`）。
3. 允许列表含 `*` 时响应 `Access-Control-Allow-Origin: *`，**不**带 `Access-Control-Allow-Credentials`（`internal/server/middleware.go:74-79`）。
4. 命中具体来源时回显该 `Origin` 并带 `Access-Control-Allow-Credentials: true`（`internal/server/middleware.go:76-79`）。
5. 允许时统一附加 `Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS`、`Access-Control-Allow-Headers: Content-Type, Authorization`、`Access-Control-Max-Age: 86400`（`internal/server/middleware.go:80-82`）。
6. `OPTIONS` 预检请求直接返回 `204` 并中止后续处理（`internal/server/middleware.go:86-89`）。
7. 同一份允许列表也用于 WebSocket 的 Origin 校验（`internal/server/server.go:91-92`、`internal/server/websocket.go:25-42`）。

### 静态资源

1. 资源在编译期嵌入二进制：`//go:embed index.html app.js xterm/*`（`static/embed.go:5`）。
2. `StaticHandler` 处理流程（`internal/server/handlers.go:58-127`）：
   - 去掉前导 `/`；
   - 路径含 `..` 或 `\` 时返回 `400`；
   - 去掉 `./`；路径为空返回 `400`；
   - 按扩展名映射 MIME：`.js`/`.css`/`.html`/`.json`/`.png`/`.jpg`/`.jpeg`/`.svg`/`.woff`/`.woff2`，未识别的一律 `application/octet-stream`；
   - 从嵌入 FS 打开文件，失败返回 `404`；读取失败返回 `500`；
   - 响应带 `X-Content-Type-Options: nosniff`；
   - `xterm/` 前缀的资源 `Cache-Control: public, max-age=31536000, immutable`，其余 `public, max-age=3600`。
3. `/` 走模板渲染，不走 `StaticHandler`；因此 `index.html` 本身不会被 `/static/index.html` 之外的路径缓存策略影响（该路径同样可访问，因为文件在嵌入 FS 里）。

## 接口与数据结构

无新增数据结构。路由与响应头见上。

## 验收标准

- [x] `GET /` 返回带 nonce 的页面，且响应含 CSP 头
- [x] `GET /static/../go.mod` 类路径返回 `400`
- [x] `GET /static/xterm/xterm.css` 返回 `text/css` 且带一年期 immutable 缓存头
- [x] 未配置 `--allowed-origins` 时跨域请求得到 `Access-Control-Allow-Origin: *`
- [x] `OPTIONS /api/auth/login` 返回 `204`
- [x] HTTPS 下响应含 HSTS 头，HTTP 下不含

## 任务清单

- [ ] 决定 `static/app.js` 的去留：删除，或补 `/api/hosts` 路由后接入（当前它是死代码）
- [ ] 明确 `/static/index.html` 是否应继续可访问（当前可访问且走 1 小时缓存）
- [ ] 考虑给 `style-src` 去掉 `unsafe-inline`（需确认 xterm.js 内联样式的必要性）

## 已知缺口

- `static/app.js` 被嵌入但无页面引用；它依赖不存在的 `/api/hosts`。
- `StaticHandler` 的路径过滤是字符串级的（`..`、`\`、`./`），未做规范化；嵌入 FS 本身不含 `..` 路径，实际风险有限。
- 允许来源为 `*` 时不带 `Access-Control-Allow-Credentials`，而登录依赖 Cookie；跨域部署需要显式配置 `--allowed-origins` 才能带凭据。
- 安全头由代码硬编码，无配置项。

## 源码与文档位置

- `internal/server/server.go:70-121` — Gin 初始化、中间件、路由、模板
- `internal/server/middleware.go:14-118` — nonce、安全头、CORS、鉴权中间件
- `internal/server/handlers.go:44-127` — 首页与静态资源处理
- `static/embed.go:1-6` — 资源嵌入
- `static/index.html:342` — 模板 nonce 使用
- `README.md:180-199` — CORS 文档
