# web module

[主项目](https://github.com/lshub2010/Vade) · [配对与部署](https://github.com/lshub2010/Vade/blob/dev_gingshan/docs/DEPLOYMENT.zh-CN.md) · [下载与校验](https://github.com/lshub2010/Vade/releases)

本分支面向 **Vade 0.10.0**。安装同次构建的 `vade-sdk==0.10.0` 和
`web-module==1.0.0+sdk0100`，再运行 `python -m web_module --check` 核对清单。
清单中的模块功能版本仍为 `1.0.0`。连接 Core 还需要匹配的协议库和 SDK 的 `core` 可选依赖。

三个工具：`web_fetch`（GET 正文）与 `web_head`（HEAD 元数据），以及可选的 `web_search`。模块的价值不在
"能发 HTTP 请求"，而在**这条请求永远打不到本机/内网**：协议白名单、每次解析后的
地址校验、每次重定向后的重新校验、以及把套接字钉死在已校验的字面 IP 上。

只用 stdlib：`urllib.request` + `http.client` + `socket` + `ipaddress`。没有
`requests`、没有 `httpx`、没有全局 opener 状态。

本模块独立开发、测试和部署。业务实现只在本仓，跨模块协作由 Core 路由，不直接调用其他模块。
`--check` 是本地清单检查，不证明联网或审批已通过；`--standalone` **不经过 Core 审批**，仅对受信输入使用。

## 工具

| 工具 | 签名 | 结果 | risk | idempotent |
|---|---|---|---|---|
| `web_fetch` | `web_fetch(url: str, max_bytes: int = 32768)` | `{status, content_type, text, bytes, truncated, final_url}` | **medium** | true |
| `web_head` | `web_head(url: str)` | `{status, content_type, content_length}` | low | true |
| `web_search` | `web_search(query: str, count: int = 10)` | `{results:[{title, url, snippet}], truncated}` | **medium** | true |

**搜索默认关闭**（`WEB_SEARCH_BACKEND=none`）：未配置时返回 `UNSUPPORTED`，不进行 DNS 或网络请求。
启用前请确认部署方允许把查询交给相应提供商：

- `searxng`：设置 `SEARXNG_URL` 为已开启 [JSON 响应](https://docs.searxng.org/dev/search_api.html) 的公开 HTTPS 实例根地址，不含查询参数。
- `brave`：通过服务环境注入 `BRAVE_SEARCH_API_KEY`，只向 [Brave Search 官方固定端点](https://api-dashboard.search.brave.com/documentation/services/web-search) 发专用请求头，不接受调用方传入 token 或目标地址。

查询为 1–512 个可打印字符，返回 1–20 条以内的结果；上游 JSON 最大 512 KiB，超限返回
`PAYLOAD_TOO_LARGE`。搜索不跟随重定向，候选最多检查 40 条，逐条应用地址策略（解析 DNS，但不访问结果页）；
不安全或格式不合法的链接跳过。标题最多 300 字、摘要最多 1000 字，整体 JSON 受 48 KiB 上限约束。
数量或篇幅受限时 `truncated=true`。搜索词可能包含用户文本，因此风险按 medium 声明。

**名字为什么是下划线**：SDK 的 `ToolSpec` 只接受 `^[a-z][a-z0-9_]{0,63}$`，`.` 不合法，
所以讨论里可以叫 `web.fetch`，代码与 manifest 一律用 `web_fetch`；module_id 是
`com.example.web`，core 对模型暴露的名字是 `web__web_fetch`。

结果字段的约定：

- `status`：HTTP 状态码（int）。**4xx/5xx 不是错误**，是结果：`{"status": 404, ...}`
  比抛异常更有用，模型能看到服务器说了什么。
- `content_type`：解析后的媒体类型，不含 `charset` 参数；服务器没发这个头时为 `null`。
- `text`：正文按 `charset`（缺省 `utf-8`）解码；无法识别的 charset 回退到 utf-8；
  解码用 `errors="replace"`，一个坏字节不会让整页失败。
- `bytes`：**窗口内实际读到的正文字节数**（因 `max_bytes` 截断后），不是 `Content-Length`。
- `truncated`：`text` 是否不是完整的正文。两种原因都算：`max_bytes` 窗口截断，或
  整个结果（含 JSON 元数据）超出 `MAX_RESULT_BYTES` 后在这里又切了一刀。后一种情况下
  `text` 会比 `bytes` 短。
- `final_url`：跟完重定向后的 URL（已规范化：去掉 fragment、补全 idna、缺省端口不写）。
- `content_length`（仅 head）：`Content-Length` 头的整数值；缺失或非法 → `null`
  （服务器用 chunked 时很常见）。

## 安全模型（本模块的重点）

### 1. 协议白名单

只有 `http` 与 `https`。`file://`、`ftp://`、`data:`、`gopher://`、`ws://`、
`http+unix://` 一律 `PERMISSION_DENIED`，并且在 **urllib 看到这个字符串之前**就被拒。
这一点很重要：`urllib.request` 自带 `FileHandler` 与 `FTPHandler`，先校验后请求
才谈得上"不允许"。

### 2. SSRF：解析之后、连接之前

```
url → _parse_url()  (形状/协议/端口，无 I/O)
    → _resolve()    (getaddrinfo，逐条查地址策略)
    → _Target       (url + 已校验的字面 IP 列表)
    → 连接那个 IP   (Host/SNI/证书仍用域名)
```

`_resolve()` 对 `getaddrinfo` 返回的**每一条**地址做判断，任意一条不合规就整名拒绝
（一个名字同时返回公网与私网地址 = 重绑定或配置错误，两种都该拒）。

`address_is_blocked()` 的允许条件是 **"`is_global` 且不在拒绝表里"**，即 fail-closed。
必须自己写拒绝表，因为 `ipaddress.is_global` 在几个关键点上会骗人：

| 地址 | `is_global` | 本模块 |
|---|---|---|
| `224.0.0.1`（组播） | **True** | 拒绝（`224.0.0.0/4`） |
| `ff02::1`（组播） | **True** | 拒绝（`ff00::/8`） |
| `64:ff9b::7f00:1`（NAT64 → `127.0.0.1`） | **True** | 拒绝（整段 `64:ff9b::/96`） |
| `100.64.0.1`（CGNAT） | False | 拒绝（显式 `100.64.0.0/10`） |
| `::ffff:127.0.0.1`（IPv4-mapped） | False | 拒绝（先拆成 `127.0.0.1`） |

覆盖范围：`0.0.0.0/8`、`10/8`、`100.64/10`、`127/8`、`169.254/16`、`172.16/12`、
`192.0.0/24`、`192.0.2/24`、`192.88.99/24`、`192.168/16`、`198.18/15`、
`198.51.100/24`、`203.0.113/24`、`224/4`、`240/4`，以及 IPv6 的 `::`、`::1`、
`64:ff9b::/96`、`100::/64`、`2001:db8::/32`、`2002::/16`、`fc00::/7`、`fe80::/10`、
`ff00::/8`。

判定顺序是：**显式拒绝表 → 拆 IPv6 包装 → `is_global`**。NAT64 与 6to4 两段整体拒绝
（它们只用于把 IPv4 塞进 IPv6，对抓网页没有正当用途）；`::ffff:0:0/96` 不整段拒绝而是
拆出内嵌 IPv4 再判——`::ffff:93.184.216.34` 就是 `93.184.216.34`，允许它才是对的，
而 `::ffff:127.0.0.1` 会被判成 `127.0.0.1` 拒绝。
`test_address_policy_is_explicit` 把这几条逐项钉住（含 `2002:5db8:d822::` 这种
"6to4 包公网 IPv4 也拒绝"的用例）。

### 3. 套接字钉死在已校验的 IP 上

只做"解析后检查"仍有窗口：检查时域名答 `1.2.3.4`，连接时再解析一次可能答
`127.0.0.1`（DNS rebinding）。所以本模块**不把域名交给连接层**：

- `_PinnedHTTPConnection` / `_PinnedHTTPSConnection` 直接
  `socket.create_connection((validated_ip, port))`；
- `Host` 头、TLS SNI、证书校验仍用**域名**（`server_hostname=self.host`）——
  钉 IP 但不降级证书验证；
- **代理被显式禁用**（`ProxyHandler({})`）：代理会自己解析域名，等于把检查作废；
  `CONNECT` 隧道同样被拒（`_tunnel_host` 分支）。

同一域名有多条合规地址时会依次尝试（共享该跳预算），因为"第一条不可达"（常见于
只有 AAAA 记录的主机）不该让整次抓取失败；被尝试的每一条都已经过策略检查，
回退不会放宽边界。

### 4. 重定向：最多 3 次，每次重新校验

urllib 的自动重定向被关掉（`_NoRedirectHandler.redirect_request` 返回 `None`），
`_perform()` 自己跟：

```python
if status in REDIRECT_STATUSES and location:
    if redirects >= MAX_REDIRECTS: raise ToolFailure("INVALID_ARGUMENT", ...)
    redirects += 1
    target = validate_url(urljoin(target.url, location))   # 完整重来一遍
```

`urljoin` 之后走的是**同一个** `validate_url()`：协议白名单、DNS、地址策略、钉 IP
全部重来。`302 → http://127.0.0.1/` 与 `302 → file:///etc/passwd` 都是
`PERMISSION_DENIED`，而且**第二次请求根本没发生**（测试断言只拨号了一次）。

超过 3 次 → `INVALID_ARGUMENT`（这是 URL 的属性，重试也没用，不是 `UNAVAILABLE`）。

### 5. 大小与时间

| 上限 | 值 | 触发 |
|---|---|---|
| `max_bytes` 默认 | 32 KiB | —— |
| 一次结果总预算（`MAX_RESULT_BYTES`） | 48 KiB（49152） | `text` + JSON 元数据超过 → 按字节切 `text`，`truncated=true` |
| `max_bytes` 硬上限 | 48 KiB（`MAX_BYTES_CEILING`，与结果预算同值） | 越界 → `INVALID_ARGUMENT`（不发起请求） |
| 单跳 | 10 s（`REQUEST_TIMEOUT_SECONDS`） | 连接与每次 read 都受它约束 |
| 整次调用 | 30 s（`TOTAL_TIMEOUT_SECONDS`） | 含全部重定向 |
| 重定向 | 3 次（`MAX_REDIRECTS`） | 超出 → `INVALID_ARGUMENT` |

- 正文只读 `max_bytes + 1` 字节（多读 1 字节只为判断截断），**不信任
  `Content-Length`**：谎报长度的服务器也只能塞给我们一个窗口。
- **`max_bytes` 管正文，`MAX_RESULT_BYTES` 管结果**，两者不是一回事：JSON 转义
  （`\n`、引号、控制字符）和多字节文本都会让信封比读到的字节更长，而 transport 还得
  带上元数据。所以 `text` 解出来之后还会按预算再校一次，超了就用二分法找最长的字符前缀
  ——按字节预算切，但落点永远在字符边界上，不会切出半个 UTF-8 序列。
- 预算小于一帧（65519），差额留给 JSON-RPC 信封；`web_fetch` 的任何结果都能装进一帧。
- 读的时候按 64 KiB 分块，每块之间检查总预算，所以"慢慢挤字节"的服务器也会被 30 s 掐掉，
  而不是让一次调用挂到工具超时。
- 工具 `timeout_ms=35000`：30 s 预算 + 一跳的余量。

### 6. 内容类型

只返回 `text/*` 与 `application/json`，其余 `INVALID_ARGUMENT`——而且是在**读正文之前**
用响应头判断的：下载 32 KiB 图片再扔掉没有意义。

**没有 `Content-Type` 头也算不合法**。这里有个坑：`email.message.Message.get_content_type()`
在头缺失时会返回 `text/plain`，等价于把未标注的二进制放行；所以代码先看头在不在
（`test_missing_content_type_is_refused` 钉住这条）。

`web_head` 不做内容类型限制：HEAD 只描述，`image/png` 也是合法答案。

### 7. fetch/head 不携带任何身份

- 不发 cookie（没有 cookie jar）、不带 `Authorization`、不读 `.netrc`、不读环境代理；
- URL 里带 `user:pass@` 直接 `INVALID_ARGUMENT`（本模块没有可发的凭证，带着它一定是错的）；
- `User-Agent: vade-web/1.0`，`Accept-Encoding: identity`（不解压，所以不邀请压缩）。

### 8. 错误码与信息

| 码 | 何时 |
|---|---|
| `INVALID_ARGUMENT` | URL 畸形/无 scheme/含空白或控制字符/超 8192 字符/带凭证/端口非法、`max_bytes` 越界、非文本内容类型、缺少 `Content-Type`、重定向超限 |
| `PERMISSION_DENIED` | 非 http(s) 协议、解析到非公网地址（含重定向之后） |
| `UNAVAILABLE` | DNS 失败、连接失败、TLS 失败、超时、响应不是合法 HTTP |
| `INTERNAL` | 未归类（`server.py` 只翻译 `ToolFailure`，其余异常由 SDK 兜底） |

**错误信息里不回显任何解析出来的地址**：SSRF 拒绝只说 "refusing to connect to a
non-public address"，连接失败只说异常类名（`request failed (ConnectionRefusedError)`），
DNS 失败也不带域名。唯一被回显的是调用方自己给的 scheme（"scheme 'file' is not
allowed"），那是输入而不是拓扑。

`test_error_messages_never_echo_a_private_address` 对
`169.254.169.254` / `::1` / `127.0.0.1` 做子串断言。

## 布局

```
vade-module-web/
├── manifest.json            generated — never hand-edited
├── pyproject.toml
├── src/web_module/
│   ├── tools.py             pure functions, stdlib only, no SDK import
│   └── server.py            ModuleApp + ToolSpec, only forwards
├── tests/test_tools.py      runs without vade-sdk installed (local http.server)
├── tests/test_server.py     skipped when vade-sdk is missing
├── .github/workflows/ci.yml pytest only, no network egress needed
├── Dockerfile               build from this module repository
└── data/                    module key lives here (gitignored, volume it)
```

`tools.py` 不 import `vade_sdk`（AST 测试钉住），也不 import 任何第三方包
（`sys.stdlib_module_names` 白名单测试钉住）；`server.py` 不碰套接字，只做
`ToolFailure → ToolError` 的翻译。`ToolSpec` 由 SDK 从函数签名生成 JSON Schema，
签名就是 schema，默认值直接进 manifest。

## 测试怎么做到不碰真网

`tests/test_tools.py` 里的 `net` fixture 造了一个假互联网：

1. `socket.getaddrinfo("web.test", …)` → 返回**公网**地址 `93.184.216.34`
   （example.com 的 A 记录），所以地址策略看到的是"合规"；
2. `tools._open_connection(...)` → 把套接字投递到本地 `http.server` 的端口。

于是正常路径走的是真实的 `http.client` + `urllib` 栈，而**一次外网包都不发**。
这个 seam 同时证明了钉 IP：`net` 记录的是"传输层被要求拨号的地址"，测试断言它只有
`93.184.216.34`，从来不是 `web.test`。

四个变异验证过测试是有效的（把代码改坏，测试会红）：

| 变异 | 变红的测试 |
|---|---|
| 重定向只做形状检查、不做完整校验 | `test_redirect_is_revalidated_and_a_private_target_is_denied` |
| `address_is_blocked()` 恒返回 False | 38 条（SSRF 矩阵 + 泄漏断言） |
| 只检查 DNS 的第一条答案 | `test_one_private_answer_poisons_the_whole_name` |
| `_content_type()` 直接用 `get_content_type()` | `test_missing_content_type_is_refused` |

## 运行

```bash
# 在本模块独立仓内用自己的 Python 3.12 虚拟环境。../wheels 只放一个
# 经校验且符合 pyproject.toml 版本约束的 SDK wheel，不能用 Core 的 venv。
python -m pip install ../wheels/vade_sdk-*.whl -e '.[core]'
python -m pip check
python -m pip install pytest pytest-asyncio

python -m pytest tests -q -rs
python -m web_module --check       # exit 0，并把 manifest 打到 stdout

python -m web_module --standalone web_fetch --args '{"url":"https://example.com/","max_bytes":200}'
# {"ok": true, "result": {"status": 200, "content_type": "text/html", "text": "...", ...}}

python -m web_module --standalone web_fetch --args '{"url":"http://169.254.169.254/latest/meta-data/"}'
# {"ok": false, "error": {"code": "PERMISSION_DENIED", "message": "refusing to connect to a non-public address", ...}}   exit 1
```

`manifest.json` 由同一条生成路径产出（`--print-manifest` / `--check` / `module/register`
共用一个函数）：

```bash
PYTHONPATH=src python -m web_module --print-manifest > manifest.json
PYTHONPATH=src python -m web_module --print-manifest | diff - manifest.json   # 空
```

连接 Core 还需要同构建、同平台的 C-01 绑定目录（`vade_protocol.py` 与配套原生库）在 `PYTHONPATH`。
先将**本实例**公钥加入 Core 白名单，妥善保存对应的 `MODULE_KEY_PATH`；设置可信的 `CORE_PUBLIC_KEY`
（Noise 公钥，64 位十六进制）及 `VADE_CORE_URL`（证书受信、主机名匹配的 `wss://` 地址）。
不要用浏览器配对码、管理员令牌或 TLS 指纹替代公钥。

```bash
CORE_PUBLIC_KEY="${CORE_PUBLIC_KEY:?}" MODULE_KEY_PATH=data/module.key \
  python -m web_module --core "${VADE_CORE_URL:?}"
```

`concurrency="pooled"`：无状态、只读，多个实例可分担负载。

## Frame ceiling（为什么预算是 48 KiB）

v1 传输**没有分片**，一帧明文上限 65519 字节（`FRAME_PLAINTEXT_BYTES`），transport 在
`payload > 65519` 时直接 `PAYLOAD_TOO_LARGE` 并断开（fatal）。一个发不出去的结果等于没有
结果，所以本模块把**整个结果**（`text` + JSON 元数据）压到 `MAX_RESULT_BYTES = 49152`
以内：65519 − 49152 = 16367 字节留给 JSON-RPC 信封和 Noise 帧头，绰绰有余。

- 默认 `max_bytes=32768`，加上元数据离预算还有 ~16 KiB，默认调用永远不会触发二次截断；
- `MAX_BYTES_CEILING` 也是 49152：允许读更宽的正文没有意义，反正装不进结果；
- 如果调用方显式要了 49152 的窗口，`text` 会被预算再切掉几百字节（元数据与转义的开销），
  这时 `truncated=true`、`text` 比 `bytes` 短——这是正常的，不是 bug；
- `--standalone` 不经过 transport，但同样受预算约束（`web_fetch` 自己就是那个约束）。

`bytes` 是窗口读到的正文字节数，`truncated` 是判断"要不要再要一次更小的窗口"的依据。

## 容器

在**本模块仓库根目录**构建，不依赖 Core 的源码树。使用全新的 `dist/container`，只放一个
满足 `pyproject.toml` 约束且已核验的 SDK wheel，以及经审核的目标 Linux 架构依赖。
下例在目标架构的 Linux Docker 主机上执行（POSIX shell）：

```bash
set -eu
mkdir -p dist
mkdir dist/container
cp ../wheels/vade_sdk-*.whl dist/container/
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/dist/container:/wheels" \
  python:3.12-slim python -m pip download --no-cache-dir --only-binary=:all: \
  -d /wheels 'setuptools>=68' wheel packaging 'websockets>=13' 'cryptography>=42'
docker build -t vade-web:local .
docker run --rm --network=none vade-web:local --check
```

**可选：用已核验的一对发行 wheel 构建。** 默认源码构建仍遵守 `pyproject.toml`，不能仅替换为不兼容的新版 SDK。
如已有配套发行制品，用全新的 `dist/container`，放入上述依赖 wheel，以及同批的一个 `vade_sdk-*.whl`
和一个 `web_module-*.whl`。当前检出的 `manifest.json` 必须与发行模块一致。
从独立可信的核验记录取得两份小写 SHA-256，不要把待验证文件的自算值当作信任依据。
此模式直接安装这对 wheel，不修改源码版本或跳过依赖检查。摘要缺失/错误、依赖不匹配、清单不一致都会停止构建。

```bash
docker build --build-arg VADE_SDK_SHA256="${VADE_SDK_SHA256:?}" \
  --build-arg VADE_MODULE_SHA256="${VADE_MODULE_SHA256:?}" -t vade-web:pair .
docker run --rm --network=none vade-web:pair --check
```

下载步骤要访问软件源；镜像中的 pip **只使用本地 wheel**。镜像自带 SDK，入口直接接收模块参数。
联机时给每个实例挂独立持久卷 `/data`（uid 10001 可写，保留 `/data/module.key`），将匹配的 Linux
C-01 绑定目录只读挂到 `/opt/vade-protocol`。运行时传入 `CORE_PUBLIC_KEY` 和 `--core wss://…`，
不要在构建上下文放 Core 配置、实例私钥或凭据。裸进程与容器的真实调用一致性须另验。

`--check` 不出网。使用网络工具时单独配置出站策略，禁止路由到内网和元数据服务；
应用层的地址检查不是网络隔离。`web_search` 未配置后端时不发请求。

## 三条不变量

1. `tools.py` 零 SDK import、零第三方 import（两个 AST 测试）。
2. 每个请求都经过 `validate_url()`；重定向后的目标也经过它，没有例外。
3. 连接用**已校验的字面 IP**，`Host`/SNI/证书用域名——两者永不互换。
