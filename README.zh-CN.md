<h1 align="center"><img src="docs/assets/cover.webp" width="1180" alt="residential-egress 住宅家宽出口技能包"></h1>

<p align="center"><strong>找一条干净的家宽出口，交给你之前先验过三遍。</strong></p>

<p align="center">面向 AI Agent 的标准 Skill 和零依赖 Python CLI，整合 URnetwork 与 VPN Gate。负责选型、固定节点、清洗高危 OpenVPN 指令，并在交付前连续实测出口稳定性与机房标记。</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="#快速开始">快速开始</a> · <a href="#真实过检样例">过检样例</a> · <a href="#选哪条路">选哪条路</a> · <a href="#它替你避开的五个坑">避坑清单</a> · <a href="#使用边界">使用边界</a>
</p>

## 快速开始

用 `skills` CLI 安装进你的 Agent（支持 Claude Code、Codex、Hermes、Muse、Grok Bot、Cursor、Antigravity、OpenClaw 等）：

```bash
npx skills add Aviatorxx/residential-egress-skill
```

先做一次本地环境体检。脚本只依赖 Python 3.9+ 标准库，不需要建虚拟环境，也不用 `pip install`。

```bash
python3 skills/residential-egress/scripts/egress.py doctor
```

<details>
<summary>没有 Node.js 时用 Shell 脚本安装</summary>

```bash
git clone https://github.com/Aviatorxx/residential-egress-skill.git
cd residential-egress-skill
./install.sh
```

脚本会自动扫描家目录下已有的 Agent 技能目录并软链接 `skills/residential-egress`。可用 `--target claude,codex,hermes` 指定目标，`--copy` 改为复制，`--dry-run` 先看效果，`--uninstall` 卸载。

</details>

[![egress.py 实测输出：URnetwork 实时国家节点数、OpenVPN 指令清洗与出口 IP 核验结论](docs/assets/terminal-demo.webp)](docs/assets/terminal-demo.webp)

*`egress.py` 实测输出。左侧：免登录查询 URnetwork 各国实时供给，`ovpn-audit` 检出并剥离 `script-security` 与 `up` 指令。右侧：`1.1.1.1` 被判为机房段拒收，对比通过 3 次探针的干净家宽结果。*

## 真实过检样例

按流程筛出来的一条英国真实家宽出口在 IPPure 上的实测结果：`AS13037 - Zen Internet Ltd`（`zen.co.uk`，`82.68.0.0 - 82.69.255.255`），原生 IP + 住宅 IP，人机流量比 `human 80.22%`，五家定位库一致归属英国，IPPure 风险系数 **1% 极度纯净**。

<p align="center">
  <a href="docs/assets/example-ippure-uk.webp"><img src="docs/assets/example-ippure-uk.webp" width="760" alt="真实 IPPure 实测样例：英国 Zen Internet AS13037 原生住宅 IP，IPPure 系数 1% 极度纯净"></a>
</p>

## 怎么对 Agent 开口

装完之后，直接把你的现有条件和目标地区告诉 Agent。它会先跑 `doctor`、查实时供给或盘点你的资源，并在交付配置前做完出口核验。

- *「用 URnetwork 免费额度帮我固定一条美国住宅 HTTPS 出口，连测 3 次确认没漂移，导出 Clash 配置。」*
- *「我有一台香港 1核1G 的 Linux 小机，按 `vpngate-auto-sub` 帮我搭日本家宽池，注册用钉死入口。」*
- *「帮我查一下 `candidate.ovpn` 能不能直接拿来跑 OpenVPN，有危险指令就顺手洗掉，顺便测下我现在这条代理的出口是不是家宽。」*

## 选哪条路

以下数字与额度于 2026 年 12 月实测核验：

| 来源 | 适合做什么 | 真实限制 |
| --- | --- | --- |
| **URnetwork Operator API**（`api.bringyour.com`） | 固定单条美国或欧洲住宅 HTTPS 出口，用于注册或脚本调试。实测美国在线节点约 20,300 个，可按 `tier: 0` 挑最优提供方。 | 免费档为 **30 GiB/天**、**1 个活跃托管代理**、**仅支持 HTTPS 代理**（约 5 次创建/分钟）。SOCKS5、WireGuard 和 `unique_exit` 需 UR Pro。日本目前仅约 3 个在线节点。 |
| **URnetwork MCPv2**（`mcp.bringyour.com`） | 支持 MCP 的 Agent 直接浏览器 OAuth 登录，调用 `providerLocations` 与 `fetch` 按地区拉公开网页。 | `fetch` 在 URnetwork 服务端执行，服务端能看到请求地址、网页正文和 Cookie。根目录附有 [`.mcp.json`](.mcp.json)。 |
| **VPN Gate + [`vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub)** | 搭建自动收割换班的日本（或指定国家）Mihomo 家宽池，按手头资源分 4 种形态（机场合并、境外小机网关、海外直连、Cloudflare Worker 前置）。 | 志愿节点随时下线；国内直连 OpenVPN 会被干扰；客户端内核必须 **Mihomo >= 1.19.34**；`public-vpn-*` 公共中继不能用于注册。 |

想看某个国家当前有没有货，不用登录也能直接查：

```bash
python3 skills/residential-egress/scripts/egress.py urnetwork locations --query "Japan" --type country
```

## 它替你避开的五个坑

让 Agent 徒手配家宽，十次里有八次栽在下面这五件事上，所以 `egress.py` 把它们写成了确定性逻辑（所有子命令均支持 `--json`）：

1. **`auth-client` 嵌套写错。** URnetwork 不认顶层的 `location` 字段，直接报 `"Invalid location"`。脚本严格按官方 OpenAPI 生成 `proxy_config.initial_device_state.location.connect_location_id`。
2. **HTTP 200 里藏报错。** 免费档撞上 1 个代理上限时，接口照样返回 HTTP 200，只在响应体里塞 `error.upgrade_required: true`；请求 SOCKS5 时则静默返回空字符串。脚本会明确报错并阻止 Agent 死循环重试。
3. **Clash 导出 TLS 配反。** `urnetwork export --format clash` 针对 `https_proxy_port` 写 `tls: true`，针对明文 `http_proxy_port` 写 `tls: false`，导入不会再撞 TLS 握手失败。
4. **野 `.ovpn` 带命令执行钩子。** `ovpn-audit` 会扫出 `script-security`、`up`、`down`、`plugin`、`tls-verify` 等高危指令（支持 `--base64` 直接解 VPN Gate 字段），同时原样保留 `<ca>`/`<cert>` 证书块，加 `--sanitize-out` 输出 `chmod 600` 安全副本。
5. **出口悄悄换 IP 与凭据泄露。** `check-ip` 通过 stdin 把账号喂给 `curl --config -`，进程列表里看不到 Token；即便 DNS 报错也会自动擦除 URnetwork 子域名 Token；默认连测 3 次抓漂移，再从本机直连查 `ip-api.com` 与 PTR，直接筛掉 `hosting=true` 和 `public-vpn-*`。

<details>
<summary>手动 CLI 常用命令（URnetwork、VPN Gate 选型、IP 体检、.ovpn 清洗）</summary>

```bash
CLI="python3 skills/residential-egress/scripts/egress.py"

# URnetwork：到 https://ur.io/app/account/settings 生成 5 分钟授权码，换长期 API Key 并落盘（chmod 600）
printf '%s' "<AUTH_CODE>" | $CLI urnetwork login --code-stdin --mint-api-key --save

# 查 country 级 location_id，按 tier 0 挑节点并钉死创建
$CLI urnetwork locations --query "United States" --type country
$CLI urnetwork providers --location-id "<LOCATION_ID>" --count 10 --rank quality
$CLI urnetwork create --client-id "<PROVIDER_CLIENT_ID>" --description "us-pinned"

# 查看槽位、导出配置（私有导入时再加 --reveal）或释放旧槽位
$CLI urnetwork list
$CLI urnetwork export --client-id "<PROXY_CLIENT_ID>" --format clash --protocol https --reveal
$CLI urnetwork remove --client-id "<PROXY_CLIENT_ID>"

# VPN Gate：按手里现有资源给出 1-4 号形态建议
$CLI vpngate decide --has-vps --json

# 审计第三方 .ovpn（未加 --sanitize-out 且检出高危指令时返回退出码 2）
$CLI ovpn-audit downloaded.ovpn --sanitize-out safe.ovpn --json

# 连续 3 次核验出口稳定性，并写入脱敏 JSONL 审计台账
$CLI check-ip --proxy "https://<TOKEN>.<HOST>:<PORT>" --repeat 3 --ledger ./egress-audit.jsonl
```

</details>

<details>
<summary>目录结构与离线测试</summary>

Agent 运行所需的全部文件都收在 `skills/residential-egress/` 内（`SKILL.md`、`scripts/egress.py`、`references/`、`evals/`），用 `npx skills add` 安装时只同步这一份干净目录，不会夹带仓库测试或封面图。

```bash
python3 -m unittest discover -s tests -v
```

测试完全离线运行，仅依赖 Python 标准库 `unittest` 与本地 Mock HTTP/代理服务（共 22 项用例，覆盖 OpenAPI 载荷、HTTP 200 报错诊断、Token 擦除、Clash TLS 导出、`.ovpn` 清洗与出口 IP 漂移检测）。

</details>

## 使用边界

志愿者家庭宽带通常只有 1 到 5 Mbps，且对方关机就会断线。注册前除了跑完 `check-ip`，建议间隔 10 分钟复测一次，并顺手看一眼 `scamalytics.com/ip/<IP>`（欺诈分最好 <= 10）。

URnetwork 托管代理和 MCP `fetch` 都在其服务端终结连接，志愿节点也由陌生人运行。访问目标一律走 `https://`，不要把网银、支付信息或主密码放进公共家宽池，使用范围遵守各上游服务条款与免费额度。安全细则见 [SECURITY.md](SECURITY.md)。

[MIT 许可证](LICENSE) · [更新日志](CHANGELOG.md) · [安全说明](SECURITY.md) · 上游项目：[URnetwork](https://ur.io) · [vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub) · [VPN Gate](https://www.vpngate.net/)
