<h1 align="center"><img src="docs/assets/cover.webp" width="1180" alt="residential-egress 住宅家宽出口核验技能包"></h1>

<p align="center"><strong>找一条家宽出口，拿齐证据再放行。</strong></p>

<p align="center">面向 AI Agent 的标准 Skill 和零依赖 Python 3.9+ CLI，整合 URnetwork 与 VPN Gate。三次完整探测验证出口稳定性，通过 HTTPS 查询 IPQuery 归属与本地反向 DNS，按白名单审计第三方 OpenVPN 配置，并支持不露明文的私密配置导出。</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="#快速开始">快速开始</a> · <a href="#真实过检样例">过检样例</a> · <a href="#选哪条路">选哪条路</a> · <a href="#20-核心改进">2.0 改进</a> · <a href="#使用边界">使用边界</a>
</p>

## 快速开始

一行安装进 Claude Code、Codex、Hermes、Muse、Grok Bot、Cursor、Antigravity、OpenClaw 等支持 `SKILL.md` 的 Agent：

```bash
npx skills add Aviatorxx/residential-egress-skill
```

先跑三条零门槛本地命令做环境体检和离线预演（仅用 Python 3.9+ 标准库，无需账号和 `pip install`；实测探针需要 `curl`）：

```bash
CLI=skills/residential-egress/scripts/egress.py
python3 "$CLI" doctor
python3 "$CLI" urnetwork create --country JP --dry-run --json
python3 "$CLI" vpngate decide --has-vps --json
```

<details>
<summary>无 Node.js 环境安装或冲突安全升级（Shell 安装器）</summary>

```bash
git clone https://github.com/Aviatorxx/residential-egress-skill.git
cd residential-egress-skill
./install.sh --target agents --dry-run --backup
./install.sh --target agents --backup
python3 "$HOME/.agents/skills/residential-egress/scripts/egress.py" --version
```

遇到同名目录时默认停止，不会直接覆盖；加 `--backup` 会先归档旧目录并打印备份位置。支持 `--target claude,codex,hermes`、`--copy` 与 `--uninstall`。

</details>

[![egress.py v2.0.0 实测输出：URnetwork 免登录节点数、OpenVPN 白名单审计、IPQuery HTTPS 机房拒收与严格模式家宽候选结果](docs/assets/terminal-demo.webp)](docs/assets/terminal-demo.webp)

*`egress.py v2.0.0` 实测输出。左侧：免登录查 URnetwork 各国实时供给，`ovpn-audit` 剥离高危指令并对过滤副本二次复检后写入 `0600` 文件。右侧：IPQuery HTTPS 将 `1.1.1.1` 判为机房拒收，对比通过 `--expect-country GB --strict` 的英国托管住宅候选。*

## 真实过检样例

`egress.py` 在本地只核验可实测的稳定性、地区、ISP/ASN 标记与反向 DNS，不替第三方背书 IP 信誉。配合 IPPure 或 Scamalytics 复核后，一条高质量家宽出口的实际表现如下：`AS13037 - Zen Internet Ltd`（`zen.co.uk`，`82.68.0.0 - 82.69.255.255`），原生 IP + 住宅 IP，人机流量比 `human 80.22%`，五家定位库一致归属英国，IPPure 风险系数 **1% 极度纯净**。

<p align="center">
  <a href="docs/assets/example-ippure-uk.webp"><img src="docs/assets/example-ippure-uk.webp" width="760" alt="真实 IPPure 实测样例：英国 Zen Internet AS13037 原生住宅 IP，IPPure 系数 1% 极度纯净"></a>
</p>

## 怎么对 Agent 开口

装完后直接告诉 Agent 你手里有哪些资源、想要哪国出口。它会先查供给或离线预演，全程不把 Token 塞进命令参数，有缺失证据直接明说而不硬猜。

- *「先免登录查一下 URnetwork 美国实时供给，离线预演一个固定节点创建请求；确认创建后用 `--urnetwork-client-id` 在内存里按 `--expect-country US --strict` 核验，再把 Clash 配置私密导出到 `~/us-egress.yaml`。」*
- *「帮我抓日本 8 个、韩国 8 个非机房 VPN Gate 节点（每个 `.ovpn` 先过白名单审计），生成带自动测活和掉线无缝切换的 Mihomo 订阅，并链到我现有的 `Airport` 分组导出到 `~/jp-kr-home.yaml`。」*
- *「我有一台香港 1核1G 的 Linux 小机，按 `vpngate-auto-sub` 选部署形态，再用 `http://127.0.0.1:7890` 核验日本出口。」*
- *「先帮我审计 `candidate.ovpn` 并生成一份 `0600` 待复核副本，再隔段时间用 `--expect-ip` 检查出口有没有漂移。」*

## 选哪条路

| 来源 | 适合做什么 | 真实限制 |
| --- | --- | --- |
| **URnetwork Operator API**（`api.bringyour.com`） | 固定单条美国或欧洲住宅 HTTPS 出口，支持通过 `--urnetwork-client-id` 直接在内存核验并私密导出 `0600` 配置。实测美国在线节点约 20,300 个。 | 创建前先用 `urnetwork list` 查看账户实际计划与现有槽位。免费档通常限 1 个活跃 HTTPS 代理（SOCKS5、WireGuard、`unique_exit` 属 Pro）。日本目前仅约 2 到 3 个在线节点。 |
| **URnetwork MCPv2**（`mcp.bringyour.com`） | 支持 MCP 的 Agent 浏览器 OAuth 登录，调用 `providerLocations` 与 `fetch` 按地区拉取公开网页。 | `fetch` 在 URnetwork 服务端执行，服务端可见请求地址、页面正文与 Cookie。需单独启用根目录 [`.mcp.json`](.mcp.json)。 |
| **VPN Gate（内置 `vpngate harvest` / `build-sub` + [`vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub)）** | 一键抓取日本/韩国等多国非机房家宽候选池（逐个过 `.ovpn` 白名单审计 + HTTPS IPQuery/rDNS 过滤），直接生成带 `url-test` 自动测活、`fallback` 掉线无缝切换和 `--dialer-proxy` 机场合并的 Mihomo `0600` 订阅；也可联动上游做 VPS / Cloudflare Worker 自动保鲜。 | 志愿节点随时离线；国内直连 OpenVPN 或 `vpngate.net` 可能被干扰（抓清单支持传 `--proxy` / `--proxy-stdin`）；实际运行内核必须 **Mihomo >= 1.19.34**；境内持有境外 VPS 应传 `--has-vps`，不要传 `--overseas`。 |

不用登录就能先看目标国家有没有货：

```bash
python3 skills/residential-egress/scripts/egress.py urnetwork locations --query "Japan" --type country --json
```

## 2.0 核心改进

1. **三次探测必须全部成功。** 要求探测 3 次却只成功 1 次时，会如实报告 `1/3`（`INSUFFICIENT_PROBES`），不再判为稳定；静态 `--ip` 查询返回 `LOOKUP_ONLY`，不计为探测样本。
2. **克制的候选判定与 `--strict` 门禁。** 最高结论改为 `RESIDENTIAL_CANDIDATE`（`assessment.passes_checks: true`），必须同时满足 3/3 相同公网 IP、国家、ISP、无 hosting/proxy/mobile 风险标记及家宽 PTR 证据；加 `--strict` 未通过全部条件时返回退出码 `3`。支持 `--expect-country` 核对国家和 `--expect-ip` 跨时段抓漂移。
3. **HTTPS 归属查询与零明文凭据处理。** 默认通过 HTTPS 查询 `api.ipquery.io`（不降级明文 HTTP，可用 `--no-metadata` 关闭）；支持 `--urnetwork-client-id` 在内存直验托管代理、`--proxy-stdin` / `--proxy-user-stdin` 隔离参数、`--dry-run` 离线预演，以及 `urnetwork export --out` 直接生成 `0600` 私密配置文件。
4. **白名单 OpenVPN 审计与二次复检。** `ovpn-audit` 校验 `<connection>` 与内联证书块，采用客户端指令白名单，遇到不支持语法直接阻止写出，过滤副本同时剔除高危项和警告项并二次审计，且 `review_required` 恒为 `true`。
5. **对齐实时 OpenAPI 与冲突保护安装。** `urnetwork remove` 和 `rotate` 严格对齐实时 `ur.io/openapi.yml` 响应结构（`{}` 与 `{"exit": ...}`）；新登录保存直接替换旧本机凭据；`install.sh` 升级前强制 `--backup` 备份防误删。

<details>
<summary>常用 CLI 命令（v2.0）</summary>

```bash
CLI="python3 skills/residential-egress/scripts/egress.py"

# 严格模式核验本地 Clash/FlClash 监听端口是否为日本出口
$CLI check-ip --proxy http://127.0.0.1:7890 --expect-country JP --strict --json

# 通过代理 ID 在内存直接核验已有的 URnetwork 托管代理（不暴露链接和 Token）
$CLI check-ip --urnetwork-client-id "$PROXY_ID" --expect-country GB --strict --json

# 隔段时间用 --expect-ip 复测是否漂移，并写入私有 0600 JSONL 台账
$CLI check-ip --proxy http://127.0.0.1:7890 --expect-ip "$PREV_IP" --ledger "$HOME/egress-audit.jsonl" --strict --json

# 标准输入登录、查看槽位、离线预演创建、私密导出 Clash 配置到新文件
printf '%s' "<AUTH_CODE>" | $CLI urnetwork login --code-stdin --save --json
$CLI urnetwork list --json
$CLI urnetwork create --country US --dry-run --json
$CLI urnetwork export --client-id "$PROXY_ID" --format clash --protocol https --out "$HOME/egress-private.yaml"

# curl 格式导出为配置文件，用 `curl -q -K 文件` 加载
$CLI urnetwork export --client-id "$PROXY_ID" --format curl --protocol https --out "$HOME/egress.curlrc"
curl -q -K "$HOME/egress.curlrc"

# 审计下载的 .ovpn 文件（或加 `- --base64` 直接解 VPN Gate 字段）
$CLI ovpn-audit candidate.ovpn --sanitize-out "$HOME/filtered.ovpn" --json

# 抓取日韩非机房 VPN Gate 候选池（内置 ovpn-audit + HTTPS IPQuery/rDNS 过滤）并生成 Mihomo 0600 自动切换订阅
$CLI vpngate harvest --countries JP,KR --per-country 8 --proxy http://127.0.0.1:7890 --out-json "$HOME/vpngate-pool.json" --json
$CLI vpngate build-sub --from-json "$HOME/vpngate-pool.json" --dialer-proxy "Airport" --out "$HOME/vpngate-jp-kr.yaml" --json
```

</details>

<details>
<summary>从 v1.0 迁移与运行 52 项测试</summary>

- 自动化脚本改读 `assessment.passes_checks`（替代 `suitable_for_registration`），最高结论为 `RESIDENTIAL_CANDIDATE`（`--strict` 未过检返回退出码 `3`）。
- `ovpn-audit` 改读 `no_flagged_options`、`unsupported_count` 和 `review_required`（替代 `safe_as_is`）。
- `urnetwork export --format curl` 现生成供 `curl -q -K FILE` 读取的配置文件，而非整条 Shell 命令。
- 已有的本机凭据文件和审计台账必须为当前用户独占的 `0600` 普通文件。

```bash
REQUIRE_LOOPBACK_TESTS=1 python3 -m unittest discover -s tests -v
```

测试完全离线，共 52 项用例（含两项本地回环 HTTP/代理端到端集成测试，GitHub Actions 已配置在 Python 3.9 / 3.12 / 3.14 自动运行）。

</details>

## 使用边界

志愿者家庭宽带通常在 1 到 5 Mbps 左右且随时可能离线。`egress.py` 无法证明真实用户归属、第三方欺诈分或未来稳定性；关键注册前建议跨时段用 `--expect-ip` 复测，并结合 IPPure / Scamalytics 核验信誉。

URnetwork 托管代理和 MCP `fetch` 在其服务端终结连接，志愿节点也由陌生人运行。访问目标一律使用 `https://`，不要经公共家宽池处理网银、支付或主密码，并遵守各上游服务条款与额度。详见 [SECURITY.md](SECURITY.md) 与 [判定与退出码说明](skills/residential-egress/references/ip-verification.md)。

[MIT 许可证](LICENSE) · [更新记录](CHANGELOG.md) · [安全边界](SECURITY.md) · [Agent 指令](skills/residential-egress/SKILL.md) · 上游项目：[URnetwork](https://ur.io) · [vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub) · [VPN Gate](https://www.vpngate.net/)
