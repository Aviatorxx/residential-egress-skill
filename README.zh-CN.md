<h1 align="center"><img src="docs/assets/cover.webp" width="1180" alt="Residential Egress 家宽出口核验"></h1>

[English](README.md) · [Agent 操作说明](skills/residential-egress/SKILL.md) · [安全边界](SECURITY.md) · [更新记录](CHANGELOG.md)

# Residential Egress 2.0

核验当前出口是否稳定，查看网络归属和风险标记，在导入前检查 OpenVPN 配置。也可通过 Agent 或命令行管理 URnetwork 托管代理、选择 VPN Gate 部署方式。

**三次探测只成功一次，结果会显示 1/3，稳定性为否。** 即使所有检查都通过，最高结论也只是“住宅网络候选”。工具无法证明实际用户身份、IP 信誉或未来的稳定性。

## 从当前仓库开始

适用于 macOS 和 Linux，使用 Python 3.9+ 标准库。实时探测需要 curl。以下三条命令均可离线执行，无需登录。

```sh
CLI=skills/residential-egress/scripts/egress.py
python3 "$CLI" doctor
python3 "$CLI" urnetwork create --country JP --dry-run --json
python3 "$CLI" vpngate decide --has-vps --json
```

### 安装或升级

```sh
./install.sh --target agents --dry-run --backup
./install.sh --target agents --backup
python3 "$HOME/.agents/skills/residential-egress/scripts/egress.py" --version
```

默认安装会链接当前仓库，请保留仓库路径。若要复制安装，追加 `--copy`。可用 `--target claude,codex` 指定客户端。遇到同名目录时默认停止，`--backup` 会先备份并打印备份位置。`--uninstall` 仅移除指向当前仓库的链接，或归档安装器管理的副本。

也可用 `npx skills add Aviatorxx/residential-egress-skill` 获取 GitHub 默认分支版本。安装后请核对版本号。

## 常用场景

| 目标 | 使用方法 |
| --- | --- |
| 验证本地代理 | 将下方示例中的端口、国家代码换成实际值。 |
| 检查已知 IP | `check-ip --ip 地址` 只查归属信息，无法证明稳定性。 |
| 审计下载的配置 | `ovpn-audit candidate.ovpn --sanitize-out filtered.ovpn --json` 会生成待复核副本。遇到不支持的配置项时不会写出文件。 |
| 选择 VPN Gate 方案 | [四种部署模式](skills/residential-egress/references/vpngate-modes.md)。有香港 VPS 不代表本机能直连 OpenVPN。 |
| 管理 URnetwork | 先查询实时供给，再核对账户可用名额。[接口与协议说明](skills/residential-egress/references/urnetwork-api.md) |
| 使用 MCP 读取网页 | [MCP 配置](.mcp.json) 需单独启用，远程服务可见页面内容和 Cookie。 |

```sh
python3 "$CLI" check-ip --proxy http://127.0.0.1:7890 --expect-country JP --strict --json
python3 "$CLI" urnetwork locations --query Japan --type country --json
```

含口令的代理地址通过 `--proxy-stdin` 输入，独立的代理凭据通过 `--proxy-user-stdin` 输入。跨时段复测可加 `--expect-ip 上次的地址`。默认会从本机向 IPQuery 发起 HTTPS 查询，并通过本地解析器查询反向 DNS。只测出口时可加 `--no-metadata`。[判定条件、隐私与退出码](skills/residential-egress/references/ip-verification.md)

核验已有的 URnetwork 托管代理时，可以直接使用代理 ID，无需导出明文地址。

```sh
python3 "$CLI" check-ip --urnetwork-client-id "$PROXY_ID" --expect-country JP --strict --json
```

### 私密导出

```sh
python3 "$CLI" urnetwork export --client-id "$PROXY_ID" --format clash --out "$HOME/egress-private.yaml"
```

导出文件包含真实凭据，路径必须是新文件。省略 `--out` 时默认只显示脱敏预览。选择 `--format curl` 后，用 `curl -q -K 文件路径` 加载生成的配置。

## 从 1.0 迁移

- 自动化脚本改读 `assessment.passes_checks`，最高结论为 `RESIDENTIAL_CANDIDATE`。开启 `--strict` 后，有结果但未通过全部条件时返回退出码 3。
- OpenVPN 审计改读 `no_flagged_options`、`unsupported_count` 和 `review_required`。过滤副本同时移除警告项和高危项，证书、路由和 DNS 仍需复核。
- 核对历史凭据与审计日志的权限。其他用户可读写的文件会被拒绝。保存新登录会替换本机的旧凭据。
- [终端截图](docs/assets/terminal-demo.webp) 和 [IPPure 示例](docs/assets/example-ippure-uk.webp) 为 V1 历史记录。V2 输出以上述字段为准。

## 开发验证

```sh
python3 -m unittest discover -s tests -v
```

测试使用模拟响应、隔离目录和两个本地回环服务。禁止监听端口时可运行其余测试，CI 要求两项回环测试也通过。

[MIT 许可证](LICENSE)
