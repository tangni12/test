# mdnsmap

一个用于“网站测绘 / 资产发现”的 mDNS 协议 CLI：输入 **IP 网段** 与 **端口范围**，输出该网段内、服务端口落在范围内的 mDNS 资产信息（包含 `ip / port / host / TTL / TXT` 深度 banner）。

## 能力说明（与题目对齐）

- 通过 mDNS 枚举 `_services._dns-sd._udp.local.`，再对每个服务类型进行 Browse，收集 SRV/AAAA/A/TXT 信息
- **过滤条件**
  - 资产 IP 必须落在 `--cidr` 指定网段内（IPv4/IPv6 任一命中）
  - 资产 SRV 端口必须落在 `--ports` 指定范围内
- **输出字段**
  - `ip`（按网段内解析到的主 IP 聚合）
  - `port/proto service`（例如 `5000/tcp http`）
  - `Name / IPv4 / IPv6 / Hostname / TTL`
  - TXT 深度 banner：将 TXT 解析为 `k=v` 并稳定排序输出（示例中的 `path=/`、`model=...`、`fwVer=...` 等即来自 TXT）

## 构建

```bash
go mod tidy
go build -o mdnsmap ./cmd/mdnsmap
```

## 使用

```bash
./mdnsmap --cidr 192.168.1.0/24 --ports 1-65535 --timeout 8s
```

只看指定端口：

```bash
./mdnsmap --cidr 192.168.1.0/24 --ports 445,5000-5010 --timeout 10s
```

JSON 输出：

```bash
./mdnsmap --cidr 192.168.1.0/24 --ports 1-65535 --format json
```

## 输出示意

文本输出形态尽量贴近题目示例（`services:` 下按 `port/proto service:` 分块，随后打印 Name/IPv4/IPv6/Hostname/TTL/TXT banner，最后打印 `answers: PTR:`）。

