# render-dns-forwarder

Render Web Service 版 DNS-over-HTTPS 转发。

## 上游

- Quad9 ECS：`https://dns11.quad9.net/dns-query`
- RFC 8484 POST：原始 DNS wire-format 透传
- GET JSON：`?name=example.com&type=A`，支持 `edns_client_subnet` / `ecs` / `subnet`

## 接口

- `POST /domain-dns` + `Content-Type: application/dns-message`
- `GET /domain-dns?name=example.com&type=A&edns_client_subnet=1.2.3.0/24`
- Token：
  - 路径：`/domain-dns/<token>`
  - 查询：`?token=<token>`
  - 请求头：`X-DNS-Token`

## Render 部署

1. Render Dashboard → New → Web Service
2. 连接 GitHub 仓库 `Joelincn/render-dns-forwarder`
3. Runtime: Node
4. Region: **Frankfurt**（推荐；电信/联通都约 180ms）
5. Plan: Free
6. Build Command: `npm install`
7. Start Command: `node server.js`
8. 环境变量：`DNS_TOKEN=你的token`（不需要鉴权可以留空）
9. Deploy

也可以直接用 `render.yaml` Blueprint 部署。

## 注意

- 免费实例 15 分钟无请求会休眠，冷启动约 1 分钟；需要常驻可加定时请求。
- 所有响应 `cache-control: no-store`，不缓存，不同 ECS 不会串。
