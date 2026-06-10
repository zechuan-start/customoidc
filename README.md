# customoidc

运行在 Cloudflare Workers 上的最小化 OIDC Provider，适用于任何需要标准 OIDC 授权码流程的场景（例如 OpenAI Custom OIDC SSO）。

## 特性

- 标准 OIDC 授权码流程（Authorization Code Flow）
- PKCE 支持（S256 / plain）
- RS256 JWT 签名（RSA 2048）
- 多种用户认证模式（域名模式 / 单用户 / 多用户 / SHA-256 密码）
- 零外部依赖，纯 Cloudflare Workers + KV 实现
- Authorization Code 自动过期（5 分钟），Access Token 有效期 1 小时

## 前置条件

- [Node.js](https://nodejs.org/) 18+
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/)（`npm install -g wrangler`）
- Cloudflare 账号

## 部署步骤

### 1. 安装依赖

```bash
npm install
```

### 2. 创建 KV Namespace

```bash
npx wrangler kv namespace create AUTH_CODES
npx wrangler kv namespace create AUTH_CODES --preview
```

将命令输出的 `id` 和 `preview_id` 填入 `wrangler.toml`：

```toml
[[kv_namespaces]]
binding = "AUTH_CODES"
id = "<your-kv-namespace-id>"
preview_id = "<your-kv-preview-namespace-id>"
```

### 3. 配置回调地址和 Client ID

在 `wrangler.toml` 的 `[vars]` 中填写：

```toml
[vars]
OIDC_CLIENT_ID = "custom-oidc-openai"
LOGIN_REDIRECT_URI = "https://external.auth.openai.com/sso/oidc/<your-sso-id>/callback"
```

> `LOGIN_REDIRECT_URI` 为必填项，对应 OIDC 客户端注册的回调地址。

### 4. 设置 Secrets

生成并上传 RSA 私钥（用于 JWT 签名）：

```bash
npm run gen:key
npx wrangler secret put OIDC_PRIVATE_JWK
```

生成并上传 Client Secret：

```bash
npm run gen:secret
npx wrangler secret put OIDC_CLIENT_SECRET
```

### 5. 选择用户认证模式

根据实际需求选择以下任意一种模式：

#### 模式 A：域名模式（推荐用于团队）

在 `wrangler.toml` 中设置允许登录的邮箱域名：

```toml
OIDC_ALLOWED_EMAIL_DOMAIN = "example.com"
```

任意 `@example.com` 邮箱均可登录，**密码等于邮箱的本地部分**（`@` 前的字符串）。例如 `alice@example.com` 的密码是 `alice`。

`sub` 自动生成为 `email:<完整邮箱>`，`given_name` / `family_name` 从邮箱本地部分解析（支持 `.`、`_`、`-`、`+` 分隔符）。

#### 模式 B：单用户

在 `wrangler.toml` 的 `[vars]` 中添加：

```toml
OIDC_USER_SUB = "user-001"
OIDC_USER_EMAIL = "you@example.com"
OIDC_USER_GIVEN_NAME = "Your"
OIDC_USER_FAMILY_NAME = "Name"
```

密码通过 Secret 设置（二选一）：

```bash
# 明文密码
npx wrangler secret put OIDC_LOGIN_PASSWORD

# 或 SHA-256 哈希（更安全）
echo -n "yourpassword" | shasum -a 256
npx wrangler secret put OIDC_PASSWORD_SHA256
```

#### 模式 C：多用户列表

通过 Secret 上传 JSON 用户列表：

```bash
npx wrangler secret put OIDC_USERS_JSON
```

值格式：

```json
[
  {
    "sub": "user-001",
    "email": "alice@example.com",
    "given_name": "Alice",
    "family_name": "Smith",
    "password": "replace-with-password"
  },
  {
    "sub": "user-002",
    "email": "bob@example.com",
    "given_name": "Bob",
    "family_name": "Jones",
    "password_sha256": "replace-with-sha256-hex-of-password"
  }
]
```

> `password` 与 `password_sha256` 每个用户二选一。`password_sha256` 为密码的 SHA-256 十六进制字符串（小写）。

### 6. 部署

```bash
npm run deploy
```

部署成功后 Worker 域名即为 OIDC Issuer，填入客户端的 Discovery Endpoint：

```
https://<your-worker-subdomain>.workers.dev/.well-known/openid-configuration
```

## 接入 OpenAI Custom OIDC SSO

在 OpenAI 侧填写以下信息：

| 字段 | 值 |
|------|-----|
| Client ID | `custom-oidc-openai`（或自定义 `OIDC_CLIENT_ID`） |
| Client Secret | 通过 `npm run gen:secret` 生成并写入 `OIDC_CLIENT_SECRET` |
| Discovery Endpoint | `https://<your-worker>.workers.dev/.well-known/openid-configuration` |
| Login redirect URI | 填入 `LOGIN_REDIRECT_URI` 的值 |

`id_token` 和 `/userinfo` 均包含：`sub`、`email`、`email_verified`、`given_name`、`family_name`、`name`。

## 环境变量参考

| 变量 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `OIDC_CLIENT_SECRET` | Secret | ✅ | Client Secret，用 `npm run gen:secret` 生成 |
| `OIDC_PRIVATE_JWK` | Secret | ✅ | RSA 私钥 JWK，用 `npm run gen:key` 生成 |
| `LOGIN_REDIRECT_URI` | Var | ✅ | OIDC 授权回调地址 |
| `OIDC_CLIENT_ID` | Var | — | 默认 `custom-oidc-openai` |
| `OIDC_ISSUER` | Var | — | 默认使用 Worker 请求域名 |
| `OIDC_ALLOWED_EMAIL_DOMAIN` | Var | — | 开启域名模式，如 `example.com` |
| `OIDC_USER_EMAIL` | Var | — | 单用户邮箱 |
| `OIDC_USER_SUB` | Var | — | 单用户 sub，默认等于邮箱 |
| `OIDC_USER_GIVEN_NAME` | Var | — | 单用户名 |
| `OIDC_USER_FAMILY_NAME` | Var | — | 单用户姓 |
| `OIDC_LOGIN_PASSWORD` | Secret | — | 单用户明文密码 |
| `OIDC_PASSWORD_SHA256` | Secret | — | 单用户密码的 SHA-256 十六进制（优先于明文） |
| `OIDC_USERS_JSON` | Secret | — | 多用户 JSON 列表（优先于单用户变量） |

## 本地开发

创建 `.dev.vars`（已被 `.gitignore` 排除）：

```dotenv
OIDC_ISSUER=http://localhost:8787
OIDC_CLIENT_ID=custom-oidc-openai
LOGIN_REDIRECT_URI=http://localhost:8787/callback
OIDC_ALLOWED_EMAIL_DOMAIN=example.com
OIDC_CLIENT_SECRET=replace-with-any-secret-for-local-dev
OIDC_PRIVATE_JWK={"kty":"RSA","n":"...","e":"AQAB","d":"...","p":"...","q":"...","dp":"...","dq":"...","qi":"...","kid":"...","alg":"RS256","use":"sig","key_ops":["sign"]}
```

运行开发服务器：

```bash
npm run dev
```

## OIDC 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/.well-known/openid-configuration` | GET | Discovery 文档 |
| `/jwks` | GET | 公钥集合（JWK Set） |
| `/authorize` | GET | 发起授权，展示登录页 |
| `/login` | POST | 提交邮箱/密码，生成 code |
| `/token` | POST | 用 code 换取 id_token + access_token |
| `/userinfo` | GET | 返回用户信息（Bearer token） |
| `/healthz` | GET | 健康检查 |

## 安全说明

- 所有密钥（`OIDC_CLIENT_SECRET`、`OIDC_PRIVATE_JWK`、用户密码）均通过 Wrangler Secrets 存储，不写入代码或 `wrangler.toml`
- Client Secret 与密码比较均使用常数时间比较（防止时序攻击）
- Authorization Code 5 分钟过期，单次使用后立即删除
- Access Token 1 小时有效，需通过 RS256 签名验证
- 推荐使用 `password_sha256` 替代明文密码存储
