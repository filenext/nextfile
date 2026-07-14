# NextFile Backend

Go 语言实现的 NextFile API 服务，基于 **Gin + GORM**（开发 SQLite / 生产 PostgreSQL），提供认证、多存储源文件管理（本地 / S3 / FTP / SFTP / WebDAV，以及百度网盘、OneDrive、Google Drive 等）、**协议网关**、跨存储同步、权限、分享、智能体与系统配置等能力。

GitHub：[filenext/nextfile](https://github.com/filenext/nextfile)

---

## 技术栈

| 类别 | 技术 |
|------|------|
| 语言 | Go 1.22+ |
| Web 框架 | [Gin](https://github.com/gin-gonic/gin) |
| ORM | [GORM](https://gorm.io) + SQLite / PostgreSQL |
| 认证 | JWT（HS256）、个人访问令牌（PAT） |
| 对外协议 | REST API（主服务）· WebDAV · FTP · SFTP · S3 API · SMB2 · NFSv3 |
| 其他 | OAuth2、LDAP、TOTP、SMTP、OpenAI 兼容 API |

---

## 快速开始

```bash
cd nextfile
go mod download
go run ./cmd/server
```

服务默认监听 **http://127.0.0.1:8080**。

首次启动会自动：

- 创建 SQLite 数据库并迁移表结构
- 初始化管理员账号（`admin` / `admin2026`）
- 写入默认本地存储源、品牌配置、系统设置分区
- 启动存储同步定时调度器（每分钟扫描到期任务）

构建二进制：

```bash
go build -o server ./cmd/server
./server
```

---

## 环境变量

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `HOST` | `0.0.0.0` | 监听地址 |
| `PORT` | `8080` | 监听端口 |
| `SECRET_KEY` | `change-me-in-production` | JWT、OAuth state、文件签名密钥 |
| `JWT_ALGORITHM` | `HS256` | JWT 签名算法 |
| `JWT_EXPIRE_DAYS` | `7` | Token 有效期（天） |
| `DATABASE_URL` | `file:ai_file.db?cache=shared&_fk=1` | SQLite DSN |
| `STORAGE_LOCAL_ROOT` | `./data` | 默认本地存储根目录 |
| `AVATARS_ROOT` | `./data/avatars` | 头像文件目录 |
| `STATIC_WEB_DIR` | `../frontend/dist` | 前端静态资源目录 |
| `PUBLIC_BASE_URL` | _(空)_ | 对外访问根 URL；云盘 OAuth 回调、ONLYOFFICE 下载签名等依赖此值 |
| `DEFAULT_ADMIN_USERNAME` | `admin` | 种子管理员用户名 |
| `DEFAULT_ADMIN_PASSWORD` | `admin2026` | 种子管理员密码 |
| `CORS_ORIGINS` | `*` | CORS 允许来源 |
| `LOGIN_MAX_ATTEMPTS` | `8` | 登录失败上限（环境变量兜底，可被后台安全配置覆盖） |
| `LOGIN_WINDOW_SECONDS` | `300` | 失败统计窗口（秒） |
| `LOGIN_LOCK_SECONDS` | `600` | 封禁时长（秒） |

---

## 目录结构

```
server/
├── cmd/server/           # 入口 main.go、路由注册
├── internal/
│   ├── config/           # 环境变量配置
│   ├── database/         # 数据库连接与种子数据
│   ├── handlers/         # HTTP 处理器
│   ├── middleware/       # 认证、CORS、访问控制
│   ├── models/           # GORM 模型
│   ├── settings/         # 系统配置分区（JSON 存 SysConfig）
│   ├── services/         # 业务逻辑（权限、同步、邮件、OAuth、AI、PAT…）
│   ├── storage/          # 存储驱动实现（作为「存储源」接入）
│   ├── gateway/          # 对外协议网关（WebDAV/FTP/SFTP/S3/SMB/NFS）
│   ├── security/         # 密码、JWT、签名
│   └── agent/            # 智能体 HTTP 客户端
└── data/                 # 运行时数据（本地开发，已在 .gitignore）
```

---

## API 概览

### 响应格式

所有 JSON API 统一信封：

```json
{ "success": 1, "msg": "ok", "data": { ... } }
```

失败时 **HTTP 状态码与业务 `code` 一致**（不再用 HTTP 200 返回错误）：

| HTTP | code | 说明 |
|------|------|------|
| 400 | 400 | 请求无效 |
| 401 | 401 | 未登录 / 令牌无效 |
| 403 | 403 | 无权限 |
| 404 | 404 | 资源不存在 |
| 409 | 409 | 冲突 |
| 422 | 422 | 参数校验失败 |
| 500+ | 同码 | 服务端错误 |

```json
{ "success": 0, "msg": "错误说明", "code": 403, "data": null }
```

### 公开接口

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/health` | 健康检查 |
| GET | `/api/site/branding` | 站点品牌信息 |
| GET | `/api/auth/config` | 登录页配置（注册开关、OAuth、验证码等） |
| GET | `/api/auth/captcha` | 获取登录验证码 |
| POST | `/api/auth/login` | 登录 |
| POST | `/api/auth/totp` | 双因素验证 |
| POST | `/api/auth/register` | 注册 |
| POST | `/api/auth/forgot-password` | 忘记密码 |
| POST | `/api/auth/reset-password` | 重置密码 |
| GET | `/api/auth/oauth/:id` | OAuth 跳转 |
| GET | `/api/auth/oauth/:id/callback` | OAuth 回调 |
| GET | `/api/public/shares/:token` | 公开分享信息 |
| GET | `/api/public/files/onlyoffice-download` | ONLYOFFICE 文档下载（签名 URL） |
| GET | `/api/storages/cloud-oauth/:platform/callback` | 云盘 OAuth 回调 |

### 需登录

| 前缀 | 说明 |
|------|------|
| `/api/auth/me` | 当前用户、资料、改密、头像 |
| `/api/files` | 文件 CRUD、预览、ONLYOFFICE 配置 |
| `/api/storages` | 存储源列表 |
| `/api/shares` | 创建分享 |
| `/api/permissions` | 权限查询与配置 |
| `/api/agents` | 智能体列表与对话（含 SSE 流式） |
| `/api/ai/directories` | 目录 AI 索引配置与文档查询 |
| `/api/plugins` | 插件管理 |

### 管理员

| 前缀 | 说明 |
|------|------|
| `/api/users` | 用户 CRUD |
| `/api/admin/settings/:section` | 系统配置（见下表） |
| `/api/admin/storage-syncs` | 跨存储同步任务 CRUD 与手动执行 |
| `/api/site/branding` | 更新品牌（PUT） |
| `/api/sys-logs` | 系统日志（支持 `category=sync`） |

### 文件 API 示例

```bash
# 列目录
GET /api/files?storage_id=1&path=/

# 上传（multipart）
POST /api/files/upload

# 下载
GET /api/files/download?storage_id=1&path=/foo.pdf

# ONLYOFFICE 编辑配置
GET /api/files/onlyoffice/config?storage_id=1&path=/doc.docx
```

### 同步 API 示例

```bash
# 列出同步任务
GET /api/admin/storage-syncs

# 创建同步任务
POST /api/admin/storage-syncs
# body: { name, source_storage_id, dest_storage_id, source_path, dest_path, mode, schedule_interval_minutes }

# 手动执行
POST /api/admin/storage-syncs/:id/run
```

---

## 存储驱动

把外部存储**挂进** NextFile（作为存储源）：

| 驱动 | 配置方式 |
|------|----------|
| `local` | `base_path` 本地目录 |
| `s3` | Endpoint、Bucket、AccessKey 等 |
| `ftp` | 主机、端口、用户名、密码 |
| `sftp` | SSH 密钥或密码 |
| `webdav` | URL、认证信息 |
| `nfs` | 服务器、导出路径、挂载点 |
| `smb` | 主机、共享名、用户名/密码、域 |
| `onedrive` | 云盘 OAuth 授权 + 根目录路径 |
| `google_drive` | 云盘 OAuth 授权 + 根目录路径 |
| `baidu_pan` | 云盘 OAuth 授权 + 根目录路径 |

云盘驱动需在 **系统配置 → 云盘对接**（`cloud_storage` 分区）填写各平台 Client ID / Secret，再在存储源页面完成 OAuth 授权。

---

## 对外协议（REST + 协议网关）

把 NextFile 里的文件**对外提供访问**（与「作为存储源」方向相反）：

- **REST API**：主 HTTP 服务（默认 `:8080`）上的 `/api/files` 等接口，JWT 或个人访问令牌（PAT），始终可用。
- **协议网关**：在管理端 **系统配置 → 对外服务** 按需开启；保存后即时重载监听。实现位于 `internal/gateway/`。

| 协议 | 典型端口 | 鉴权与 ACL | 说明 |
|------|----------|------------|------|
| REST API | 8080 | JWT / PAT（`Authorization: Bearer` 或 `X-API-Key`）+ PathACL | 官方 Web / 脚本 / 自动化首选 |
| WebDAV | 8082 | 密码 / PAT（Basic、Bearer、`X-API-Key`）+ PathACL | 映射网络驱动器、常见 WebDAV 客户端 |
| FTP | 2121 + PASV 2122–2131 | 密码 / PAT + PathACL | 主动 PORT / 被动 PASV·EPSV |
| SFTP | 2222 | 密码 / PAT + PathACL | WinSCP、rclone 等 |
| S3 API | 9000 | PAT / 软 SigV4（`X-Nextfile-Secret`）+ PathACL | ListObjects 分页、流式 PUT |
| SMB2 | 445 | Guest 共享导出（无细粒度 PathACL） | 列目录 / 上传下载 / 删除重命名 |
| NFSv3 | 2049 | NullAuth 导出（无细粒度 PathACL） | 局域网挂载 |

要点：

- REST / WebDAV / FTP / SFTP / S3 共用 PathACL 与个人访问令牌（含 scope）
- SMB / NFS 适合局域网基础挂载；细粒度权限以 REST / WebDAV / SFTP / S3 为准
- 大文件读写走流式 / 临时文件，避免整包进内存
- 网关测试：`go test ./internal/gateway/...`

示例：

```bash
# REST 列目录（PAT）
curl -H "X-API-Key: nf_..." 'http://127.0.0.1:8080/api/files?storage_id=1&path=/'

# WebDAV（密码或 PAT）
curl -u admin:PASSWORD http://127.0.0.1:8082/

# S3 ListObjects（PAT）
curl -H "X-API-Key: nf_..." 'http://127.0.0.1:9000/nextfile/?max-keys=100'

# NFS（客户端路径为 /；Linux 需先安装 nfs-common / nfs-utils）
# Debian/Ubuntu: sudo apt install nfs-common
sudo mkdir -p /mnt/nextfile
sudo mount -t nfs -o port=2049,mountport=2049,nfsvers=3,tcp,nolock 127.0.0.1:/ /mnt/nextfile
```

更完整的端口与部署说明见 [deploy/README.md](../deploy/README.md)。

---

## 跨存储同步

同步引擎（`StorageSyncEngine`）支持：

| 模式 | 行为 |
|------|------|
| `mirror` | 递归上传变更文件；删除目标侧多余文件 |
| `upload` | 递归上传；同大小文件跳过 |

- 手动触发：`POST /api/admin/storage-syncs/:id/run`
- 定时调度：`schedule_interval_minutes > 0` 时，后台每分钟扫描并执行到期任务
- 日志：同步相关事件写入 `sys_logs`，`tag = sync`

---

## 系统配置

配置以 JSON 形式存储在 `sys_configs` 表（`category = settings`）：

| 分区 | 内容 |
|------|------|
| `general` | 全局分页条数 |
| `oauth` | 登录 OAuth 2.0 提供商列表 |
| `cloud_storage` | 云盘 OAuth 应用凭证（OneDrive / Google / 百度） |
| `security` | 验证码、封禁策略、密码规则、管理员 2FA 开关 |
| `access` | IP / UA 黑名单 |
| `email` | SMTP 与邮件模板 |
| `ldap` | LDAP 连接参数 |
| `onlyoffice` | Document Server URL、JWT、版本保留数 |
| `gateway` | 协议网关开关、监听地址/端口、SMB 共享名等 |

首次读取若数据库无记录，返回代码内默认值；保存后持久化。

---

## AI 与智能体

- 智能体配置存于 `agents` 表，支持 OpenAI 兼容 HTTP API
- 对话接口 `POST /api/agents/:id/chat` 支持 `stream: true`（SSE）
- 文件解析（txt / md / docx / pdf / 代码等）写入 `agent_documents`，用于对话上下文
- 目录 AI 配置存于 `ai_directory_configs`；文件上传后 EventBus 触发后台索引
- **当前版本不依赖向量数据库**，AI 上下文基于解析文本注入

---

## ONLYOFFICE 集成

1. 在 `/admin/configs` → ONLYOFFICE 中启用并填写 Document Server 地址
2. 确保 Document Server 能访问本服务的签名下载 URL
3. 保存文档时，回调 `POST /api/files/onlyoffice/callback` 自动备份历史版本（默认保留 5 个）

---

## 开发说明

```bash
# 编译检查
go build ./...

# 运行测试
go test ./internal/storage/...
go test ./internal/services/...
go test ./internal/gateway/...
```

生产部署建议：

- 使用强随机 `SECRET_KEY`
- 设置 `PUBLIC_BASE_URL` 为 HTTPS 域名
- 通过反向代理（Nginx/Caddy）提供 HTTPS
- OAuth 回调：`https://your-domain/api/auth/oauth/{providerId}/callback`
- 云盘回调：`https://your-domain/api/storages/cloud-oauth/{platform}/callback`
- 定期备份 `DATABASE_URL` 指向的 SQLite 文件与 `STORAGE_LOCAL_ROOT`
