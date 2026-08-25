# Loomy

基于 Excalidraw 的协作白板：无限画布、实时协同、多租户工作区。后端为 FastAPI + Redis pub/sub，前端为 React + Vite。

---

## 项目结构

```text
loomy/
├── api/app/                 # FastAPI 后端（含 Dockerfile、Alembic 迁移）
├── apps/frontend/           # React 前端（Vite 构建，Nginx 静态托管）
├── docker-compose.yml       # Docker Desktop 一键编排
└── LICENSE
```

---

## 启动指引

项目已 Docker 化，可用 Docker Desktop 一键拉起全部依赖与服务。

### 1. 本地执行编排构建

请确保已安装 [Docker Desktop](https://www.docker.com/products/docker-desktop/)。

```bash
# 1. 切换至项目根目录
cd loomy

# 2. 一键编译与拉起服务（后台常驻）
docker compose up -d --build
```

### 2. 访问应用

构建完成后，在浏览器打开：

- 前端：👉 [http://localhost:8080](http://localhost:8080)
- API / Swagger：👉 [http://localhost:8000/docs](http://localhost:8000/docs)

### 3. 首次使用

在登录页注册账号后，创建工作区并打开白板即可开始使用。  
OAuth（GitHub / Google）为可选能力；本机一键启动默认不启用，使用邮箱密码注册即可。

### 4. 常用命令

```bash
# 查看运行状态
docker compose ps

# 查看日志
docker compose logs -f

# 停止并移除容器（数据卷保留）
docker compose down

# 停止并清除数据卷（数据库/Redis/MinIO 一并清空）
docker compose down -v
```

### 5. 端口一览

| 服务 | 地址 |
| :--- | :--- |
| 前端 UI | `http://localhost:8080` |
| API | `http://localhost:8000` |
| PostgreSQL | `localhost:15432` |
| Redis | `localhost:6379` |
| MinIO API / Console | `http://localhost:9000` / `http://localhost:9001` |

本地开发默认账号（仅容器内）：Postgres `postgres/postgres`，MinIO `minioadmin/minioadmin`。

---

## 核心特性

- **无限画布** — 基于 Excalidraw 的形状、便签、箭头与连接线
- **工作区与看板** — 多租户工作区、收藏与最近访问
- **实时协作** — WebSocket + Redis pub/sub 同步画布与光标
- **成员与邀请** — 工作区邀请、成员管理
- **认证** — 邮箱密码（bcrypt）；可选 GitHub / Google OAuth
- **主题与多语言** — 亮色 / 暗色 / 柔和主题；英 / 阿塞拜疆 / 俄

---

## 技术栈

| 层级 | 技术 |
| :--- | :--- |
| 后端 | Python 3.12、FastAPI、SQLAlchemy、Alembic、uv |
| 前端 | React、TypeScript、Vite、Tailwind CSS、Excalidraw、Zustand |
| 基础设施 | PostgreSQL 17、Redis 7、MinIO（S3 兼容） |

---

## 本地源码开发（可选）

若不用 Docker 跑前后端，仅用 Compose 起依赖：

```bash
docker compose up -d postgres redis minio
```

然后分别在 `api/app/`、`apps/frontend/` 按各自 `.env.example` 配置并启动（需本机 Python 3.12+ / Node.js 22+）。

---

**说明**：本仓库为私有演示 / 定制版本。默认 Docker 配置仅适用于本机开发，请勿将默认密钥直接用于生产环境。
