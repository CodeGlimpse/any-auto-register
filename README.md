# Any Auto Register

<p align="center">
  <a href="https://linux.do" target="_blank">
    <img src="https://img.shields.io/badge/LINUX-DO-FFB003?style=for-the-badge&logo=linux&logoColor=white" alt="LINUX DO" />
  </a>
</p>

> ⚠️ 免责声明：本项目仅供学习与研究使用，不得用于任何商业用途。使用本项目所产生的一切后果由使用者自行承担。

多平台账号自动注册与管理系统，支持插件化扩展、Web UI 管理、批量注册、状态同步，以及本地 Turnstile Solver 自动拉起。

## 目录

- [项目简介](#项目简介)
- [当前界面与实际平台展示](#当前界面与实际平台展示)
- [功能特性](#功能特性)
- [界面预览](#界面预览)
- [技术栈](#技术栈)
- [环境要求](#环境要求)
- [ChatGPT 专项能力](#chatgpt-专项能力)
- [邮箱服务支持](#邮箱服务支持)
- [快速开始](#快速开始)
- [Docker 部署](#docker-部署)
- [插件与外部依赖](#插件与外部依赖)
- [常见问题排查](#常见问题排查)
- [项目结构](#项目结构)
- [Electron 开发说明](#electron-开发说明)
- [用户讨论群](#用户讨论群)
- [赞助商目录](#赞助商目录)
- [打赏博主](#赞助支持)
- [Star History](#star-history)
- [License](#license)

## 项目简介

本项目基于 [lxf746/any-auto-register](https://github.com/lxf746/any-auto-register.git) 二次开发

## 当前界面与实际平台展示

根据当前前端代码与界面，**左侧“平台管理”菜单默认显示的平台**为：

- ChatGPT
- Grok
- Kiro (AWS Builder ID)
- OpenBlockLabs
- Trae.ai



## 功能特性

- **多平台账号注册与管理**：统一的账号列表、详情、导入、导出、删除、批量操作
- **多执行器模式**：纯协议、无头浏览器、有头浏览器
- **多邮箱服务接入**：支持内置、第三方、自建 Worker 邮箱等多种方案
- **验证码支持**：YesCaptcha、本地 Turnstile Solver（Camoufox）
- **代理能力**：代理池轮询、代理状态维护、注册过程代理接入
- **批量注册**：支持注册数量、并发数、每个账号启动延迟设置
- **实时日志**：前端实时查看注册日志
- **任务历史管理**：支持历史记录查看与批量删除
- **插件化扩展**：可按需接入外部服务和独立管理端

## 界面预览

### 仪表盘

![仪表盘](docs/images/dashboard.png)

### 全局配置 / 插件管理

![全局配置 / 插件管理](docs/images/settings-integrations.png)

## 技术栈

| 层级 | 技术 |
| --- | --- |
| 后端 | FastAPI + SQLite（SQLModel） |
| 前端 | React + TypeScript + Vite |
| HTTP | curl_cffi |
| 浏览器自动化 | Playwright / Camoufox |

## 环境要求

- Python 3.12+
- Node.js 18+
- Conda（推荐）
- Windows（推荐直接使用仓库内启动脚本）

## ChatGPT 专项能力

当前版本里，**ChatGPT 是功能最完整的平台之一**，不仅支持注册，还支持 Token 生命周期管理、状态探测和外部系统同步。

### 1. ChatGPT Token 方案切换

前端当前提供两种 ChatGPT 注册模式：

- **有 RT**（默认推荐）
  - 走新 PR 链路
  - 产出 **Access Token + Refresh Token**
- **无 RT**（兼容旧方案）
  - 走旧链路
  - 仅产出 **Access Token / Session**
  - 依赖 RT 的后续能力可能不可用

这项切换在以下位置都能看到：

- 注册任务页
- ChatGPT 平台注册弹窗



### 4. ChatGPT 批量状态同步与补传

在 ChatGPT 平台列表顶部，当前还有两类批量能力：

- **状态同步**
  - 同步所选账号本地状态
  - 同步所选账号 CLIProxyAPI 状态
  - 或对当前筛选结果批量执行
- **补传远端未发现**
  - 补传远端未发现的 auth-file
  - 支持“当前筛选范围”或“当前所选账号”两种作用范围

## 邮箱服务支持

根据当前注册页实际配置项，项目支持以下邮箱服务：

| 服务名称 | 标识 | 说明 |
| --- | --- | --- |
| LuckMail | `luckmail` | 可免费领取用于测试，且**每天签到还能继续领取邮箱** |
| MoeMail | `moemail` | 默认常用方案，自动注册账号并生成邮箱 |
| TempMail.lol | `tempmail_lol` | 临时邮箱方案，部分地区可能需要代理 |
| SkyMail (CloudMail) | `skymail` | 通过 API / Token / 域名使用 |
| YYDS Mail / MaliAPI | `maliapi` | 支持域名与自动域名策略 |
| GPTMail | `gptmail` | 基于 GPTMail API 生成临时邮箱并轮询邮件，支持已知域名时本地拼装随机地址 |
| DuckMail | `duckmail` | 临时邮箱方案 |
| Freemail | `freemail` | 自建邮箱服务 |
| Laoudo | `laoudo` | 固定邮箱方案 |
| CF Worker | `cfworker` | Cloudflare Worker 自建邮箱 |

### Kiro 邮箱说明

Kiro 当前风控较严格，邮箱方案会显著影响成功率。当前项目内也保留了这条重点提示：

- **自建邮箱成功率：100%**
- **项目内置临时邮箱成功率：0%**

因此进行 **Kiro (AWS Builder ID)** 注册时，建议优先使用**自建邮箱**。

## 快速开始

### 1. 创建并激活 Conda 环境

```bash
conda create -n any-auto-register python=3.12 -y
conda activate any-auto-register
```

### 2. 安装后端依赖

```bash
pip install -r requirements.txt
```

### 3. 安装浏览器相关依赖

```bash
python -m playwright install chromium
python -m camoufox fetch
```

### 4. 安装并构建前端

```bash
cd frontend
npm install
npm run build
cd ..
```

构建完成后，静态资源输出到：

```text
./static
```

### 5. 启动项目

#### Windows 推荐方式

PowerShell：

```powershell
.\start_backend.ps1
```

CMD：

```bat
start_backend.bat
```

#### 手动启动

```bash
conda activate any-auto-register
python main.py
```

启动后默认访问：

```text
http://localhost:8000
```

### 初始化管理后台

管理 API 在创建管理员前拒绝访问，不能从浏览器设置初始密码或关闭认证。在项目根目录、使用后端的 Python 环境且确认使用同一数据库时，执行：

```bash
python -m scripts.init_admin
```

Docker Compose 部署请在运行中的容器内交互执行 `docker compose exec app python -m scripts.init_admin`，以使用正常挂载的数据库。密码通过本机交互输入，不放在命令行参数或 URL。管理员密码至少需 12 个字符；已配置密码的安装不需要重新初始化，原密码在首次成功登录（启用 2FA 时需完成验证）后会升级哈希。旧令牌会失效；修改密码或 2FA 后也须重新登录。更改双因素设置须再次输入管理员密码，关闭时还须提供现有验证器的验证码；已启用的验证器不能直接覆盖。用于管理员登录、绑定或关闭验证器的验证码只能成功使用一次；如果仍显示相同验证码，请等待应用刷新。校时错误会影响双因素认证，建议使用自动同步的主机和设备时钟（主机时间大幅回拨会暂时拒绝过旧的验证码）。丢失现用验证器时，网页不会提供跳过验证的入口；管理员会话撤销命令也不会重置验证器。网页退出会撤销当前会话。管理员双因素登录在每次输入密码后签发一个临时验证；该验证最多允许 5 次错误的验证码提交，用完后必须重新输入密码。此限制针对单次临时验证，不是账号全局登录限流。若在其他设备忘记退出，可在「设置 → 安全 → 管理员会话」重新输入密码，撤销其他会话和待验证登录，不影响当前会话。

### 可选：管理员会话闲置过期

设置环境变量 `APP_ADMIN_IDLE_SECONDS` 后重启，按秒设置闲置期限；默认 `0` 关闭，允许范围为 `120` 到 `86400`。例如 `1800` 约为 30 分钟。Docker Compose 可在项目的 `.env` 中设置该变量并重新创建应用容器。开启后，仅成功认证的管理 API 请求计为活动，不改变原有 7 天绝对有效期或临时双因素验证的期限；长期打开页面也不能保证不中断。为减少 SQLite 写入，活动时间最多每 60 秒更新一次（短时限最多每四分之一时限更新一次），因此会话可能比设定早一个更新间隔到期。启用时，旧会话若没有记录活动时间，按签发时间判断，可能需要重新登录。

### 查看本机管理员安全记录

在服务主机上使用同一 Python 环境和数据库，运行 `python -m scripts.admin_security_events --limit 20`。Docker Compose 可在容器内运行 `docker compose exec app python -m scripts.admin_security_events --limit 20`。记录仅包括成功完成的管理员初始化、登录、会话撤销、密码和双因素设置变更，只存事件类型和 UTC 时间，不存密码、令牌、验证码、IP 或设备信息。记录自升级后开始，保留最近 200 条，不会补录历史，也不能替代独立的防篡改审计。

本机安全自检可运行 `python -m scripts.admin_security_check`（`--json` 输出便于巡检）。Docker Compose 可在容器内运行 `docker compose exec app python -m scripts.admin_security_check`。命令只读检查管理员会话闲置期限配置是否有效、管理员密码哈希类型、是否配置双因素、会话与审计表、当前终端的监听地址配置，以及 POSIX 下数据库主文件及现有 SQLite WAL、SHM、回滚日志的权限位，以及数据库所在目录是否允许组或其他用户写入，不输出配置原值或数据库路径。退出码 `0` 表示检查项符合预期，`1` 表示有待核查项，`2` 表示数据库不可用。它不会验证实际监听端口、Nginx 反代、容器宿主机端口、上层目录或文件 ACL；Compose 内部监听所有接口并不代表宿主机已公开管理端口。若仅检查文件权限，可用 `--filesystem-only`：只读取当前文件元数据，不连接 SQLite，不会触发 WAL 协调；未观察到的辅助文件会显示 `not_present`，Windows ACL 显示 `not_checked`。若 `admin_idle_timeout` 显示 `invalid_configuration`，请在与应用相同的运行环境中将 `APP_ADMIN_IDLE_SECONDS` 设为 `0` 或 `120` 至 `86400` 之间的整数；检查不会显示原始值。若 `totp` 显示 `invalid_configuration`，说明当前保存的验证器配置不可用：登录不会绕过两步验证，命令只提示状态，不会显示或重写密钥。当显示 `legacy_sha256` 时，已有管理员完成一次正常登录后会升级密码哈希。

### 从本机紧急撤销所有管理员会话

如果怀疑浏览器令牌泄漏，且无法使用网页安全设置，可在有权访问数据库的服务主机终端运行 `python -m scripts.revoke_admin_sessions --database /path/to/account_manager.db`。Compose 默认卷可在容器中用 `docker compose exec app python -m scripts.revoke_admin_sessions --database /runtime/account_manager.db`。请先确认文件是当前服务使用的数据库，并在交互式终端按提示输入 `REVOKE ALL ADMIN SESSIONS` 确认。命令不会创建数据库、不会修改密码或双因素设置，只撤销现有管理员会话和待验证登录，并写一条本机审计记录。正在处理的请求不能被追回，新的合法登录仍可建立会话；若怀疑密码也已泄漏，应另行更改密码。

在 Linux 和其他 POSIX 系统上，新建的普通 SQLite 数据库文件默认只允许所属用户读写（`0600`，包括 Compose 默认数据卷）。升级不会修改现有数据库或备份的权限，请用本机安全自检发现待处理项，再由主机管理员核对运行账号、共享权限及相关 SQLite 辅助文件。Windows 使用 ACL，自定义 SQLite URI 的权限由部署方管理。

运行在主机上时默认只监听 `127.0.0.1`；Compose 在容器内部监听、宿主机仅发布 `127.0.0.1:8000`。自行使用 Docker 运行也应明确限制宿主机端口发布，例如 `-e HOST=0.0.0.0 -p 127.0.0.1:8000:8000`。不要直接公开管理端口。账号 CSV 只包含元数据；历史导出和已有数据库备份不受此更改影响，仍应作为敏感数据保护。


> 如果你已经执行过 `npm run build`，前端会由 FastAPI 直接托管，因此访问的是 `8000`，不是 `5173`。

### 本地验证管理员安全功能

用 Python 3.12 创建独立测试环境。只安装管理员测试需要的依赖；无需安装应用运行依赖、启动服务或连接已有数据库。测试通过进程内 HTTP 客户端和 pytest 临时 SQLite 文件运行。

```bash
test_env="$(mktemp -d)"
python3.12 -m venv "$test_env/venv"
"$test_env/venv/bin/python" -m pip install -r requirements-admin-test.txt
DATABASE_URL=sqlite:// PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
  "$test_env/venv/bin/python" -m pytest -q \
  tests/test_admin_defense.py tests/test_admin_diagnostic_path_errors.py \
  tests/test_admin_security_check.py tests/test_private_admin_database.py \
  tests/test_init_admin_hidden_input.py tests/test_revoke_admin_sessions_cli.py
```

这是独立的本地验证命令，不要在生产环境中运行，也不要改成部署使用的数据库地址。文件权限测试检查 POSIX 权限位，不验证 Windows ACL。

## Windows 启动脚本说明

仓库内已提供以下脚本：

- `start_backend.bat`
- `start_backend.ps1`
- `stop_backend.bat`
- `stop_backend.ps1`

这些脚本会强制使用 `any-auto-register` 环境启动/停止后端，可避免以下常见问题：

- 后端能启动，但 Solver 没有拉起
- `ModuleNotFoundError: quart`
- 前端中 Turnstile Solver 一直显示“未运行”

停止服务时可执行：

PowerShell：

```powershell
.\stop_backend.ps1
```

CMD：

```bat
stop_backend.bat
```

默认会停止：

- 后端端口：`8000`
- Solver 端口：`8889`

## 前端开发模式

适合调试 React 页面时使用。

### 终端 1：启动后端

```powershell
.\start_backend.ps1
```

### 终端 2：启动 Vite

```bash
cd frontend
npm run dev
```

访问地址：

```text
http://localhost:5173
```

Vite 会将 `/api` 请求代理到本地后端 `http://localhost:8000`。

## Turnstile Solver 说明

### 自动启动

本地 Turnstile Solver 会在 FastAPI 后端启动时自动拉起，默认地址：

```text
http://localhost:8889
```

前端“全局配置 → 验证码 → Turnstile Solver”显示的是**后端检测结果**，因此：

- 后端未启动 → 前端显示“未运行”
- 后端已启动但不在正确 conda 环境 → Solver 可能启动失败

### 手动启动 Solver

```bash
conda activate any-auto-register
python services/turnstile_solver/start.py --browser_type camoufox --port 8889
```

### Solver 日志

如启动失败，可查看：

```text
services/turnstile_solver/solver.log
```

## Docker 部署

仓库根目录已提供：

- `Dockerfile`
- `docker-compose.yml`

默认部署内容包括：

- FastAPI 后端
- 已构建的前端静态资源
- SQLite 数据库持久化目录 `./data`
- 随后端自动拉起的本地 Turnstile Solver

### 启动

```bash
docker compose up -d --build
```

首次构建会额外下载 Python 依赖、Playwright Chromium 和 Camoufox，因此耗时会明显更长。

当前 Dockerfile 已改为通过固定直链安装 Camoufox，以避免构建时访问 GitHub Releases API 触发匿名限流。

### 访问

```text
http://localhost:8000
```

### 停止

```bash
docker compose down
```

### 查看日志

```bash
docker compose logs -f app
```

### 数据持久化

容器默认使用：

```text
DATABASE_URL=sqlite:////app/data/account_manager.db
```

宿主机会挂载到：

```text
./data
```

### 常用环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | FastAPI 默认监听地址；Compose 仅在容器内部覆盖为 `0.0.0.0` |
| `PORT` | `8000` | FastAPI 监听端口 |
| `DATABASE_URL` | `sqlite:////app/data/account_manager.db` | SQLite 数据库地址 |
| `APP_ENABLE_SOLVER` | `1` | 是否自动启动本地 Solver，设为 `0` 可禁用 |
| `SOLVER_PORT` | `8889` | Solver 监听端口 |
| `LOCAL_SOLVER_URL` | `http://127.0.0.1:8889` | 后端访问 Solver 的地址 |

如需传入 `SMSTOME_COOKIE`、`OPENAI_*` 等配置，可直接写入仓库根目录 `.env` 文件，`docker compose` 会自动注入到容器环境中。

### Camoufox 构建参数

如需覆盖上游版本，可在构建时指定：

```bash
CAMOUFOX_VERSION=135.0.1 CAMOUFOX_RELEASE=beta.24 docker compose build app
```

### Docker 使用建议

- 当前 Docker 镜像主要覆盖主应用和本地 Turnstile Solver
- `grok2api`、`CLIProxyAPI`、`Kiro Account Manager` 的自动安装/拉起逻辑仍偏向宿主机环境
- 若依赖 `conda`、Go 或 Windows 可执行文件，不建议直接在当前 Linux 容器中启动这些插件
- 如果你只需要 Web UI、账号管理、任务调度和本地 Solver，当前 Compose 配置可直接使用

## 插件与外部依赖

### 临时邮箱方案来源

项目支持 Cloudflare Worker 自建临时邮箱，当前使用方案来源于：

- <https://github.com/dreamhunter2333/cloudflare_temp_email>

### 外部插件 Git 地址

项目当前支持按需安装/启动以下外部组件：

| 项目 | 用途 | Git 地址 |
| --- | --- | --- |
| CLIProxyAPI | CPA / 代理池管理服务 | `https://github.com/router-for-me/CLIProxyAPI.git` |
| grok2api | Grok token 管理、回填、聊天/API 服务 | `https://github.com/chenyme/grok2api.git` |
| kiro-account-manager | Kiro 账号管理相关插件 | `https://github.com/hj01857655/kiro-account-manager.git` |

插件页中的 **“安装最新版 / 更新到最新版”** 会同步仓库最新代码，且已支持 **卸载**（会先停止服务，再删除本地插件目录）。
默认按 **最新 semver tag** 更新；你也可以在“设置 → 插件 → 安装/更新策略”切回 **分支 HEAD** 模式。

如果你后续要改成 `ghproxy`、`gitclone`、企业 Git 镜像或其他代理地址，需要同步修改：

```text
services/external_apps.py
```

## 常见问题排查

### 1. 前端里 Turnstile Solver 显示“未运行”

先检查后端是否正常启动：

```bash
curl http://localhost:8000/api/solver/status
```

正常返回示例：

```json
{"running":true}
```

如果 `8000` 端口都访问不到，说明问题在后端，而不是 Solver 本身。

### 2. 出现 `ModuleNotFoundError: quart`

说明当前启动后端的 Python 不是 `any-auto-register` 环境，请改用：

```powershell
.\start_backend.ps1
```

或：

```bat
start_backend.bat
```

### 3. 如何确认当前 Python 是否正确

```bash
python -c "import sys; print(sys.executable)"
```

输出应类似：

```text
D:\miniconda\conda3\envs\any-auto-register\python.exe
```

### 4. Solver 能打开，但状态仍然异常

检查以下两个地址：

```text
http://localhost:8000/api/solver/status
http://localhost:8889/
```

如果第二个能打开、但第一个不通，问题就在后端，不在 Solver。

### 5. 端口被占用

如果启动时报 `WinError 10048`，先执行：

```powershell
.\stop_backend.ps1
```

然后重新启动：

```powershell
.\start_backend.ps1
```

## 项目结构

```text
any-auto-register/
├── api/
├── core/
├── docs/
├── electron/
├── frontend/
├── platforms/
├── services/
│   ├── solver_manager.py
│   └── turnstile_solver/
├── static/
├── tests/
├── main.py
├── requirements.txt
├── docker-compose.yml
├── Dockerfile
├── start_backend.bat
├── start_backend.ps1
├── stop_backend.bat
└── stop_backend.ps1
```

## Electron 开发说明

Electron 开发模式不会自动启动 Python 后端。

请先在项目根目录启动：

```powershell
.\start_backend.ps1
```

然后再运行 Electron。

## 用户讨论群

- QQ群：**1065114376**（any-auto-register 注册机用户讨论群）

## 赞助商目录

感谢以下朋友与伙伴对 any-auto-register 的支持。

| Logo | 名称 | 介绍 | 官网 |
| --- | --- | --- | --- |
| <a href="https://gzxsy.vip" target="_blank"><img src="frontend/public/gzxsylogo.jpg" alt="星思研中转站" width="140" /></a> | 星思研中转站 | 为 Claude Code、Codex 等模型调用场景提供稳定中转与配套服务，适合需要高可用接口、便捷接入和持续交付支持的开发者与团队。可前往官网了解最新方案。 | [https://gzxsy.vip](https://gzxsy.vip) |
| <a href="https://ai.xiaoye.io/" target="_blank"><img src="frontend/public/xiaoyelogo.jpg" alt="小野API中转站" width="140" /></a> | 小野API中转站 | 为 Claude Code、Codex 等模型调用场景提供稳定中转与配套服务，适合需要高可用接口、便捷接入和持续交付支持的开发者与团队。可前往官网了解最新方案。 | [https://ai.xiaoye.io/](https://ai.xiaoye.io/) |

## 赞助支持

如果这个项目对你有帮助，欢迎赞助支持项目继续维护与更新。

![打赏码](docs/images/dashang.JPG)

## Star History

<a href="https://www.star-history.com/?repos=zc-zhangchen%2Fany-auto-register&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/image?repos=zc-zhangchen/any-auto-register&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/image?repos=zc-zhangchen/any-auto-register&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/image?repos=zc-zhangchen/any-auto-register&type=date&legend=top-left" />
 </picture>
</a>

## License

MIT License — 仅供学习研究，禁止商业使用。
