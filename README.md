<div align="center">

![AgentX](web/public/brand.png)

# AgentX

**自主渗透测试，结论可追溯。**

自托管的多智能体安全测试平台。规划者拆解目标，工作者执行真实工具，  
每条发现均绑定到支撑它的观测记录。

![License](https://img.shields.io/github/license/Yvf3s/AgentX?color=4d8df7)

![Go](https://img.shields.io/github/go-mod/go-version/Yvf3s/AgentX?color=4d8df7)

![Platform](https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64-4d8df7)

[快速开始](#快速开始) · [工作原理](#工作原理) · [界面](#界面) · [安装](#安装) · [配置](#配置)

</div>

---

## 概述

AgentX 面向已授权的安全评估场景。给定目标后，平台自主完成目标拆解、工具调用与结果记录，  
并输出可复核的结论。

与传统扫描器加语言模型的做法相比，主要区别在于判定方式：结论不取决于模型是否声称完成，  
而取决于数据库中是否存在对应的观测记录。模型负责执行与观察，判定由平台完成。

## 工作原理

任务启动后，MainAgent 将目标拆解为若干可验证的具体目标。Planner 依据当前掌握的信息  
决定下一步探查方向，Worker 领取方向后执行——调用命令、发起请求、读取响应。  
执行结果写回后，Planner 基于新增信息决定后续动作。当不存在未覆盖方向时，任务终止。

运行过程维护两份独立记录：

**资产图**跨任务共享，记录域名、子域、IP、服务与接口及其归属关系。  
层级关系与去重由平台计算，Agent 仅提交原始观测。

**探测图**按任务隔离，记录目标、方向、事实与发现，以及它们之间的推导关系——  
某条事实源自哪个方向，某项发现由哪些事实支撑。

两份记录之间建立关联，既可回答「该接口是否经过测试、观测到什么」，  
也可回答「该结论由哪一步推导得出」。

## 界面

进入任务后，左侧列出本次运行的三个 Agent。选中任一 Agent 可查看其完整执行过程：  
每轮推理、执行的命令、返回的输出，以流式方式呈现，刷新后不丢失。

其余面板分别展示本次运行的发现、已测试资产、平台拦截的请求与最终报告。  
所有内容均取自真实记录，不由模型二次生成。

## 快速开始

```bash
git clone https://github.com/Yvf3s/AgentX.git
cd AgentX
cp .env.example .env
docker compose -f docker-compose.prod.yml --env-file .env up -d --build
```

访问 <http://127.0.0.1:8787> 。首次访问自动建立本地操作员会话，无需注册。

`.env` 中需填写数据库密码与模型接口地址、密钥。

## 安装

### Docker

使用上方命令即可。同一份 Dockerfile 同时支持 amd64 与 arm64。

### 从源码构建

```bash
cp .env.example .env
make dev-db          # 启动 PostgreSQL
make migrate-up      # 应用数据库迁移
make web-build       # 构建前端
go run ./cmd/agent serve --addr 127.0.0.1:8787
```

### 指定目标架构

```bash
make docker-build            # 跟随本机架构
make docker-build-amd64
make docker-build-arm64
```

## 配置

全部配置项通过环境变量提供，`.env.example` 内含完整列表与说明。常用项如下：

| 变量                         | 说明                                 |
| -------------------------- | ---------------------------------- |
| `DATABASE_URL`             | 数据库连接串                             |
| `LLM_PROVIDER`             | 接口类型，`openai-compat` 或 `anthropic` |
| `LLM_BASE_URL`             | 模型接口地址                             |
| `LLM_MODEL`                | 模型名称                               |
| `LLM_API_KEY`              | 接口密钥，不应提交至版本库                      |
| `LLM_MAX_COST_USD_PER_RUN` | 单次运行的费用上限                          |
| `AGENT_MAX_ROUNDS`         | 单次运行的轮次上限                          |
| `AGENT_TIMEOUT`            | 单次运行的时间上限                          |
| `AGENT_SHELL_UNRESTRICTED` | 允许执行任意命令，默认关闭                      |
| `SCOPE_ALLOWED_TARGETS`    | 部署级允许目标，留空表示不额外限制                  |
| `SKILLS_ROOT`              | 技能目录                               |

### 命令行

```bash
agentx migrate up                    # 应用数据库迁移
agentx migrate status                # 查看当前迁移版本
agentx doctor                        # 自检环境、配置与数据库
agentx run --goal "..."              # 执行单次运行，不启动界面
agentx serve --addr 127.0.0.1:8787   # 启动界面
agentx healthcheck                   # 探测本地实例状态
agentx version
```

审批授权仅通过命令行提供，界面不提供该入口。授权属操作员决策，不宜简化为网页操作。

## 技能

技能位于 `skills/` 目录，每项技能包含一个 `SKILL.md` 及相关附件。  
支持在界面中新增、修改、删除，也支持以 zip 包导入。

## MCP

平台可以接入外部 MCP 服务器，把它们的工具交给 Agent 使用。界面在「MCP」页。

接入时填写启动命令与参数，然后分配 Agent——只有被分配的 Agent 能调用该服务器的工具。
空分配表示没人能用，不是所有人。保存后点「探测」可以验证命令是否真的能跑起来，
不必等到运行失败才发现命令写错。

工具列表不落库。服务器升级后它的工具会变，缓存下来就是过期契约，所以每次连接时重新发现。

**镜像需要 Node 与浏览器。** Playwright MCP 是 `npx @playwright/mcp`，
而浏览器不预装则首次调用会现场下载 Chromium，耗时数分钟并让握手超时。
含这些依赖的构建：

```bash
docker build --build-arg MIRROR=http://mirrors.tuna.tsinghua.edu.cn/debian \
             --build-arg WITH_TOOLS=1 -t agentx:mcp-full .
```

`MIRROR` 是 Debian trixie 源的问题，`WITH_TOOLS` 缺了会没有 iptables，
entrypoint 的出网白名单会拒绝启动。两个参数都不可省。

## 授权范围

**本工具用于攻击性安全测试，仅适用于自有系统或已获得明确授权的目标。**

每个任务的目标即为其授权边界。目标可在界面填写，也可仅写入任务描述，  
由服务端解析得出，该步骤不经过模型。端口计入目标范围，填写 `http://h:13539/`  
即表示授权 13539 端口。

`SCOPE_ALLOWED_TARGETS` 用于部署层面的额外约束，例如将整套环境限定在已知目标范围内。

## 测试

```bash
make check              # 格式、静态检查、编译、单测、基线、依赖审计
make test-integration   # 真实 PostgreSQL 集成测试（需先 make dev-db）
make test-race          # 并发相关包的 Race 检查
```

集成测试跑在真实数据库上，覆盖 API 契约、图结构约束、事务行为与证据链。
CI 会额外执行 `govulncheck`。

## 参与贡献

欢迎提 issue 和 PR。改动前请先读 [CONTRIBUTING.md](CONTRIBUTING.md)：
涉及数据库 schema、公共接口或安全策略的改动需要先讨论。

安全问题请按 [SECURITY.md](SECURITY.md) 私下报告，不要开公开 issue。

## 许可

MIT，详见 [LICENSE](LICENSE)。

按现状提供，不附带任何担保。使用产生的一切后果由使用者承担。
