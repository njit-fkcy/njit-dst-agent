# njit-dst-agent

方块次元 DST 节点 Agent（当前 `dst-agent/1.1.2`）：运行在饥荒联机版专用服务器上，与 `njit-hub` 中控建立出站长连接，上报服务器状态与玩家事件，并执行白名单管理指令。

## 功能

- 出站 TLS 长连接 `www.njit-fkcy.top:24443`（`njit-hub` 网关）；首次用一次性注册码（`enroll_code`）换取长期 node token 并写回 `/etc/dst-agent/config.json`（权限 600）；
- 读取 DST 日志中的 `[DST_CENTER]` 事件（由 Mod `dst_center_bridge` 输出）并上报中控；
- 游戏内登录文件通道：监听 `Cluster_1/<分片>/save/njit_auth_req_<KU>`，经中控转官网本机账号校验接口，写 `njit_auth_res_<KU>` / `njit_auth_list`；
- 上报分片状态与资源占用，执行中控下发的 `server_commands`（`status / start / stop / restart / backup / logs / ping`）。

## 文件

- `dst_agent.py`：Agent 主程序（`VERSION = "dst-agent/1.1.2"`）；
- `mods/`：不纳入本仓库（DST Mod 源码见独立仓库 `njit-fkcy/njit-dst-center-bridge`，本地目录为源码检出位置）。

## 运行与配置

默认配置 `/etc/dst-agent/config.json`（可用环境变量 `DST_AGENT_CONFIG` 覆盖），状态与队列在 `/var/lib/dst-agent/`（`DST_AGENT_STATE` / `DST_AGENT_QUEUE`）。配置模板与部署步骤见官网统一授权控制台与 `/console/guide`。**node token、注册码等凭据只存在服务器本地，不入库。**

systemd 运行示例：`ExecStart=/usr/bin/python3 -u /opt/dst-agent/dst_agent.py`（`Restart=always`）。

## 变更留痕

所有改动同步更新本仓库、`njit-fkcy/njitmc-changelog` 的 `changes/YYYY-MM-DD.md` 与 `njit-fkcy/njitmc-website` 的 `docs/`，并按项目规则同步内网 docs。
