# 多节点运维工具箱

用一份配置生成两种客户端订阅，按实测延迟和健康状态选择入口，把异常发到自己的通知站。各部分可以单独使用。仓库还提供手机取件箱、定时加密备份、离线恢复演练和存储设备巡检。

示例使用 [RFC 5737 的文档地址](https://www.rfc-editor.org/rfc/rfc5737)和 [RFC 2606 的保留域名](https://www.rfc-editor.org/rfc/rfc2606)。它们不能连接实际服务。所有真实地址、密钥、证书和生成文件都放在仓库外。首次使用请从本地预览开始，部署前自行准备服务器、证书和域名。

## 五分钟本地试用

在项目根目录执行。需要带 `scrypt` 的 Python 3.11 或更高版本、Bash、Git、OpenSSL 3。运行全部测试还需要支持 `node:sqlite` 的 Node.js 22.13 或 24。服务器模板面向有 systemd 和 nginx 的 Linux。

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install 'PyYAML>=6' 'cryptography>=42'
python3 -B scripts/render_subscription.py scripts/regions.example.json "$HOME/vps-demo"
```

输出目录必须尚不存在。打开 `clash.yaml` 和 `shadowrocket.conf`，应能看到“东京·稳连”“东京·高速”等名称。`profile` 供订阅站读取，订阅口令只保存摘要，但节点密码仍在里面。目录权限为 0700，文件为 0600。不要分享这些文件、完整订阅网址或请求日志。

## 统一订阅

1. 将[地区样例](scripts/regions.example.json)复制到仓库外，权限设为 0600。换掉所有示例值。`token` 使用 24 至 128 位随机字母、数字、下划线或短横线。保留 `la` 和 `de`，按需加入 `jp`、`sg`、`kr` 并为可选地区提供 `ip`。每个地区填写真实的 `uuid`、`public`、`short` 和 `password`。已有其他节点可通过 `extra_proxies` 追加。
2. 在生成文件和运行服务时使用相同环境。设置 `VPS_LA_IP`、`VPS_DE_IP` 和各地区的 `VPS_LA_DOMAIN`、`VPS_DE_DOMAIN`、`VPS_JP_DOMAIN` 等。`VPS_STABLE_PORT` 默认 9445 对应 VLESS，`VPS_FAST_PORT` 默认 8445 对应 Hysteria2。服务端开通端口跳跃后，可将 `VPS_HOP_PORTS` 设为对应范围，如 `30001-40000`。按需设置 `VPS_TITLE`、`VPS_DIRECT_SUFFIXES`、`VPS_EXCLUDE_CIDRS`。工具只生成客户端配置，服务端协议需自行部署。
3. 重新生成到新目录。将 `profile` 安全安装到 `/etc/vps/subscription.json`，将上述设置及网卡名 `HKG_INTERFACE` 写入 `/etc/vps/subscription.env`。两台机器分别用 `HKG_SUB_DOMAIN` 和 `HKG_MIRROR_DOMAIN` 指定本机和镜像，两者应与主节点域名对应。
4. 参考[服务配置](deployment/hkg/hkg-domain-subscription.service)和[入口模板](deployment/hkg/subscription.nginx.conf.template)。默认代码目录为 `/opt/vps`，服务只监听本机 18082。确保服务使用的解释器已装依赖，证书覆盖入口域名，关闭订阅路径访问日志和缓存。启动时会尝试更新外部规则列表。

Clash 使用 `/s/<口令>/HKG-DE-LA.yaml`，Shadowrocket 使用 `/s/<口令>.conf`。仅通过自己的 HTTPS 站点使用。样例口令不能用于启动服务。

## Cloudflare 多入口健康切换

[定时任务](deployment/cf-edge-switcher/wrangler.toml)每分钟运行。它综合近三分钟的延迟、丢包、回源和证书状态，在候选节点持续领先时切换。更新后读回两条解析，部分写入时尝试恢复。若发现第三方修改则停止覆盖。常规切换静默，异常通知去重。

- 在独立的 D1 库执行[状态表定义](deployment/cf-edge-switcher/schema.sql)，用自己的库标识替换占位值并绑定为 `DB`。按[监测表样例](deployment/cf-edge-switcher/metrics.example.sql)接入已有采集器。每台机器使用唯一分区号 1 至 900，时间为毫秒，记录编号为分区号乘以 10 的 13 次方，再加 UTC 时间 `YYMMDDhhmmss` 对应的整数。
- 设置 `ZONE_ID`，将 `DOMAINS_JSON` 设为两个不同域名组成的数组，如 `["example.com","www.example.com"]`。各域名应只有一条 A 记录。切换目标为关闭代理、缓存 60 秒。将[节点样例](deployment/cf-edge-switcher/pool.example.json)替换为自有节点后写入 `POOL_JSON`。只设一个 `origin`，限量节点标记 `metered`，短期节点标记 `temporary` 并提供 `expiresAt`。
- 按 [Cloudflare 密钥配置说明](https://developers.cloudflare.com/workers/configuration/secrets/)单独注入 `CF_DNS_API_TOKEN`、`EDGE_STATUS_TOKEN` 和 `SERVERCHAN_SENDKEY`。仅授予指定区域所需权限。先用独立测试域名演练，再开启定时执行。
- 自备采集器和每个节点的 `GET /_ops_edge_status` 接口。检查请求头 `X-Ops-Edge-Token` 后返回 JSON。`node_id` 必须匹配节点，`timestamp` 为 90 秒内的 UTC 时间，`edge_to_origin_health_ok` 为真，`edge_to_origin_ms` 为 1 至 2999 的整数，`cert_days_left` 大于 7。限量节点还需返回 `monthly_traffic_pct` 和 `monthly_traffic_stale=false`，月用量达 70% 后退出当月候选。

## 监控告警、通知站和取件箱

为 [Gatus](https://github.com/TwiN/gatus) v5 生成带第二条告警通道的配置。先保留原通道，在测试环境验证通知和恢复消息。

```sh
python3 -B deployment/gatus/gatus_orca_config.py --input deployment/gatus/config.example.yaml --output "$HOME/gatus-demo.yaml"
python3 -B deployment/gatus/gatus_orca_config.py --input "$HOME/gatus-demo.yaml" --verify
bash deployment/notify-hub/deploy_de.sh --dry-run
bash deployment/mobile-drop/deploy_de.sh --dry-run
```

- 运行监控时注入 `SC_SENDKEY`。保持 `ORCA_ALERT_ENABLED=false`，准备好接收端后再设置 `ORCA_ALERT_WEBHOOK_URL` 并启用。可用 `bash scripts/set-gatus-orca-webhook.sh --dry-run --stdin` 从标准输入校验链接。不要把链接写进命令行。省略预览选项可能连接远端并修改服务，务必先核对 `--host`、`--port` 和 `GATUS_ORCA_KEY_DIR`。
- 通知站通过 `NOTIFY_HUB_DOMAIN`、`NOTIFY_HUB_EXPECTED_IP` 指定目标，只监听本机 18085。使用 `/etc/notify-hub/setup.token` 完成管理员初始化，妥善保存主密钥。支持个人推送、群机器人和邮件，渠道凭据加密保存。可选安装 `websockets>=13`。
- [手机取件箱](deployment/mobile-drop/README.md)通过 `MOBILE_DROP_DOMAIN`、`MOBILE_DROP_EXPECTED_IP` 指定目标，只监听本机 18086。正文和分段附件用 AES-GCM 加密保存，大小和时间等信息仍可见。使用新数据目录，旧版明文文件不能直接导入。务必保存存储密钥，更换登录口令时保留该密钥。
- 两个部署脚本都在目标机本地运行。先准备证书并检查预览，再决定是否使用 `--apply`。部署回退不能还原已删除的附件。

## 加密备份和断网恢复

备份以 Gatus 为基础。准备 `/etc/gatus/config.yaml`、`/etc/gatus/gatus.env`、`gatus.service`、[告警服务附加配置](deployment/gatus/10-orca-webhook.conf)、`/var/lib/gatus/data.db` 和站点证书及续签配置。默认读取 `/etc/nginx/conf.d/watch.conf`，可用 `BACKUP_SITES` 指定逗号分隔的配置名，省略 `.conf`。备份和恢复两端要使用一致的站点列表和 `NOTIFY_HUB_DOMAIN`。

```sh
python3 -B -m deployment.de.de_backup --dry-run
python3 -B -m deployment.de.de_backup --create --recipient /etc/vps/backup-recipient.crt
```

将接收方公用证书放在备份机，解密私钥单独离线保管。参考[服务](deployment/de/vps-backup.service)和[每日定时器](deployment/de/vps-backup.timer)，默认输出到 `/var/backups/de-services`。通知站和取件箱按安装状态识别，可用 `--require-notify-hub` 或 `--require-mobile-drop` 要求必须包含。取件箱备份含配置和数据库，不含媒体原件。请另行保存原件。

恢复机上，`ARCHIVE` 指向单次备份目录，`IDENTITY` 指向权限 0600 的普通私钥文件。先核实备份来源。仅做校验和比对无法证明发送者身份。仅向尚不存在的目录恢复。

```sh
python3 -B -m deployment.de.de_backup --verify "$ARCHIVE" --identity "$IDENTITY" --restore-to "$HOME/vps-restore"
```

也可以在可信环境预先构建镜像，再在断网机器演练。容器[禁用网络](https://docs.docker.com/engine/network/drivers/none/)，禁止拉取镜像，只读挂载密文、校验清单及私钥。解密结果留在临时内存目录，退出即销毁。超过临时空间的备份需要另行规划演练容量。

```sh
docker build -f deployment/de/Dockerfile.restore -t vps-restore:1 .
python3 -B -m deployment.de.verify_restore "$ARCHIVE" --identity "$IDENTITY"
```

## 存储设备巡检与延迟探测

- [拉取脚本](deployment/de/ds423-pull-de-backup.sh)使用 `DE_BACKUP_HOST`、`DE_BACKUP_USER`、`DE_BACKUP_PORT`、`DE_BACKUP_KEY`、`DE_BACKUP_KNOWN_HOSTS`、`DE_BACKUP_IDENTITY` 和 `DE_BACKUP_DEST`。远端使用专用只读账号。先用 `--dry-run`，正式拉取通过新鲜度与解密检查后才清理，至少保留七份。
- `bash deployment/ds423/ds423-ops-guard.sh --dry-run` 预览巡检计划。通过 `NAS_OPS_HOME` 和两组 `LA_`、`DE_` 开头的设置指定自备隧道及备份脚本。`--status` 只读查看，`--apply` 可重启隧道并启动备份。
- [服务器探针](deployment/hkg/monitor.py)支持 `units`、`server`、`external`。按需配置 `VPS_SITE`、`VPS_ENTRY_PATH`、`VPS_HEALTH_PATH`、`VPS_SSH_PORT`、`VPS_SSH_USER`、`VPS_UNITS`、`VPS_TIMERS` 和 `VPS_SUB_FILE`。外部检查需要获准连接目标。边缘节点模式支持 `jp`、`sg`、`kr`，可通过 `VPS_EDGE_UNITS` 和 `VPS_EDGE_EXTRA_PORTS` 指定需检查的服务和附加端口，多个值用空格分开。
- `python3 -B deployment/hkg/mac_latency_monitor.py summary --hours 24` 汇总已有记录。`run` 会实际探测，需先配置本机网卡、订阅、curl、ping 和 `MIHOMO_BIN`。

## 开发验证

本地服务测试需允许回环通信。取件箱测试由顶层测试在独立进程内执行。切换测试使用本地数据库和模拟接口。真实部署、容器演练、浏览器及手机验收需单独进行。

```sh
python3 -B check_repo_invariants.py
python3 -B -m unittest discover -v
node --test deployment/cf-edge-switcher/tests/*.mjs
```

按 [MIT 许可证](LICENSE)开源。改动见[版本记录](CHANGELOG.md)。
