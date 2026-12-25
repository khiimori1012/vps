# 手机私密取件箱

将成品暂存到个人取件箱，手机端复制标题和带话题的正文，再通过系统分享面板保存原图或视频。发布只在手机应用里手动完成。

## 从电脑推送

Node 20 以上，无需安装包。使用受控的临时环境变量 MOBILE_DROP_TOKEN 注入上传密钥，不写入文件、命令历史、工单、截图或日志。工具只读已有配置，默认路径 ~/.config/mobile-drop/config.json，另可用 --config 或 MOBILE_DROP_CONFIG 指定。要求本人持有、权限 0600、普通文件。配置只需站点地址。

```json
{"baseUrl":"https://drop.example.com"}
```

兼容旧配置中的 uploadToken 字段。可分别用 MOBILE_DROP_URL 和 MOBILE_DROP_TOKEN 覆盖。已有的配置文件仍会检查权限。只接受 HTTPS 地址，测试时额外允许本机 http://127.0.0.1 加端口。上传不跟随重定向。以下示例从本目录执行，仅在获准启用目标站后使用。

```sh
node cli/mobile-drop.mjs push --title "海边散步" --body-file ./xhs-body.txt \
  --media ./01.png --media ./02.jpg --platform xhs --slug coast --ttl-days 7 --json
node cli/mobile-drop.mjs push --title "落日" --body "今天的海岸 #日落" \
  --media ./clip.mp4 --cover ./cover.png
```

也可以把 cli/mobile-drop.mjs 软链成 mobile-drop。正文和正文文件二选一。成功默认只输出私密链接，加 --json 输出完成回执。链接持有人可查看和归档这一包，请勿将输出送进共享日志。上传错误非零退出，并尽力删除未完成包。

## 手机上取件

私密链接直接打开单包。图片按顺序准备，超过 9 张分两次。视频超过 15 MiB 需先点下载，再点绿色按钮唤起系统分享。用户仍需选择「存储图像」或「存储视频」。不支持文件分享的浏览器可以改用 Safari，或点开单图长按、单独下载。归档可以撤销，归档不延长保存时间。

访问 / 首次需要独立口令，浏览器记住 30 天。列表通过会话专属 /api/ui/drops/<id> 读取详情、原件和归档状态，不导出分享令牌。删除需登录或使用上传密钥。删除和过期会阻止后续请求，已下载或浏览器已缓存的副本不能收回。

## 加密与换口令

服务使用独立的随机存储密钥，逐字段加密标题、正文、平台和短名称。附件分成 64 KiB 的块，每块使用 AES-256-GCM 加密并校验，可直接读取所需的字节范围。文件大小、类型、时间、状态和内容摘要仍可见。服务端能够解密，拥有取件链接的人可以查看内容。请使用 HTTPS，关闭访问日志。

安装器生成的口令和上传凭据只在首次安装或轮换时显示。轮换保留存储密钥。丢失该密钥会导致旧内容无法解密。此版本要求全新数据目录，不能直接读取旧版明文文件。

## 运行与接口

服务端需要带 SQLite、scrypt 的 Python 3.11+ 和 cryptography。程序读取 CREDENTIALS_DIRECTORY 中的 secrets.json，数据目录默认 /var/lib/mobile-drop，可用 MOBILE_DROP_DATA 指定隔离测试目录。默认全站上限 1536 MiB，可设 MOBILE_DROP_QUOTA_BYTES，保留宿主机 2048 MiB。每包总计最多 180 MiB，含封面。单张不超过 20 MiB，限 18 张，或单个 MP4/MOV 加可选图片封面。默认 7 天，整数 1 到 30 天有效。

1. POST /api/v1/drops 提交 JSON 中的 title、body、kind（images 或 video），可带 platform、slug、ttlDays。取得 id、shareToken、url、expiresAt。所有上传及删除请求均需 Authorization 请求头，格式为 Bearer 加空格和上传密钥。
2. POST /api/v1/drops/<id>/media?role=item&order=0&filename=01.png 上传原始字节，带 Content-Length 和 application/octet-stream。封面用 role=cover。白名单校验只识别文件类型和签名，不做完整解码。服务端仅用 UUID 命名，64 KiB 一块，完成后原子改名。
3. POST /api/v1/drops/<id>/finalize 转入可取状态。命令自动通过 X-Share-Token 请求头送回第一步的 shareToken，以便服务重启后仍能确认并返回原地址。每包独立随机 256 位，数据库只保留 SHA-256。兼容同一进程中不带此头的旧式完成请求，未完成包的临时值仅留在内存，完成、删除或下次创建时清除已结束或超时项。重启后如未传回会返回 409，补上请求头再试。DELETE /api/v1/drops/<id> 删除。换密不改变已完成的私密链接。
4. 流式传输开始前预留位置和容量，登记成功后转入实际占用，失败撤销。在途文件单独上锁，慢传不占用全站写锁。最大 16 个连接，其中同时上传至多 12 个。未释放的过期媒体仍计入容量。每 6 小时清理过期媒体、超过 30 分钟未完成的包和孤立文件。删除记录保留 30 天。进行中的上传会拒绝同包删除或完成操作。回环开发时设置 MOBILE_DROP_ORIGIN 为实际 http://127.0.0.1:端口，默认只信任正式站点。

## 安装与恢复边界

- deploy_de.sh 默认 --dry-run，不写入。--status 只查看。在目标服务器本机设置 MOBILE_DROP_DOMAIN 和 MOBILE_DROP_EXPECTED_IP，核对后执行 --apply。先单独准备独立域名与证书及续签，脚本不操作 DNS 或签发证书。80 端口留校验路径，其他请求转 HTTPS。续签钩子仅针对该域名。实际部署前还需确认目标机监听状态。
- 仅监听 127.0.0.1:18086。服务账号 mobiledrop 无登录权限，程序在 /opt/mobile-drop，数据 0700，凭据 /etc/mobile-drop/secrets.json 由 root 持有，0600，通过 LoadCredential 读取。首次初始化或 --rotate --apply 只在受控交互终端输出一次上传密钥和列表口令。禁止终端录制、重定向或管道。部署不写明文回执，换密后更新临时环境变量。
- 安装前在 /root/mobile-drop-backup 保存当前程序、配置、凭据摘要、会话签名密钥和启停状态。--rollback --apply 先核对清单、文件指纹与权限，再恢复最近快照及原启用和运行状态，首次安装回滚时撤下站点。独立用户、数据目录和已申请的证书会保留。回滚不恢复已删媒体。启用前核实续签钩子未与主机现有钩子重复。
- 冷备脚本自动识别取件站配置，使用 SQLite 在线快照，不收录媒体或明文回执。仅有数据库而未明确撤站时拒绝备份。首次回退会在 /root/mobile-drop-backup/withdrawn 标记已撤站，创建或解密验证时加 --require-mobile-drop 可强制包含本站。恢复仅含元数据与配置，缺失原件需重新推送。恢复文件统一 0600，正式启用前按安装目录恢复属主、服务权限及钩子执行位。不要把已还原的只含元数据的库当作完整可发素材。
- 取舍参考 [Gokapi](https://github.com/Forceu/Gokapi) 的到期清理。完整网盘不能直接表达分块复制和多图、视频同屏取件，因此沿用通知站的部署隔离方式，并用 [SQLite 在线快照](https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.backup) 与[点击时的系统分享](https://developer.mozilla.org/en-US/docs/Web/API/Navigator/share)。

## 本地验证

```sh
python3 -B -m unittest discover -s tests -v
bash deploy_de.sh --dry-run
node tests/browser.mjs
```

测试用支持 scrypt 的 Python、Node 20+。仓库入口会寻找原生支持的解释器，必要时通过 MOBILE_DROP_PYTHON 指定路径，不能用时会明确跳过并需另跑。浏览器测试另需本地 playwright-core、Chromium 和 ffmpeg，可在独立证据目录运行脚本绝对路径保存截图。它把取件域名请求映射到本机临时服务，分享及剪贴板用替身。tests/offline_restore.py 使用临时目录和测试样本，需安装仓库依赖及 OpenSSL，并使用 --fixture-root 模拟安装。此流程不接触实际服务器和手机。
