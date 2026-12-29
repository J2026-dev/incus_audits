# 部署验收清单

请只在授权的隔离环境验证，不提交配置、日志、真实域名、节点标识、截图或备份。

1. `bash tests/prerequisites.sh` 模拟缺依赖、复用、启动与补装插件；`bash -n` 分别检查 `install.sh`、`deploy/install.sh` 和 `deploy/iaudit`；使用临时占位值执行 `docker compose config --quiet` 及 `docker compose -f compose.agent.yaml config --quiet`。
2. 使用测试域名安装主控。确认未登录访问仪表盘、配对、备份、网络历史和设置均返回 401；`iaudit passwd` 更换密码后旧密码及旧 Cookie 均失效。确认只公布 HTTP/HTTPS，访问 HTTP 跳转至 HTTPS，证书链与域名匹配。重启后数据库和证书卷应保留。
3. 创建至少一台测试容器，比较宿主机 `incus list --all-projects` 与前端，排除虚拟机和集群其余成员。分别测试原生模式和 Docker 模式的 `iaudit probe`，验证跨项目实例清单与 TCP/UDP 可读性。不要将缺失值记作零。
4. 在测试库临时降低磁盘阈值，检查多次采样只产生一个活动事件，人工确认后提高阈值验证恢复。不要写满磁盘。停止测试 Agent 检查离线通知，再启动验证恢复。
5. 使用专用测试 PostgreSQL 库运行集成测试；归档应能恢复，恢复库不包含可用配对码与待发消息。WebDAV 测试使用无业务信息的专用归档，验证下载内容与本地一致并在空库恢复，不清理其他对象。
6. 模型服务端只应收到匿名指标。验证未授权用户、群聊、过期 Telegram 消息不触发管理操作。不要用模拟服务的结果证明真实网络可用。
