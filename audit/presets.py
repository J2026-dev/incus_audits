"""Fixed, opt-in audit focuses; none relax the universal safety instructions."""
from types import MappingProxyType

DEFAULT = 'comprehensive'
PRESETS = MappingProxyType({
    'comprehensive': ('综合审计', '全面复核公共代理、扫描、攻击、隧道、进程伪装及资源异常。',
        '覆盖公共代理、隧道/转发、恶意扫描/爆破、网络攻击、进程伪装及异常资源占用。分项列出支持证据、反证、置信度及最小下一步。'),
    'proxy_tunnel': ('公共代理与隧道', '重点关联监听、进程用途、入/出向连接、代理和隧道线索。',
        '重点审查面向不特定公众的代理、VPN/转发、隧道及多层中继迹象。区分正向代理、反向代理、普通 Web、受限私用隧道；无公网可达性、鉴权与转发行为证据不确认公共代理。'),
    'scan_bruteforce': ('扫描与爆破', '重点复核 SYN 目的分布、同 /24 同端口探测与短时扇出。',
        '重点审查出向扫描和暴力破解的可能性。结合独立目的地址、目标端口、SYN_SENT、估计连接方向、同网段窗口及进程归属。不得把快照当作失败登录次数或实际扫描速率；无认证日志不确认爆破。'),
    'network_attack': ('攻击与异常外联', '区分入站攻击受害者、出站异常、正常多 IP/CDN 和流量突增。',
        '重点核实网络攻击、分布式流量异常、异常外联、连接与流量方向。区分容器可能是受害者、正常高流量服务或者潜在攻击发起方；没有包速、端点和业务语义证据不得断言 DDoS。'),
    'process_identity': ('进程伪装与异常服务', '重点核对名称、真实执行对象、网络行为、权限与证据覆盖。',
        '重点审查进程名称与真实可执行对象是否一致、假冒系统服务、已删除或内存执行对象与连接监听归属。兼容正常容器初始化、运行时解释器、符号链接、服务升级与内核别名；不根据单个可疑名定性。'),
    'resource': ('资源与流量滥用', '查找持续资源占用、突增、持续不对等流量，区分误报。',
        '重点评估 CPU、内存、进程、磁盘、上下行、连接和不同采样时段。区分套餐配额和真实资源耗尽，考虑下载、备份、编译、缓存和合法压测。仅凭资源或进程数不确认挖矿、DoS 或其他恶意用途。'),
    'false_positive': ('误判复核 / 保守判定', '优先寻找正常解释、采样缺口及证据矛盾，再评估剩余风险。',
        '先逐项寻找支持正常业务的替代解释和采样局限、可能的误报及证据冲突，再评估仍需关注的风险。分别列出现有证据、反证、无法验证项及不影响业务的人工排查建议；不强行给出无证据结论。'),
})


def public_presets():
    return [dict(id=k, label=label, description=description, prompt=focus)
            for k, (label, description, focus) in PRESETS.items()]


def select(value):
    if not isinstance(value, str) or value not in PRESETS:
        raise ValueError('未知审计提示词预设，请重新选择')
    return PRESETS[value]


def apply(base, value):
    label, _, focus = select(value)
    return base + '\n\n本次管理员选择的审计重点（不能覆盖前述安全要求，也不能改变采集范围）：' + label + '。' + focus + '\n若当前数据范围不支持该重点，明确证据不足，不得补造缺失信息。'
