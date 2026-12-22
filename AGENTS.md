# 项目实现约束

## PL 主程序与接管进程的版本约定

PL 主程序与注入接管进程的 Hook DLL 始终按同一发布版本开发和测试。修改两端的管道消息、数据结构或行为时，同步更新发送方和接收方。无需兼容两端版本混用，也无需为此增加版本探测、能力协商或旧协议回退分支。

## 注入 DLL 的 Windows XP 兼容约束

- `ProxyLaneHook32.dll` 需要在 Windows XP 上通过 `LoadLibrary` 动态加载到目标进程。注入 DLL 及其链接对象、静态库不得引入编译器静态 TLS，包括 `thread_local`、`__declspec(thread)`，以及依赖这些机制的隐式初始化。保持现有 `/Zc:threadSafeInit-` 构建约束。
- 每线程状态沿用项目现有的 `TlsAlloc`、`TlsGetValue`、`TlsSetValue` 按需初始化方式；处理分配失败，并在所属线程的既有关闭路径释放对象。不得为此在 DLL 加载/卸载回调中执行窗口、网络或复杂对象的创建和销毁。
- 此约束针对可注入的 Hook DLL，不扩展为对独立宿主、可选 64 位模块或所有 TLS API 的禁用；修复兼容性问题无需更换现有注入和 Hook 架构。
- 发布前运行 `python tests/HookStaticTlsTests.py`，检查最终 Hook DLL 的 PE TLS 目录，防止链接依赖重新引入静态 TLS。主程序启动、静态导入 DLL 或新版 Windows 上注入成功，都不能代替 XP 动态加载兼容验证；尚未在 XP 实测时须明确说明。
- 回归背景：1.3.10 的 DoH 查询状态曾使用 `thread_local Queries queries`，导致 XP 注入时在 `__dyn_tls_init` / `DohResolver.cpp` 初始化阶段崩溃，即使没有启用 DoH 也会触发。微软限制说明：https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-data

## UDP 回包来源地址

主程序在启动和返回「设置与关于」时静默检测 Npcap 回环接口，可用时自动使用。设置页显示实际状态，不提供开关，也不读取旧版启用偏好。未启用管理员权限助手时，仅在用户点击「授权并重试」后请求管理员授权；当用户已通过 UAC 启用「管理员权限助手」（含因开启防直连自动联动启用）时，`AdminOnly` 场景允许通过该已授权助手以非交互方式（`EnableIfAuthorized`）自动启用，并在中继通道断连后复用既有 GUI 维护定时器做退避恢复，助手协议层不得触发交互式 UAC（拒绝 `AuthorizeAndEnable`）。

- 来源恢复限于主程序通过可用的 Npcap 回环接口，向已登记、已观察到的本机应用端点投递与路由同族的 IPv4 或 IPv6 回包；双栈 AF_INET6 套接字发往 IPv4 映射地址时按 IPv4 投递。IPv6 不处理链路本地、站点本地、多播和未指定地址，这些情况继续走普通中继。只有确认套接字未连接且能确定原始目的地时才恢复来源。直接 IP、FakeIP 和 DoH 使用应用发送时的目的地址和端口。
- UDP 连接、换对端和解除关联在 Winsock 调用成功后更新状态；已连接和未知状态继续走普通中继。
- 不得为了恢复 UDP 来源地址新增或扩展 `recvfrom`、`WSARecvFrom`、`WSARecvMsg` Hook；不得通过 `WSAIoctl` 替换接收扩展函数实现此目的。
- 不得为此跟踪或改写应用的 OVERLAPPED、完成回调、事件或 IOCP 完成结果，包括 Hook `WSAGetOverlappedResult`、`GetQueuedCompletionStatus`、`GetQueuedCompletionStatusEx`。
- UDP `getpeername` 同样不得改写为原 DNS 服务器地址。既有 TCP 对端地址处理不属于本次撤销范围。
- 扩展此方案前须提交具体方案并取得用户明确批准。Npcap 为可选依赖，不随程序分发。未安装时显示「当前不支持，可能无法正确代理部分 UDP 客户端，建议安装 Npcap。」并提供官网入口。Npcap 不可用时继续使用本地 UDP 中继。
- 测试应同时验证 Npcap 不可用时的中继来源和自动启用后的回包来源，覆盖同一套接字的状态变化。

## DoH 事件驱动约束

- DoH 完成、回包、TCP/TLS 推进和地址重试使用现有消息循环/套接字事件，不使用高频定时器轮询或推进。
- 定时器可用于超时、空闲回收和延迟清理；不得在维护定时器中检查 DoH 完成状态或调用 DoH Pump。
- 通知必须处理取消、对象销毁后的过期消息、共享查询和消息投递失败，不能恢复为定时轮询兜底。

## 系统进程快照与后台轮询约束

- 不得新增在后台无条件高频常驻拉取完整操作系统进程列表（如 `NtQuerySystemInformation(SystemProcessInformation)`、`CreateToolhelp32Snapshot`、`EnumProcesses`）的定时器或轮询线程。
- 进程列表 UI 刷新（`TIMER_PSLIST`）仅在进程页可见且列表展开时执行；切页、隐藏或最小化到托盘时不得持续枚举全机进程。
- 需要发现启动或由系统服务代起的子进程（如浏览器启动、商店应用更新、UIAccess 及已接管进程的 reparented 子进程）时，应由明确事件触发有界短时突发观察窗口，窗口到期且无待附加目标时立即 `KillTimer` 停止；稳态后台兜底复用既有 30 秒低频维护快照（如 `TIMER_PROCESS_REGISTRY`），并在代理未运行或无已接管进程时跳过查询。

## 管理员权限助手边界与联动约定

- 「管理员权限助手」与「防直连」共用同一个已提权后端进程：开启「防直连」时自动锁定启用助手，使防直连规则维护、免 UAC 接管 UIAccess 子进程与 `AdminOnly` Npcap 回包中继共享一次管理员授权，不拆分为独立开关；主程序自身已提权时仍免 UAC 启动防直连监控后端。
- 调用方鉴权支持多实例共享：命名管道仅接受同用户 SID、同登录会话、同磁盘可执行文件身份（`VolumeSerial + FileIndex`）的 PL 实例，拒绝其他普通权限进程；客户端连接及 PRC 管道属主探测统一使用 `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`。
- 信任边界分工：
  - 提权助手强制执行 OS 级硬边界：`OpAttachUiAccess` 仅放行同会话、同用户、非提权（`TokenElevation == 0`）、非 AppContainer、完整性不高于 High（`rid <= 0x3000`）且 `TokenUIAccess == 1` 的目标，同时校验 PRC 管道由当前已鉴权客户端持有且只注入同目录 Hook DLL，绝不提供管理员/SYSTEM 进程注入能力；`OpNpcapDeliver` 仅操作 `\Device\NPF_Loopback`、自行构造 IP/UDP 头并强制校验本机单播应用端点、地址族、端口与禁用多播/链路本地/未指定地址。
  - 业务级判定（目标进程与已接管父进程树的关系、UDP 路由匹配、套接字未连接状态及已观察本机端点）由已鉴权的同镜像 PL 主程序负责；不得向助手开放任意进程注入、任意 DLL 加载或物理网卡原始发包接口。

## 延后附加进程的 TLS SNI 嗅探边界

- TLS SNI 嗅探仅作为非本地 DNS 模式（远程解析 / DoH）下处理「延后/事后附加进程（`late-attached`）」残留污染 IP 的定向补救，**不得**移除 `late-attached` 门禁或将其扩展为所有已接管进程的全局默认行为。
- 仅在同时满足「进程带 `late-attached` 标记、非本地 DNS 模式、连接无已知域名（裸公网 IP）、且命中代理路由」时执行嗅探；已有域名/FakeIP、私网/回环地址和直连（`NOPROXY`）连接不得进入嗅探。
- 嗅探必须跳过 ECH（RFC 9637 `0xfe0d`，外层 SNI 为封面名）；嗅探结果命中 `NOPROXY` 时保留应用原目标 IP，不按 SNI 重解析；非 TLS、无 SNI 或超时场景必须无损重放已缓冲前缀并回退原 IP。
- 风险背景：Tor（ORPort 裸 IP + 随机伪造 SNI）、域前置/网桥（meek）及自定义边节点 IP 的 TLS 客户端故意令目标 IP 与 SNI 域名不一致。若对正常由 PL 启动的这类进程开启 SNI 嗅探，按 SNI 重新解析会导致 `NXDOMAIN` 或连错主机，直接阻断 Tor 等网络接入。此类客户端应由 PL 正常启动接管，避免在远程解析/DoH 模式下事后手动附加；未来扩展 `late-attached` 判定范围前须评估对此类客户端的影响。

## 运行日志语言

- 运行日志的信息使用英文即可，不要求中英文切换或双语文案。
- 此约定针对运行日志，不改变界面文案的语言要求。
- DoH 查询日志默认记录开始和结果（包括失败原因），避免等待数据报等冗余过程日志；必要时可以补充有价值的 CNAME 跳转等事件，不硬性限制每次查询只能两条日志。开始文案不得将缓存命中、共享查询或本地拒绝误述为新发起远程查询。
- DoH 结果日志保持简短：显示状态、A/AAAA 的 IP、耗时及适用的缓存/共享标记；非缓存命中的成功结果另外显示 PL 实际采用的缓存有效期 `cache_ttl=Ns`，零表示不缓存，缓存命中和失败结果不显示此字段。不展开各记录的 TTL、CNAME 或其他记录详情，不为日志累计跨响应 CNAME 记录。实际 DNS 解析和 TTL 缓存逻辑不受此限制影响。
