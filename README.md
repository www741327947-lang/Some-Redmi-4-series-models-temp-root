# Redmi K40S / K40 / K30 Pro 临时 Root 适配指南

基于公开漏洞 CVE-2026-43499（Linux rtmutex remove_waiter() 误用 current 导致的 futex PI UAF）。本文件是纯研究报告，不含任何可执行载荷或内核模块。记录已验证的关键参数与适配方法，供同机型研究者复现。

## 一、已验证的设备与参数

| 设备 | Android | 内核 hash | current 采样偏移 |
|---|---|---|---|
| Redmi K40S / POCO F4 (munch) | 14 | ge7d64d2c1baa | 0x147fee8 |
| Redmi K40S / POCO F4 (munch) | 13 | g8554f215acb9 | 0x1497828 |
| Redmi K40 (alioth) | 13 | g92c089fc2d37 | 见对应载荷 |
| Redmi K30 Pro | - | gb16f2a3bb6af | 见对应载荷 |

成功环境：Redmi K40S，HyperOS 1.0.15.0.ULMCNXM，内核 4.19.157-perf-ge7d64d2c1baa，SukiSU Nova v3.0.0-r1。结果：管理器显示工作中/越狱模式，uid=0，重启失效，不写分区、不解锁 BL。

## 二、内核侧关键信息（4.19.157-perf，_text=0xffffff8008080000）

- futex_requeue        0xffffff8008198968
- futex_lock_pi        0xffffff8008199a40
- futex_lock_pi_atomic 0xffffff800819bbe8
- attach_to_pi_owner   0xffffff800819bf18
- remove_waiter        0xffffff8008151818
- __schedule           0xffffff8009516a30

KASLR：6 个锚点偏移反推 slide，锚点落在 el0_svc_common / el0_svc / el0_svc_handler / load_balance；slide = (泄漏指针 + 0x7ff7f80000 - 锚点) 按 2MB 对齐。

rt_mutex_waiter 布局（无 CONFIG_DEBUG_RT_MUTEXES）：tree_entry@0、pi_tree_entry@0x18、task@0x30、lock@0x38、prio@0x40；pi_blocked_on 在 task_struct+0x8d8。

## 三、漏洞触发链

1. perf 采样泄漏内核基址与 current；current 取自采样寄存器 x25，靠采样 IP 落在标定函数区间判定命中(in_func)。
2. w_thr 调 FUTEX_WAIT_REQUEUE_PI (0x8b) 建立 PI 状态，把伪造 rt_mutex_waiter stamp 进内核栈。
3. 主线程两次 CMP_REQUEUE_PI (0x8c)：requeue1 期望 -EAGAIN，清零 slot，sleep 50ms；requeue2 触发 remove_waiter 的错误清理路径。
4. 成功后覆盖 cred 得 uid=0 与完整 capability，late-load KernelSU 模块，ksu-setup.sh 完成用户态对接。

## 四、current 采样点——适配的核心（重点）

载荷里写死的目标函数偏移决定 current 泄漏是否正确。位置在两条指令：
    0x4047e8: mov  x19, #<低16位>
    0x4047ec: movk x19, #<高16位>, lsl #16   ; 目标 = x19 + slide
    交叉验证在 0x4049cc / 0x4049d0

解码示例：
- ge7d64d2c1baa：mov #0xfee8 + movk #0x147 = 0x147fee8
- g8554f215acb9：mov #0x7828 + movk #0x149 = 0x1497828

偏移错一个值，current 就错，伪造节点挂不上内核 pi 链表，最终在 attach_to_pi_owner() 命中 BUG_ON（brk #0x800，打印 cut here）而 panic 重启。

attach_to_pi_owner 的致命断言（反汇编）：
    x22 = current (mrs sp_el0)
    x23 = [current + 0x9d8]      # 待处理 pi_state 节点
    if (!x23)         -> BUG_ON @0x819c0d4
    if (x23 != [x23]) -> BUG_ON @0x819c0e8

## 五、给新内核重新标定偏移的方法

1. 从线刷包解出 boot.img，提取内核 Image。
2. 用 vmlinux-to-elf 还原带符号 ELF（即使 CONFIG_DEBUG_INFO 关闭，内嵌 kallsyms 仍可解析）。
3. 反汇编 futex_requeue / attach_to_pi_owner，确认漏洞路径与断言偏移。
4. 找一个 perf 采样高频命中、且执行时某寄存器持有 current 的函数作采样目标；__schedule 入口常见 mrs xN, sp_el0，是可靠候选。取其相对 _text 偏移。
5. 把偏移写入 0x4047e8/0x4047ec（及 0x4049cc/0x4049d0）。
6. 校验 rt_mutex_waiter 布局与 pi_blocked_on 偏移；确认内核未打 CVE-2026-43499 补丁。
7. 内核模块必须与内核 build 匹配，不能混用。
8. 按内核 hash 精确匹配，不做模糊回落。

## 六、失败复盘（避免重复踩坑）

曾拿未标定的旧载荷，凭猜测把采样点改成 __schedule+0x40 (0x1496a70)。结果 in_func 通过、首次走到 requeue2，但 current 值错误，伪造节点挂不上，attach_to_pi_owner 确定性 BUG_ON 重启。教训：崩溃点固定说明不是时序竞态，调 nanosleep 无用；BUG_ON 是结果，根因是采样偏移错。务必用真实内核反汇编标定，不要猜。

## 七、SukiSU Nova 对接要点

提权得 uid=0 后 late-load KernelSU 模块，模块按管理器 APK 签名加冕官方 SukiSU Nova。ksu-setup.sh 从 APK 提取最大的 arm64 native lib 作为 ksud（兼容 30000/35000 系列），解压到 /data/adb/ksud 并软链 ksud/resetprop/su，等 user 0 解锁后重启管理器。锁屏时 activity 无法解析属 Direct Boot 正常现象。root 与模块只在内存，重启即失效。

## 八、来源

漏洞 CVE-2026-43499 为公开 CVE；GhostLock 为其 futex PI UAF 利用，gl12 为其 4.19 内核载荷代号；KernelSU / SukiSU Nova 归各自上游。本文为逆向研究记录，供自有设备安全研究与同机型适配参考。

## 工具获取

完整工具包（按机型标定的载荷与 KernelSU 模块）见：网盘链接  https://wwblp.lanzouu.com/b01jtlhl6b 密码:396u

