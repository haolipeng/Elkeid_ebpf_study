# SD_XFER_DEFINE 宏分析

## 概述

`SD_XFER_DEFINE` 是一个非常巧妙的"X-Macro"模式，用于在 Elkeid HIDS（Host-based Intrusion Detection System）BPF 程序中自动生成多种相关代码。

核心思想：**同一份数据描述（在 `kprobe_print.h` 中），通过多次 `#include` 并在每次 include 前重新定义 `SD_XFER_DEFINE`，来生成不同的代码输出**。

## 宏的使用格式

```c
SD_XFER_DEFINE( NAME(事件名),
                PROT(参数列表...),
                XFER(字段列表...)
)
```

### 示例：prctl 事件定义

```c
SD_XFER_DEFINE( NAME(prctl),
                PROT(ELEMENT(void *, ctx),
                     ELEMENT(int, option),
                     ELEMENT(char *, newname),
                     ELEMENT(int, newname_len)
                ),
                XFER(ENTRY_COMMON(157),
                     ENTRY_INT(option, option),
                     ENTRY_STL(newname, newname, newname_len)
                )
)
```

### 参数说明

| 参数 | 说明 |
|------|------|
| `NAME(xxx)` | 事件名称，用于生成函数名、结构体名等 |
| `PROT(...)` | 函数原型参数列表，使用 `ELEMENT(类型, 名称)` 定义 |
| `XFER(...)` | 序列化字段列表，使用 `ENTRY_*` 系列宏定义 |

### ENTRY_* 宏类型

| 宏名 | 用途 |
|------|------|
| `ENTRY_COMMON(xid)` | 公共字段（uid, pid, exe_path 等） |
| `ENTRY_INT(name, value)` | 32位有符号整数 |
| `ENTRY_U32(name, value)` | 32位无符号整数 |
| `ENTRY_U64(name, value)` | 64位无符号整数 |
| `ENTRY_IP4(name, value)` | IPv4 地址 |
| `ENTRY_IP6(name, value)` | IPv6 地址 |
| `ENTRY_STL(name, ptr, len)` | 带长度的字符串 |
| `ENTRY_STR(name, ptr)` | 以 NULL 结尾的字符串 |
| `ENTRY_XIDS(name, value)` | 用户凭证信息 |

---

## SD_XFER_DEFINE 在不同上下文中的展开

`SD_XFER_DEFINE` 在 `hids.bpf.c` 中被**多次重定义**，每次重定义后 `#include "hids/kprobe_print.h"` 会产生不同的代码：

---

### 1. 第一次展开：生成事件类型枚举

**位置**: `hids.bpf.c:120-126`

```c
#define SD_XFER_DEFINE(n, p, x)     SD_XFER_TYPEID_##n,

enum sd_xfer_typeid {
    XFER_TYPEID_null = 0,
#include "hids/kprobe_print.h"   // 展开生成枚举成员
};
```

**以 prctl 为例展开为**:

```c
enum sd_xfer_typeid {
    XFER_TYPEID_null = 0,
    SD_XFER_TYPEID_NAME_prctl,      // 枚举值用于标识事件类型
    SD_XFER_TYPEID_NAME_execve0,
    SD_XFER_TYPEID_NAME_execve4,
    SD_XFER_TYPEID_NAME_execve6,
    SD_XFER_TYPEID_NAME_connect4,
    SD_XFER_TYPEID_NAME_connect6,
    // ... 其他事件
};
```

---

### 2. 第二次展开：生成事件结构体和元数据

**位置**: `hids.bpf.c:183-197`

```c
#define SD_XFER_DEFINE_P(n, p, x)                               \
    SD_XFER_DEFINE_E(n, p, x);                                  \
    struct sd_item_ent SD_XFER_PROTO_##n[] SEC(".rodata")= {    \
        {{SD_XFER_META_##x}, {SD_XFER_TYPEID_##n}},             \
        {{sizeof(struct SD_XFER_EVENT_##n)},                    \
        SD_TYPE_##x,                                            \
        {{0}, {0}} };

#define SD_XFER_DEFINE(n, p, x) SD_XFER_DEFINE_P(n, p, x)

#include "hids/kprobe_print.h"
```

**以 prctl 为例展开为**:

```c
// 结构体定义 (通过 SD_XFER_DEFINE_E 在 xfer.h:277 定义)
struct SD_XFER_EVENT_NAME_prctl {
    struct sd_item_ent e_head;      // 事件头 (size + eid)
    uint32_t e_meta;                // 元数据大小

    // SD_ITEM_XFER(...) 展开的字段:
    uint32_t e_xid;                 // 事件 ID (157)
    uint32_t d_uid;                 // 用户ID
    union {uint32_t s_exe_path; struct {uint16_t o_exe_path, l_exe_path;};};
    uint32_t d_pid;                 // 进程ID
    uint32_t d_ppid;                // 父进程ID
    uint32_t d_pgid;                // 进程组ID
    uint32_t d_tgid;                // 线程组ID
    uint32_t d_sid;                 // 会话ID
    uint32_t d_epoch;               // 时间戳
    union {uint32_t s_comm; struct {uint16_t o_comm, l_comm;};};
    union {uint32_t s_nodename; struct {uint16_t o_nodename, l_nodename;};};
    uint64_t d_mntns_id;            // 挂载命名空间ID
    uint64_t d_root_mntns_id;       // 根挂载命名空间ID
    int32_t d_option;               // prctl option 字段
    union {uint32_t s_newname; struct {uint16_t o_newname, l_newname;};};

    char p_data[0];                 // 变长数据区（存放字符串）
} __attribute__((packed));

// 元数据数组定义
struct sd_item_ent SD_XFER_PROTO_NAME_prctl[] SEC(".rodata") = {
    {{元数据大小}, {SD_XFER_TYPEID_NAME_prctl}},
    {{sizeof(struct SD_XFER_EVENT_NAME_prctl)}, {SD_TYPE_U32}, {4}},
    // ... 其他字段的类型信息
    {{0}, {0}}  // 结束标记
};
```

---

### 3. 第三次展开：生成事件点表

**位置**: `hids.bpf.c:201-214`

```c
#define SD_XFER_PROTO_PAIR_EXP(n)   0, #n
#define SD_XFER_PROTO_PAIR(n)       SD_XFER_PROTO_PAIR_EXP(n)

#define SD_XFER_DEFINE_X(n, p, x)                               \
            { sizeof(SD_XFER_PROTO_##n), SD_XFER_TYPEID_##n,    \
              SD_XFER_PROTO_PAIR(SD_XFER_PROTO_##n) },

#define SD_XFER_DEFINE(n, p, x) SD_XFER_DEFINE_X(n, p, x)

struct sd_event_point g_sd_events[] SEC(".rodata") = {
#include "hids/kprobe_print.h"
    {.fmt = 0, .eid = 0, .ent = 0,}
};
```

**展开为**:

```c
struct sd_event_point g_sd_events[] SEC(".rodata") = {
    {
        sizeof(SD_XFER_PROTO_NAME_prctl),       // fmt: 格式描述大小
        SD_XFER_TYPEID_NAME_prctl,              // eid: 事件类型ID
        0,                                       // ent: 保留
        "SD_XFER_PROTO_NAME_prctl"              // name: 事件名称字符串
    },
    {
        sizeof(SD_XFER_PROTO_NAME_execve0),
        SD_XFER_TYPEID_NAME_execve0,
        0,
        "SD_XFER_PROTO_NAME_execve0"
    },
    // ... 其他事件
    {.fmt = 0, .eid = 0, .ent = 0,}  // 结束标记
};
```

---

### 4. 第四次展开：生成序列化函数

**位置**: `hids.bpf.c:227-275`

```c
#define SD_XFER_DEFINE(n, p, x) SD_XFER_DEFINE_N(n, p, x)

#define SD_XFER_DEFINE_N(n, p, x)                                       \
    static __always_inline int SD_XFER(n, SD_DECL_##p)                  \
    {                                                                   \
        struct proc_tid *__tid = find_current_tid();                    \
                                                                        \
        if (likely(__tid)) {                                            \
            struct SD_XFER_EVENT_##n *__ev;                             \
            SD_ENTS_STRP_##x                                            \
            SD_ENTS_STRS_##x                                            \
            uint32_t __tr_used = 0;                                     \
            uint32_t __tr_size = SD_DATA_##x;                           \
                                                                        \
            __tr_size = ALIGN(sizeof(*__ev) + __tr_size, 4);            \
            if (__tr_size > SD_EVENT_MAX)                               \
                return -7 /* E2BIG */;                                  \
            __ev = sd_get_percpu_data(__tr_size, 0);                    \
            if (likely(__ev)) {                                         \
                __ev->e_head.size = __tr_size;                          \
                __ev->e_head.eid = SD_XFER_TYPEID_##n;                  \
                __ev->e_meta = sizeof(*__ev);                           \
                SD_ENTS_PACK_##x                                        \
                bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,  \
                                      __ev, __tr_size & SD_EVENT_MASK); \
                sd_put_percpu_data(__ev);                               \
                return __tr_size;                                       \
            }                                                           \
            return 0;                                                   \
        }                                                               \
        return -2; /* -ENOENT */                                        \
    }

#include "hids/kprobe_print.h"
```

**以 prctl 为例展开为**:

```c
static __always_inline int prctl_print(void *ctx, int option, char *newname, int newname_len)
{
    struct proc_tid *__tid = find_current_tid();

    if (likely(__tid)) {
        struct SD_XFER_EVENT_NAME_prctl *__ev;
        uint32_t __tr_used = 0;
        uint32_t __tr_size = 0 + (newname_len);  // 计算字符串数据大小

        // 对齐到4字节边界
        __tr_size = ALIGN(sizeof(*__ev) + __tr_size, 4);
        if (__tr_size > SD_EVENT_MAX)
            return -7;  // E2BIG

        // 从 per-CPU 缓冲区分配空间
        __ev = sd_get_percpu_data(__tr_size, 0);
        if (likely(__ev)) {
            // 填充事件头
            __ev->e_head.size = __tr_size;
            __ev->e_head.eid = SD_XFER_TYPEID_NAME_prctl;
            __ev->e_meta = sizeof(*__ev);

            // ENTRY_COMMON(157) 展开 - 填充公共字段
            __ev->e_xid = 157;
            __ev->d_uid = __tid->xids.uid;
            // 字符串字段: exe_path
            if (likely(__tid->exe_path_len)) {
                int __rc = bpf_probe_read_str(&__ev->p_data[__tr_used & SD_STR_MASK],
                                               __tid->exe_path_len & SD_STR_MASK,
                                               __tid->exe_path);
                if (__rc > 1) {
                    __ev->s_exe_path = ((uint32_t)(__rc - 1)) << 16 | __tr_used;
                    __tr_used += __rc;
                } else {
                    __ev->s_exe_path = 0;
                }
            } else {
                __ev->s_exe_path = 0;
            }
            __ev->d_pid = (pid_t)bpf_get_current_pid_tgid();
            __ev->d_ppid = __tid->ppid;
            __ev->d_pgid = __tid->pgid;
            __ev->d_tgid = (pid_t)(bpf_get_current_pid_tgid() >> 32);
            __ev->d_sid = __tid->sid;
            __ev->d_epoch = __tid->epoch;
            // ... 其他公共字段

            // ENTRY_INT(option, option) 展开
            __ev->d_option = option;

            // ENTRY_STL(newname, newname, newname_len) 展开
            if (likely(newname_len)) {
                int __rc = bpf_probe_read_str(&__ev->p_data[__tr_used & SD_STR_MASK],
                                               newname_len & SD_STR_MASK, newname);
                if (__rc > 1) {
                    __ev->s_newname = ((uint32_t)(__rc - 1)) << 16 | __tr_used;
                    __tr_used += __rc;
                } else {
                    __ev->s_newname = 0;
                }
            } else {
                __ev->s_newname = 0;
            }

            // 通过 perf buffer 发送事件
            bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                                  __ev, __tr_size & SD_EVENT_MASK);
            sd_put_percpu_data(__ev);
            return __tr_size;
        }
        return 0;
    }
    return -2;  // ENOENT
}
```

---

## 总结

### 展开阶段汇总表

| 展开阶段 | 生成的代码 | 用途 |
|---------|-----------|------|
| 第1次 | 枚举类型 `sd_xfer_typeid` | 唯一标识每个事件类型 |
| 第2次 | 事件结构体 + 元数据数组 | 定义事件的内存布局和类型信息 |
| 第3次 | 事件点表 `g_sd_events[]` | 运行时查找事件格式 |
| 第4次 | 序列化函数 `xxx_print()` | 将事件数据序列化并发送到 perf buffer |

### 设计优点

1. **数据定义的一致性**：所有相关代码都从同一个定义生成，避免不一致问题
2. **减少重复代码**：避免手动维护多处代码，降低出错概率
3. **类型安全**：编译时生成正确的类型信息
4. **易于扩展**：添加新事件只需在 `kprobe_print.h` 中添加一个 `SD_XFER_DEFINE` 定义

### 数据流向

```
kprobe_print.h (事件定义)
        |
        v
+-------+-------+-------+-------+
|       |       |       |       |
v       v       v       v       v
枚举   结构体   元数据   事件表   序列化函数
定义   定义     数组     定义     定义
```

### 相关文件

| 文件 | 作用 |
|------|------|
| `hids/kprobe_print.h` | 事件定义（使用 SD_XFER_DEFINE） |
| `hids/anti_rootkit_print.h` | 反 rootkit 事件定义 |
| `hids/xfer.h` | 序列化/反序列化基础设施 |
| `hids.bpf.c` | 主 BPF 程序，多次重定义并展开宏 |
