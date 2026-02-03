# Elkeid eBPF功能移植到Agent项目 - 执行计划

## 概述

将Elkeid项目的eBPF监控功能分6批次移植到 `/home/work/goProject/src/company/agent`，采用纯Go+cilium/ebpf实现，创建独立driver插件。

**技术栈**：
- eBPF加载：`github.com/cilium/ebpf` v0.12.0
- 代码生成：bpf2go
- 插件通信：复用现有lib框架（FD 3/4 + protobuf）

**目标功能**：
- ✅ 进程监控（exec/fork/exit）
- ✅ 网络监控（connect/bind/accept/DNS）
- ✅ 文件操作（create/rename/link）
- ✅ 权限提升（commit_creds/setuid）

---

## 批次1：基础框架 + execve监控

### 目标
建立插件骨架，实现基本进程执行监控

### 新建文件结构

```
/home/work/goProject/src/company/agent/business_plugins/driver/
├── main.go                           # 插件入口
├── go.mod                            # 独立模块
├── ebpf/
│   ├── bpf/
│   │   ├── hids.bpf.c               # eBPF主程序
│   │   ├── common.h                 # 通用宏定义
│   │   └── types.h                  # 事件结构
│   ├── loader.go                     # eBPF加载器
│   └── maps.go                       # Maps管理
├── events/
│   ├── types.go                      # Go事件结构
│   ├── reader.go                     # Perf buffer读取
│   └── serializer.go                 # 转换为protobuf
└── log/
    └── logger.go                     # 日志组件
```

### 核心代码

#### 1.1 ebpf/bpf/hids.bpf.c（简化版）
```c
// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "types.h"

// Perf Event Array输出
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");

// 监听进程执行
SEC("raw_tracepoint/sched_process_exec")
int tp_proc_exec(struct bpf_raw_tracepoint_args *ctx) {
    struct execve_event evt = {};

    u64 id = bpf_get_current_pid_tgid();
    evt.pid = id >> 32;
    evt.tgid = id;
    evt.uid = bpf_get_current_uid_gid();

    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    // 简化版：后续批次实现完整路径和参数
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
```

#### 1.2 ebpf/bpf/types.h
```c
#ifndef __TYPES_H
#define __TYPES_H

struct execve_event {
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    char comm[16];
    char exe_path[256];
    char args[512];
} __attribute__((packed));

#endif
```

#### 1.3 ebpf/loader.go
```go
package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel -type execve_event bpf ./bpf/hids.bpf.c -- -I./bpf

import (
    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
    "github.com/cilium/ebpf/perf"
    "github.com/cilium/ebpf/rlimit"
)

type Loader struct {
    objs       *bpfObjects
    links      []link.Link
    perfReader *perf.Reader
}

func NewLoader() (*Loader, error) {
    // 移除memlock限制
    if err := rlimit.RemoveMemlock(); err != nil {
        return nil, err
    }

    // 加载eBPF对象（自动CO-RE）
    objs := &bpfObjects{}
    if err := loadBpfObjects(objs, nil); err != nil {
        return nil, err
    }

    l := &Loader{objs: objs}

    // 附加raw_tracepoint
    lnk, err := link.AttachRawTracepoint(link.RawTracepointOptions{
        Name:    "sched_process_exec",
        Program: objs.TpProcExec,
    })
    if err != nil {
        objs.Close()
        return nil, err
    }
    l.links = append(l.links, lnk)

    // 创建perf reader（8页/CPU = 32KB）
    l.perfReader, err = perf.NewReader(objs.Events, 8*4096)
    if err != nil {
        l.Close()
        return nil, err
    }

    return l, nil
}

func (l *Loader) Read() (perf.Record, error) {
    return l.perfReader.Read()
}

func (l *Loader) Close() error {
    for _, lnk := range l.links {
        lnk.Close()
    }
    if l.perfReader != nil {
        l.perfReader.Close()
    }
    if l.objs != nil {
        l.objs.Close()
    }
    return nil
}
```

#### 1.4 events/types.go
```go
package events

import (
    "bytes"
    "encoding/binary"
    "fmt"
    "time"

    businessplugins "business_plugins/lib"
)

// ExecveEvent 对应C结构体
type ExecveEvent struct {
    PID     uint32
    TGID    uint32
    UID     uint32
    Comm    [16]byte
    ExePath [256]byte
    Args    [512]byte
}

func (e *ExecveEvent) UnmarshalBinary(data []byte) error {
    buf := bytes.NewReader(data)
    return binary.Read(buf, binary.LittleEndian, e)
}

func (e *ExecveEvent) ToRecord() *businessplugins.Record {
    return &businessplugins.Record{
        DataType:  59, // execve事件类型
        Timestamp: time.Now().Unix(),
        Data: &businessplugins.Payload{
            Fields: map[string]string{
                "pid":  fmt.Sprintf("%d", e.PID),
                "tgid": fmt.Sprintf("%d", e.TGID),
                "uid":  fmt.Sprintf("%d", e.UID),
                "comm": cstring(e.Comm[:]),
                "exe_path": cstring(e.ExePath[:]),
                "args": cstring(e.Args[:]),
            },
        },
    }
}

func cstring(b []byte) string {
    n := bytes.IndexByte(b, 0)
    if n == -1 {
        n = len(b)
    }
    return string(b[:n])
}
```

#### 1.5 main.go
```go
package main

import (
    "os"
    "os/signal"
    "syscall"

    businessplugins "business_plugins/lib"
    "driver/ebpf"
    "driver/events"
    "driver/log"
)

func main() {
    // 初始化客户端（FD 3/4通信）
    client := businessplugins.New()
    defer client.Close()

    logger := log.New()

    // 加载eBPF程序
    loader, err := ebpf.NewLoader()
    if err != nil {
        logger.Fatal("Failed to load eBPF", err)
    }
    defer loader.Close()

    logger.Info("eBPF driver plugin started")

    // 启动事件读取协程
    go func() {
        for {
            rec, err := loader.Read()
            if err != nil {
                logger.Error("Read perf buffer failed", err)
                continue
            }

            // 解析事件
            var evt events.ExecveEvent
            if err := evt.UnmarshalBinary(rec.RawSample); err != nil {
                continue
            }

            // 发送到Agent
            if err := client.SendRecord(evt.ToRecord()); err != nil {
                logger.Error("Send record failed", err)
            }
        }
    }()

    // 等待退出信号
    sig := make(chan os.Signal, 1)
    signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
    <-sig

    logger.Info("Driver plugin exiting...")
}
```

#### 1.6 go.mod
```go
module driver

go 1.25

require (
    business_plugins/lib v0.0.0
    github.com/cilium/ebpf v0.12.0
    go.uber.org/zap v1.21.0
)

replace business_plugins/lib => ../lib
```

### 编译和测试

```bash
cd /home/work/goProject/src/company/agent/business_plugins/driver

# 生成eBPF Go绑定（自动执行）
go generate ./ebpf

# 编译插件
go build -o ../../build/plugins/driver/driver

# 测试运行
sudo ../../build/plugins/driver/driver
```

### 验证标准
- [ ] 执行 `ls /tmp` 捕获到execve事件
- [ ] pid、comm字段正确
- [ ] 事件成功发送到Agent主进程
- [ ] 无panic或崩溃

### 参考文件
- Elkeid: `/home/work/openSource/Elkeid-1.8-rc/driver/BPF/hids.bpf.c:2635-2659`
- Target: `/home/work/goProject/src/company/agent/business_plugins/collector/main.go`
- Target: `/home/work/goProject/src/company/agent/business_plugins/lib/client.go`

---

## 批次2：完善进程监控（fork/exit/完整上下文）

### 目标
实现完整进程生命周期跟踪和进程缓存

### 新增Maps

```c
// g_tid_cache - 进程信息缓存
struct proc_tid {
    u32 pid, tgid, ppid, pgid;
    u32 uid, gid, euid, egid;
    u64 mntns_id;
    char comm[16];
    char exe_path[2048];
    char args[2048];
    u32 exe_path_len, args_len;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, struct proc_tid);
} g_tid_cache SEC(".maps");
```

### 新增Hook点

```c
SEC("raw_tracepoint/sched_process_fork")
int tp_proc_fork(struct bpf_raw_tracepoint_args *ctx) {
    struct task_struct *parent = (void *)ctx->args[0];
    struct task_struct *child = (void *)ctx->args[1];

    u32 child_tgid = BPF_CORE_READ(child, tgid);

    // 构建进程信息
    struct proc_tid tid = {};
    construct_tid(child, &tid);

    // 写入缓存
    bpf_map_update_elem(&g_tid_cache, &child_tgid, &tid, BPF_ANY);
    return 0;
}

SEC("raw_tracepoint/sched_process_exit")
int tp_proc_exit(struct bpf_raw_tracepoint_args *ctx) {
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    bpf_map_delete_elem(&g_tid_cache, &tgid);
    return 0;
}
```

### 核心辅助函数

```c
// helpers.h
static __always_inline int construct_tid(struct task_struct *task,
                                          struct proc_tid *tid) {
    tid->pid = BPF_CORE_READ(task, pid);
    tid->tgid = BPF_CORE_READ(task, tgid);
    tid->ppid = BPF_CORE_READ(task, real_parent, tgid);

    // 读取credentials
    const struct cred *cred = BPF_CORE_READ(task, cred);
    tid->uid = BPF_CORE_READ(cred, uid.val);
    tid->gid = BPF_CORE_READ(cred, gid.val);
    tid->euid = BPF_CORE_READ(cred, euid.val);
    tid->egid = BPF_CORE_READ(cred, egid.val);

    // 获取完整路径（d_path实现）
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (mm) {
        struct file *exe_file = BPF_CORE_READ(mm, exe_file);
        if (exe_file) {
            get_file_path(exe_file, tid->exe_path, sizeof(tid->exe_path));
        }

        // 读取完整命令行参数
        get_cmdline(task, tid->args, sizeof(tid->args));
    }

    bpf_get_current_comm(&tid->comm, sizeof(tid->comm));
    return 0;
}
```

### 修改文件
- `ebpf/bpf/hids.bpf.c` - 添加Maps和Hook点
- `ebpf/bpf/helpers.h` - 新建辅助函数
- `events/types.go` - 添加ProcTidEvent
- `ebpf/loader.go` - 附加新的tracepoint

### 验证标准
- [ ] fork事件创建缓存
- [ ] exit事件删除缓存
- [ ] exe_path完整（如 `/usr/bin/python3.8`）
- [ ] args包含所有参数

### 参考文件
- Elkeid: `/home/work/openSource/Elkeid-1.8-rc/driver/BPF/hids.bpf.c:1400-1700`
- Elkeid: `/home/work/openSource/Elkeid-1.8-rc/driver/BPF/hids/hids.h` (proc_tid定义)

---

## 批次3：网络监控（connect/bind/accept/DNS）

### 目标
监控网络连接和DNS查询

### 新增事件结构

```c
struct connect_event {
    u32 pid, tgid, uid;
    char comm[16];
    u16 sa_family;  // AF_INET/AF_INET6
    u16 sport, dport;
    union {
        struct {
            u32 sip4, dip4;
        };
        struct {
            u8 sip6[16], dip6[16];
        };
    };
    u8 protocol;  // IPPROTO_TCP/UDP
} __attribute__((packed));

struct dns_event {
    u32 pid, tgid;
    u16 sport, dport;
    u32 sip4, dip4;
    char domain[256];
} __attribute__((packed));
```

### 核心实现

```c
SEC("raw_tracepoint/sys_exit")
int tp_sys_exit(struct bpf_raw_tracepoint_args *ctx) {
    struct pt_regs *regs = (void *)ctx->args[0];
    long ret = ctx->args[1];

    if (ret < 0) return 0;

    int syscall_nr = get_syscall_nr(regs);

    switch (syscall_nr) {
    case 42:  // connect
        return handle_connect(regs);
    case 45:  // recvfrom (DNS)
        return handle_dns(regs, ret);
    }
    return 0;
}

// 从fd获取socket信息
static int handle_connect(struct pt_regs *regs) {
    int fd = PT_REGS_PARM1(regs);
    struct task_struct *task = (void *)bpf_get_current_task();

    // 从fdtable获取sock
    struct sock *sk = sockfd_lookup(task, fd);
    if (!sk) return 0;

    struct connect_event evt = {};
    evt.sa_family = BPF_CORE_READ(sk, __sk_common.skc_family);

    if (evt.sa_family == AF_INET) {
        evt.dip4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        evt.dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    }

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}
```

### 修改文件
- `ebpf/bpf/hids.bpf.c` - 添加sys_exit hook
- `ebpf/bpf/network.h` - 新建网络辅助函数
- `events/types.go` - 添加ConnectEvent、DNSEvent
- `events/reader.go` - 多事件类型分发

### 验证标准
- [ ] `curl baidu.com` 捕获connect事件
- [ ] `python -m http.server 8000` 捕获bind
- [ ] `nslookup baidu.com` 捕获DNS查询

### 参考文件
- Elkeid: `/home/work/openSource/Elkeid-1.8-rc/driver/BPF/hids.bpf.c:500-970`

---

## 批次4：文件操作监控

### 目标
监控文件创建、重命名、硬链接

### Kprobe Hook点

```c
SEC("kprobe/security_inode_create")
int kp_inode_create(struct pt_regs *ctx) {
    struct dentry *dentry = (void *)PT_REGS_PARM2(ctx);

    struct file_create_event evt = {};
    get_dentry_path(dentry, evt.file_path);

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          &evt, sizeof(evt));
    return 0;
}
```

### 修改文件
- `ebpf/loader.go` - 添加kprobe附加逻辑
- `ebpf/bpf/hids.bpf.c` - 添加kprobe实现

### 验证标准
- [ ] `touch /tmp/test.txt` 捕获create
- [ ] `mv /tmp/test.txt /tmp/test2.txt` 捕获rename

### 参考文件
- Elkeid: `/home/work/openSource/Elkeid-1.8-rc/driver/BPF/hids.bpf.c:2827-3008`

---

## 批次5：权限提升检测

### 目标
检测uid/gid变化、内核模块加载

### 核心实现

```c
SEC("kprobe/commit_creds")
int kp_commit_creds(struct pt_regs *ctx) {
    struct cred *new_cred = (void *)PT_REGS_PARM1(ctx);
    u32 tgid = bpf_get_current_pid_tgid() >> 32;

    // 从cache获取旧creds
    struct proc_tid *tid = bpf_map_lookup_elem(&g_tid_cache, &tgid);
    if (!tid) return 0;

    u32 new_uid = BPF_CORE_READ(new_cred, uid.val);

    if (tid->uid != new_uid) {
        // 上报权限提升事件
        struct priv_esc_event evt = {};
        evt.old_uid = tid->uid;
        evt.new_uid = new_uid;
        bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                              &evt, sizeof(evt));

        // 更新cache
        tid->uid = new_uid;
    }

    return 0;
}
```

### 验证标准
- [ ] `sudo su` 检测到uid变化
- [ ] `insmod test.ko` 捕获模块加载

### 参考文件
- Elkeid: `/home/work/openSource/Elkeid-1.8-rc/driver/BPF/hids.bpf.c:3129-3163`

---

## 批次6：性能优化和白名单

### 目标
减少事件量，提升性能

### 白名单Maps

```c
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 2048);
    __type(key, u64);  // murmur hash
    __type(value, struct exe_item);
} trusted_exes SEC(".maps");

static bool exe_is_trusted(struct proc_tid *tid) {
    struct exe_item *item = bpf_map_lookup_elem(&trusted_exes,
                                                 &tid->exe_path_hash);
    return (item && item->hash == tid->exe_path_hash);
}
```

### Go侧白名单管理

```go
// cache/whitelist.go
func (w *WhitelistManager) AddTrustedExe(path string) error {
    hash := murmurHash64(path)
    item := exeItem{Hash: hash}
    copy(item.Name[:], path)
    return w.mapsManager.trustedExes.Put(&hash, &item)
}

// 接收Task更新
func (w *WhitelistManager) HandleTask(task *businessplugins.Task) {
    if task.ObjectName == "whitelist_update" {
        // 解析并更新白名单
    }
}
```

### 验证标准
- [ ] 添加 `/usr/bin/ls` 到白名单，ls事件不再上报
- [ ] 性能测试：CPU占用 < 5%

### 参考文件
- Elkeid: `/home/work/openSource/Elkeid-1.8-rc/driver/BPF/hids.bpf.c:10-27`

---

## 关键技术方案

### CO-RE支持

**要求**：
- 内核版本 ≥ 5.2
- CONFIG_DEBUG_INFO_BTF=y

**生成vmlinux.h**：
```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```

**使用BPF CO-RE宏**：
```c
u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
```

### eBPF Verifier限制

**解决方案**：
1. 使用 `#pragma unroll` 展开循环
2. 限制循环深度（最多16次）
3. 拆分复杂函数（`__noinline`）
4. 使用Per-CPU Map减少栈使用

```c
#pragma unroll
for (int i = 0; i < 16; i++) {
    if (!dentry) break;
    prepend_name(path, dentry);
    dentry = BPF_CORE_READ(dentry, d_parent);
}
```

### 性能优化

1. **白名单过滤**：减少60-80%事件量
2. **Per-CPU缓冲**：避免锁竞争
3. **批量发送**：Go侧缓冲100条后发送
4. **事件采样**：高频事件（DNS）采样10%

---

## 依赖更新

### 修改 `/home/work/goProject/src/company/agent/go.mod`

添加：
```go
require (
    github.com/cilium/ebpf v0.12.0
)
```

### 修改 `business_plugins/driver/go.mod`

```go
module driver

go 1.25

require (
    business_plugins/lib v0.0.0
    github.com/cilium/ebpf v0.12.0
    go.uber.org/zap v1.21.0
    golang.org/x/sys v0.38.0
)

replace business_plugins/lib => ../lib
```

---

## 构建流程

### Makefile更新

修改 `/home/work/goProject/src/company/agent/Makefile`：

```makefile
build-driver:
	@echo "Building driver plugin..."
	cd business_plugins/driver && \
	go generate ./... && \
	go build -trimpath -ldflags "-s -w" \
	  -o ../../build/plugins/driver/driver

build-plugins: build-collector build-detector build-baseline build-driver
```

### 完整编译

```bash
cd /home/work/goProject/src/company/agent
make build-driver

# 或完整编译
make build
```

---

## 测试验证

### 单元测试

```bash
cd business_plugins/driver
go test ./...
```

### E2E测试

```bash
# 启动Agent
sudo ./build/agent

# 触发事件
ls /tmp
curl baidu.com
touch /tmp/test.txt
```

### 性能测试

```bash
# 使用stress工具压测
stress --cpu 4 --timeout 60s

# 监控CPU
top -p $(pidof driver)
```

---

## 批次汇总表

| 批次 | 功能 | 工作量 | 关键文件 | Elkeid参考 |
|------|------|--------|----------|------------|
| 1 | 基础框架+execve | 3-5天 | main.go, loader.go, hids.bpf.c | hids.bpf.c:2635-2659 |
| 2 | 进程监控完善 | 5-7天 | helpers.h, types.go, tidcache.go | hids.bpf.c:1400-1700 |
| 3 | 网络监控 | 6-8天 | network.h, types.go | hids.bpf.c:500-970 |
| 4 | 文件操作 | 4-5天 | hids.bpf.c (kprobe) | hids.bpf.c:2827-3008 |
| 5 | 权限提升 | 5-6天 | types.go, hids.bpf.c | hids.bpf.c:3129-3163 |
| 6 | 性能优化 | 4-5天 | whitelist.go, hids.bpf.c | hids.bpf.c:10-27 |

**总工作量**：25-35天

---

## 风险与缓解

| 风险 | 缓解措施 |
|------|----------|
| eBPF Verifier拒绝 | 循环展开、简化逻辑、分批测试 |
| 内核版本兼容性 | 使用CO-RE、运行时检测、降级方案 |
| 性能影响 | 白名单过滤、Per-CPU优化、事件采样 |
| 事件丢失 | 增大Perf Buffer、监控lost计数 |
| 内存泄漏 | LRU Maps自动淘汰、定期检查 |

---

## 关键文件清单

### 批次1
- 新建：`business_plugins/driver/main.go`
- 新建：`business_plugins/driver/ebpf/loader.go`
- 新建：`business_plugins/driver/ebpf/bpf/hids.bpf.c`
- 新建：`business_plugins/driver/events/types.go`
- 参考：Elkeid `driver/BPF/hids.bpf.c:2635-2659`
- 参考：Target `business_plugins/collector/main.go`

### 批次2
- 修改：`ebpf/bpf/hids.bpf.c` (+200行)
- 新建：`ebpf/bpf/helpers.h`
- 修改：`events/types.go` (+100行)
- 新建：`cache/tidcache.go`

### 批次3
- 修改：`ebpf/bpf/hids.bpf.c` (+300行)
- 新建：`ebpf/bpf/network.h`
- 修改：`events/types.go` (+150行)

### 批次4
- 修改：`ebpf/bpf/hids.bpf.c` (+150行)
- 修改：`ebpf/loader.go` (+50行)

### 批次5
- 修改：`ebpf/bpf/hids.bpf.c` (+200行)
- 修改：`events/types.go` (+100行)

### 批次6
- 修改：`ebpf/bpf/hids.bpf.c` (+100行)
- 新建：`cache/whitelist.go`
- 修改：`main.go` (+50行)

---

## 总结

本计划提供了6批次渐进式移植方案，每批次独立可测试。采用cilium/ebpf纯Go实现，避免C/Rust依赖，与现有Agent项目完美集成。

**核心优势**：
- ✅ 纯Go技术栈，易于维护
- ✅ CO-RE支持，跨内核版本兼容
- ✅ 复用现有插件框架
- ✅ 渐进式实施，风险可控
- ✅ 完整监控能力，功能对等Elkeid

**预估总工作量**：25-35天（含测试和优化）
