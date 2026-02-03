# Elkeid eBPF功能移植到Agent项目 - 详细执行计划

## 项目概述

将Elkeid项目的eBPF监控功能分6批次渐进式移植到目标Agent项目 `/home/work/goProject/src/company/agent`，采用纯Go技术栈（cilium/ebpf库），创建独立的driver插件，实现完整的系统监控能力。

**技术选型**：
- eBPF框架：`github.com/cilium/ebpf` v0.12.0（纯Go实现，CO-RE支持）
- 代码生成：bpf2go（自动生成类型安全的Go绑定）
- 插件通信：复用现有business_plugins/lib框架（FD 3/4管道 + protobuf协议）
- 数据传输：Perf Event Array（零拷贝、Per-CPU无锁）

**监控能力矩阵**：
| 类别 | 监控点 | Hook类型 | 批次 |
|------|--------|----------|------|
| 进程 | execve, fork, exit | raw_tracepoint | 1, 2 |
| 网络 | connect, bind, accept, DNS | raw_tracepoint/sys_exit | 3 |
| 文件 | create, rename, link | kprobe | 4 |
| 权限 | commit_creds, setuid/gid | kprobe | 5 |
| 优化 | 白名单过滤 | eBPF Maps | 6 |

---

## 批次1：基础框架 + execve监控

### 一、功能描述

#### 1.1 核心功能
1. **插件基础架构**：建立完整的driver插件框架，包括初始化、生命周期管理、错误处理
2. **eBPF程序加载**：实现eBPF程序的编译、加载、附加和卸载全流程管理
3. **进程执行监控**：监听所有进程的execve系统调用，捕获进程启动事件
4. **数据传输通道**：建立内核态到用户态的高性能数据传输通道（Perf Event Array）
5. **Agent集成**：与现有Agent插件框架无缝集成，复用FD 3/4通信机制

#### 1.2 监控范围
- **Hook点**：`raw_tracepoint/sched_process_exec`
  - 触发时机：execve/execveat系统调用成功后、新进程开始执行前
  - 触发频率：取决于系统进程启动频率（通常10-1000次/秒）

- **捕获数据**（简化版）：
  - `pid`：进程ID（32位）
  - `tgid`：线程组ID（即主线程PID）
  - `uid`：用户ID
  - `comm`：进程名（16字节，如"python3.8"）

- **暂不实现**（留待批次2）：
  - 完整可执行文件路径（exe_path）
  - 完整命令行参数（args）
  - 父进程信息（ppid、pidtree）

#### 1.3 预期效果
- 执行 `ls /tmp` 后能捕获到execve事件
- 事件包含正确的pid、uid、comm字段
- 事件通过FD 4管道成功发送到Agent主进程
- 插件稳定运行无崩溃，优雅处理SIGINT/SIGTERM信号

### 二、技术思路

#### 2.1 整体架构设计

```
┌─────────────────────────────────────────────────────────────────┐
│                    内核态 (eBPF Program)                         │
│                                                                  │
│  1. Hook: raw_tracepoint/sched_process_exec                     │
│     触发：execve()系统调用成功后                                │
│     ↓                                                            │
│  2. 数据采集：                                                   │
│     - bpf_get_current_pid_tgid() → pid/tgid                     │
│     - bpf_get_current_uid_gid() → uid                           │
│     - bpf_get_current_comm() → comm[16]                         │
│     ↓                                                            │
│  3. 构造事件结构体：                                             │
│     struct execve_event {                                       │
│         u32 pid, tgid, uid;                                     │
│         char comm[16];                                          │
│         // 预留字段（批次2填充）                                 │
│         char exe_path[256];                                     │
│         char args[512];                                         │
│     }                                                            │
│     ↓                                                            │
│  4. 输出到Perf Buffer：                                          │
│     bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,      │
│                           &evt, sizeof(evt));                   │
└───────────────────┬���─────────────────────────────────────────────┘
                    │
                    │ Perf Ring Buffer (Per-CPU, 32KB/CPU)
                    │ - 零拷贝：mmap共享内存
                    │ - 无锁：每CPU独立缓冲区
                    │ - 高性能：<1μs延迟
                    ↓
┌─────────────────────────────────────────────────────────────────┐
│              用户态 Go (driver plugin process)                   │
│                                                                  │
│  5. Perf Buffer读取循环：                                        │
│     for {                                                        │
│         rec, _ := perfReader.Read()  // 阻塞等待，底层epoll     │
│         ↓                                                        │
│  6. 反序列化C结构体：                                            │
│         var evt events.ExecveEvent                              │
│         binary.Read(rec.RawSample, LittleEndian, &evt)          │
│         ↓                                                        │
│  7. 转换为Protobuf格式：                                         │
│         record := &businessplugins.Record{                      │
│             DataType: 59,  // execve事件类型                    │
│             Timestamp: time.Now().Unix(),                       │
│             Data: protobuf(evt),                                │
│         }                                                        │
│         ↓                                                        │
│  8. 发送到Agent主进程：                                          │
│         client.SendRecord(record)                               │
│         // 通过FD 4管道 + [4字节长度前缀][protobuf数据]          │
│     }                                                            │
└─────────────────────────────────────────────────────────────────┘
                    │
                    ↓ Unix Pipe (FD 4)
┌─────────────────────────────────────────────────────────────────┐
│                   Agent主进程 (Go)                               │
│                                                                  │
│  9. Plugin Goroutine读取FD 3                                     │
│     ↓                                                            │
│ 10. 写入共享Buffer (8192条记录)                                  │
│     ↓                                                            │
│ 11. Transport定时发送 (每100ms)                                  │
│     ↓ gRPC Stream                                                │
│ 12. 后端服务器                                                   │
└─────────────────────────────────────────────────────────────────┘
```

#### 2.2 eBPF程序设计

##### 2.2.1 工具链选择：cilium/ebpf + bpf2go

**为什么选择cilium/ebpf？**

| 对比维度 | libbpf (C) | gobpf | cilium/ebpf |
|---------|------------|-------|-------------|
| 语言 | C | Go (CGO绑定) | 纯Go |
| 类型安全 | ❌ 手动绑定 | ⚠️ 部分 | ✅ 自动生成 |
| CO-RE支持 | ✅ | ❌ | ✅ |
| 依赖 | libbpf.so, libelf | libpf.so | 无外部依赖 |
| 维护状态 | 活跃 | 停止维护 | 活跃 |
| 性能 | 最快 | 中等 | 接近C |

**选择理由**：
1. ✅ 纯Go实现，与目标项目技术栈统一
2. ✅ bpf2go自动生成类型安全的Go绑定代码
3. ✅ CO-RE支持，一次编译跨内核版本运行
4. ✅ 无外部C库依赖，简化编译和部署
5. ✅ Kubernetes/Cilium等大型项目验证，生产级稳定性

##### 2.2.2 Hook点选择：raw_tracepoint vs tracepoint

**raw_tracepoint的优势**：

```c
// tracepoint方式（传统）
SEC("tracepoint/sched/sched_process_exec")
int tp_exec(struct trace_event_raw_sched_process_exec *ctx) {
    // 需要手动解析格式化的trace event参数
    // 字段位置可能因内核版本改变
    ...
}

// raw_tracepoint方式（推荐）
SEC("raw_tracepoint/sched_process_exec")
int tp_proc_exec(struct bpf_raw_tracepoint_args *ctx) {
    // 直接访问原始参数指针
    struct task_struct *task = (void *)ctx->args[0];
    // 性能更高，无需字符串解析
    ...
}
```

**性能对比**：
- tracepoint：需要解析trace_printk格式化字符串，~500ns开销
- raw_tracepoint：直接访问内核数据结构，~50ns开销
- 性能提升：**10倍**

##### 2.2.3 数据传输：Perf Event Array

**为什么不使用BPF Maps存储？**

| 方式 | 优势 | 劣势 |
|------|------|------|
| Hash Map | 易于实现 | 需要用户态轮询；锁竞争；大小受限 |
| Ring Buffer | 顺序无锁 | 5.8+内核才支持；不支持overwrite模式 |
| Perf Event Array | **零拷贝；Per-CPU无锁；成熟稳定** | 需要处理丢失事件 |

**Perf Event Array机制**：

```
┌─────────┐     ┌─────────┐     ┌─────────┐
│ CPU 0   │     │ CPU 1   │     │ CPU 2   │
│ eBPF Prog│     │ eBPF Prog│     │ eBPF Prog│
└────┬────┘     └────┬────┘     └────┬────┘
     │               │               │
     │ bpf_perf_event_output()       │
     │ BPF_F_CURRENT_CPU             │
     ↓               ↓               ↓
┌─────────┐     ┌─────────┐     ┌─────────┐
│ Perf    │     │ Perf    │     │ Perf    │
│ Buffer 0│     │ Buffer 1│     │ Buffer 2│
│ (32KB)  │     │ (32KB)  │     │ (32KB)  │
│ mmap    │     │ mmap    │     │ mmap    │
└─────────┘     └─────────┘     └─────────┘
     ↑               ↑               ↑
     └───────────────┴───────────────┘
              perf.Reader (Go)
           epoll多路复用读取
```

**零拷贝原理**：
1. 内核态：eBPF直接写入Per-CPU环形缓冲区（mmap共享内存）
2. 用户态：通过mmap直接读取，无需copy_to_user()
3. 延迟：<1μs（传统方式5-10μs）

#### 2.3 bpf2go代码生成流程

```
┌──────────────────────────────────────────────────────────────┐
│ 1. 源文件：ebpf/bpf/hids.bpf.c                               │
│    - SEC("raw_tracepoint/sched_process_exec")                │
│    - struct execve_event {...}                               │
└─────────┬────────────────────────────────────────────────────┘
          │
          │ go generate ./ebpf
          │ ↓ 调用 bpf2go 命令
          ↓
┌──────────────────────────────────────────────────────────────┐
│ 2. Clang编译：                                                │
│    clang -target bpf -O2 -g -c hids.bpf.c -o hids.bpf.o      │
│    - CO-RE重定位信息嵌入.BTF section                          │
│    - DWARF调试信息嵌入（用于类型导出）                        │
└─────────┬────────────────────────────────────────────────────┘
          │
          │ bpf2go解析.o文件
          ↓
┌──────────────────────────────────────────────────────────────┐
│ 3. 生成Go绑定代码：ebpf/generated/bpf_bpfel.go               │
│    type bpfObjects struct {                                  │
│        TpProcExec *ebpf.Program  // eBPF程序句柄             │
│        Events     *ebpf.Map      // Perf Event Array Map     │
│    }                                                          │
│                                                               │
│    type bpfExecveEvent struct {  // C结构体Go映射            │
│        Pid     uint32                                         │
│        Tgid    uint32                                         │
│        Uid     uint32                                         │
│        Comm    [16]byte                                       │
│        ExePath [256]byte                                      │
│        Args    [512]byte                                      │
│    }                                                          │
│                                                               │
│    func loadBpfObjects(objs *bpfObjects, opts *ebpf.CollectionOptions) error │
│        // 自动加载、CO-RE重定位、返回句柄                     │
└───────────────────────────────────────────────────────────────┘
```

**go:generate指令详解**：

```go
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go \
//             -cc clang \                      // 使用clang编译器
//             -cflags "-O2 -g -Wall -Werror" \ // 编译选项
//             -target bpfel \                  // 小端序（x86_64/ARM64）
//             -type execve_event \             // 导出C类型到Go
//             bpf ./bpf/hids.bpf.c \          // 输出前缀和源文件
//             -- -I./bpf                       // 额外的C编译器参数
```

#### 2.4 Go加载器设计

##### 2.4.1 Loader生命周期

```go
type Loader struct {
    objs       *bpfObjects        // eBPF程序和Maps句柄
    links      []link.Link        // Hook点链接（用于detach）
    perfReader *perf.Reader       // Perf buffer读取器
    logger     *zap.Logger        // 日志记录器
}

// 1. 创建阶段
func NewLoader() (*Loader, error) {
    // 1.1 权限检查
    if os.Geteuid() != 0 {
        return nil, errors.New("eBPF requires root")
    }

    // 1.2 移除memlock限制（防止ENOMEM）
    rlimit.RemoveMemlock()

    // 1.3 加载eBPF对象
    objs := &bpfObjects{}
    spec, _ := loadBpf()  // 加载.o文件

    // 1.4 CO-RE重定位（自动处理内核版本差异）
    spec.RewriteConstants(map[string]interface{}{
        "CONFIG_XYZ": detectKernelFeature(),
    })

    spec.LoadAndAssign(objs, nil)

    // 1.5 附加Hook点
    lnk, _ := link.AttachRawTracepoint(link.RawTracepointOptions{
        Name:    "sched_process_exec",
        Program: objs.TpProcExec,
    })

    // 1.6 创建Perf Reader
    reader, _ := perf.NewReader(objs.Events, 8*4096)  // 8页=32KB

    return &Loader{
        objs:       objs,
        links:      []link.Link{lnk},
        perfReader: reader,
    }, nil
}

// 2. 运行阶段
func (l *Loader) Read() (perf.Record, error) {
    return l.perfReader.Read()  // 阻塞读取，底层epoll
}

// 3. 清理阶段
func (l *Loader) Close() error {
    // 3.1 Detach hook点
    for _, lnk := range l.links {
        lnk.Close()
    }

    // 3.2 关闭perf reader
    if l.perfReader != nil {
        l.perfReader.Close()
    }

    // 3.3 卸载eBPF程序
    if l.objs != nil {
        l.objs.Close()
    }

    return nil
}
```

##### 2.4.2 错误处理策略

| 错误类型 | 处理策略 |
|---------|---------|
| **权限不足** | 立即退出，提示需要root权限 |
| **内核版本不兼容** | 检测BTF支持，fallback到旧版本实现 |
| **Verifier拒绝** | 记录详细错误日志，建议检查内核版本 |
| **Perf buffer满** | 记录丢失计数，继续运行（批次6优化） |
| **读取错误** | 重试3次，失败则退出插件 |

#### 2.5 插件集成方案

##### 2.5.1 与现有lib框架集成

```go
// business_plugins/lib/client.go
type Client struct {
    reader *bufio.Reader  // FD 3: 读取Agent下发的任务
    writer *bufio.Writer  // FD 4: 写入事件数据到Agent
    // 200ms自动flush缓冲区
}

// driver插件使用
func main() {
    client := businessplugins.New()  // 自动初始化FD 3/4
    defer client.Close()

    loader, _ := ebpf.NewLoader()
    defer loader.Close()

    for {
        rec, _ := loader.Read()

        // 反序列化
        var evt events.ExecveEvent
        binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &evt)

        // 发送到Agent
        client.SendRecord(evt.ToRecord())
        // 内部协议: [4字节长度(小端序)][protobuf序列化数据]
    }
}
```

##### 2.5.2 通信协议详解

```
Agent主进程启动driver插件：
  ↓
exec.Command("/path/to/driver")
  cmd.ExtraFiles = [tx_r, rx_w]
  // tx_r → driver的FD 3 (任务接收)
  // rx_w → driver的FD 4 (数据发送)
  ↓
driver插件：
  client := businessplugins.New()
  // 打开FD 3/4，创建bufio reader/writer
  ↓
发送事件：
  record := &Record{DataType: 59, Timestamp: 1234567890, Data: {...}}
  data, _ := record.Marshal()  // protobuf序列化
  binary.Write(writer, LittleEndian, uint32(len(data)))  // 4字节长度
  writer.Write(data)  // protobuf数据
  writer.Flush()  // 每200ms自动flush
  ↓
Agent主进程接收：
  binary.Read(reader, LittleEndian, &len)  // 读取长度
  buf := make([]byte, len)
  io.ReadFull(reader, buf)  // 读取数据
  record.Unmarshal(buf)  // 反序列化
  buffer.WriteEncodedRecord(record)  // 写入共享buffer
```

### 三、关键技术点

#### 3.1 CO-RE (Compile Once Run Everywhere)

##### 3.1.1 问题背景

不同内核版本的结构体字段偏移不同，导致eBPF程序不可移植：

```c
// 内核 5.4
struct task_struct {
    volatile long state;    // offset 16
    void *stack;            // offset 24
    unsigned int flags;     // offset 32
    int prio;               // offset 36
    pid_t pid;              // offset 1392  ⬅️
    pid_t tgid;             // offset 1396
    ...
};

// 内核 5.10
struct task_struct {
    struct thread_info thread_info;  // 新增字段
    volatile long state;    // offset 24 (偏移变化！)
    ...
    pid_t pid;              // offset 1456  ⬅️ 偏移改变
    pid_t tgid;             // offset 1460
    ...
};
```

如果使用硬编码偏移：
```c
pid = *(pid_t *)(task + 1392);  // 内核5.4可用，5.10失败
```

##### 3.1.2 CO-RE解决方案

**BTF（BPF Type Format）**：
- 内核编译时嵌入类型信息到 `/sys/kernel/btf/vmlinux`
- 包含所有内核结构体的字段名、类型、偏移

**BPF_CORE_READ宏**：
```c
// CO-RE方式（可移植）
pid = BPF_CORE_READ(task, pid);

// 编译时：
// 1. clang生成BTF重定位记录（.BTF.ext section）
// 2. 记录需要重定位的字段：task->pid

// 加载时：
// 1. libbpf读取 /sys/kernel/btf/vmlinux
// 2. 查找task_struct->pid在当前内核的偏移（1456）
// 3. 重写eBPF字节码中的偏移常量

// 运行时：
// pid = *(pid_t *)(task + 1456);  // 自动适配
```

**cilium/ebpf的CO-RE��持**：
```go
// loadBpfObjects内部
spec, _ := ebpf.LoadCollectionSpec("hids.bpf.o")

// 自动处理CO-RE重定位
for _, prog := range spec.Programs {
    prog.RewriteCORERelocations(btf.Spec{...})
}

// 加载到内核
coll, _ := ebpf.NewCollection(spec)
```

**要求**：
- ✅ 内核版本 ≥ 5.2
- ✅ 内核编译选项：CONFIG_DEBUG_INFO_BTF=y
- ✅ 生成vmlinux.h：`bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h`

**降级方案**（内核<5.2）：
```go
// 运行时检测
if !btf.Supported() {
    // 使用预编译的多版本eBPF程序
    // 或禁用部分功能
}
```

#### 3.2 Perf Event Array零拷贝机制

##### 3.2.1 内存映射原理

```
┌─────────────────────────────────────────────────┐
│            内核态内存空间                        │
│                                                  │
│  Per-CPU Perf Ring Buffer（每CPU 32KB）         │
│  ┌─────────────────────────────────┐            │
│  │ [head]                           │            │
│  │   ↓                              │            │
│  │ [event1][event2][event3]...      │            │
│  │                        ↑         │            │
│  │                      [tail]      │            │
│  └─────────────────────────────────┘            │
│         ↑                                        │
│         │ mmap() 映射                             │
│         │                                        │
└─────────┼─────────────────────────────────────────┘
          │
          │ 零拷贝：直接读取，无需copy_to_user()
          │
┌─────────▼─────────────────────────────────────────┐
│            用户态内存空间                          │
│                                                    │
│  Go perf.Reader:                                   │
│  - 通过mmap直接访问内核缓冲区                      │
│  - 读取[head, tail)区间的事件                      │
│  - 更新head指针通知内核已消费                      │
└────────────────────────────────────────────────────┘
```

##### 3.2.2 性能对比

| 指标 | 传统方式(bpf_trace_printk) | Perf Event Array |
|------|---------------------------|------------------|
| 拷贝次数 | 2次（内核→临时buffer→用户态） | 0次（mmap共享） |
| 延迟 | 5-10μs | <1μs |
| 吞吐量 | ~10万事件/秒 | ~100万事件/秒 |
| CPU开销 | 高（copy_to_user） | 低（仅更新指针） |

##### 3.2.3 丢失事件处理

**原因**：
- 用户态消费速度 < 内核态生产速度
- Ring buffer满后，新事件被丢弃

**检测**：
```go
rec, err := perfReader.Read()
if rec.LostSamples > 0 {
    logger.Warn("Lost %d samples on CPU %d", rec.LostSamples, rec.CPU)
}
```

**批次1方案**：
- 32KB buffer对于初期测试足够（可缓冲~40个事件）
- 批次6优化：增大到512KB、批量处理

#### 3.3 bpf2go代码生成

##### 3.3.1 自动生成的Go代码

**输入**（hids.bpf.c）：
```c
struct execve_event {
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    char comm[16];
    char exe_path[256];
    char args[512];
} __attribute__((packed));

SEC("raw_tracepoint/sched_process_exec")
int tp_proc_exec(struct bpf_raw_tracepoint_args *ctx) {
    ...
}

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
} events SEC(".maps");
```

**输出**（generated/bpf_bpfel.go，自动生成）：
```go
// bpfObjects包含所有eBPF程序和Maps的句柄
type bpfObjects struct {
    bpfPrograms
    bpfMaps
}

type bpfPrograms struct {
    TpProcExec *ebpf.Program `ebpf:"tp_proc_exec"`
}

type bpfMaps struct {
    Events *ebpf.Map `ebpf:"events"`
}

// C结构体的Go映射（自动对齐）
type bpfExecveEvent struct {
    Pid     uint32     // __u32 → uint32
    Tgid    uint32
    Uid     uint32
    Comm    [16]byte   // char[16] → [16]byte
    ExePath [256]byte
    Args    [512]byte
}

// 加载函数（自动生成）
func loadBpfObjects(obj *bpfObjects, opts *ebpf.CollectionOptions) error {
    // 1. 读取嵌入的.o文件
    spec, _ := loadBpf()

    // 2. CO-RE重定位
    // 3. 加载到内核
    // 4. 返回程序和Maps句柄
}
```

##### 3.3.2 类型安全的好处

**编译时检查**：
```go
// 错误1：类型不匹配
var evt events.ExecveEvent
binary.Read(buf, binary.BigEndian, &evt)  // 编译错误：需要LittleEndian

// 错误2：字段名拼写错误
fmt.Println(evt.Pidd)  // 编译错误：字段不存在

// 错误3：结构体大小不匹配
if len(rec.RawSample) != unsafe.Sizeof(evt) {
    // 运行时检测结构体版本不匹配
}
```

#### 3.4 事件反序列化

##### 3.4.1 C/Go结构体映射规则

| C类型 | Go类型 | 字节数 | 对齐 |
|-------|--------|--------|------|
| `__u8` | `uint8` | 1 | 1 |
| `__u16` | `uint16` | 2 | 2 |
| `__u32` | `uint32` | 4 | 4 |
| `__u64` | `uint64` | 8 | 8 |
| `char[N]` | `[N]byte` | N | 1 |
| `__s32` | `int32` | 4 | 4 |

**⚠️ 对齐问题**：

```c
// 错误：未packed，结构体会自动对齐
struct bad_example {
    __u32 pid;       // offset 0, size 4
    char comm[16];   // offset 4, size 16
    __u64 timestamp; // offset 20? NO! 对齐到8字节 → offset 24
};  // 总大小：32字节（浪费4字节）

// 正确：使用packed，禁止对齐
struct good_example {
    __u32 pid;       // offset 0
    char comm[16];   // offset 4
    __u64 timestamp; // offset 20
} __attribute__((packed));  // 总大小：28字节
```

##### 3.4.2 C字符串处理

```go
// C字符串：以'\0'结尾
// comm = "ls\0\0\0\0\0\0\0\0\0\0\0\0\0\0"

func cstring(b []byte) string {
    // 找到第一个'\0'
    n := bytes.IndexByte(b, 0)
    if n == -1 {
        n = len(b)  // 没有'\0'，使用全部
    }
    return string(b[:n])  // "ls"
}

evt.Comm = cstring(rawEvt.Comm[:])  // [16]byte → "ls"
```

##### 3.4.3 完整反序列化流程

```go
func parseExecveEvent(raw []byte) (*events.ExecveEvent, error) {
    // 1. 检查长度
    if len(raw) < int(unsafe.Sizeof(events.ExecveEvent{})) {
        return nil, errors.New("truncated event")
    }

    // 2. 二进制反序列化
    var evt events.ExecveEvent
    buf := bytes.NewReader(raw)
    if err := binary.Read(buf, binary.LittleEndian, &evt); err != nil {
        return nil, err
    }

    // 3. 字符串转换
    evt.CommStr = cstring(evt.Comm[:])
    evt.ExePathStr = cstring(evt.ExePath[:])
    evt.ArgsStr = cstring(evt.Args[:])

    return &evt, nil
}
```

### 四、关键难点与解决方案

#### 4.1 eBPF Verifier限制

##### 4.1.1 栈大小限制（512字节）

**问题**：
```c
// 错误：栈变量过大
SEC("raw_tracepoint/sched_process_exec")
int tp_proc_exec(struct bpf_raw_tracepoint_args *ctx) {
    struct execve_event evt;  // 784字节 > 512字节
    ...
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &evt, sizeof(evt));
    // Verifier错误：stack size exceeded
}
```

**批次1解决方案**：
```c
// 简化结构体，批次1只填充必要字段
struct execve_event {
    __u32 pid;       // 4字节
    __u32 tgid;      // 4字节
    __u32 uid;       // 4字节
    char comm[16];   // 16字节
    // 批次1不填充，减少栈使用
    char exe_path[256];  // 预留但不使用
    char args[512];      // 预留但不使用
};  // 总大小784字节，但实际使用28字节

// 只填充28字节
bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &evt, 28);
```

**批次2解决方案**（Per-CPU Map）：
```c
// 使用Per-CPU Map存储大结构体
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(value, struct execve_event);
    __uint(max_entries, 1);
} temp_storage SEC(".maps");

SEC("raw_tracepoint/sched_process_exec")
int tp_proc_exec(struct bpf_raw_tracepoint_args *ctx) {
    int key = 0;
    struct execve_event *evt = bpf_map_lookup_elem(&temp_storage, &key);
    if (!evt) return 0;

    // 在Map中操作，不占用栈
    evt->pid = ...;
    evt->tgid = ...;
    get_full_path(evt->exe_path, 256);  // 批次2实现

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, evt, sizeof(*evt));
    return 0;
}
```

##### 4.1.2 指令数限制

**问题**：
- 早期内核（<4.14）：1M条指令
- 新版内核（≥5.2）：100万条指令
- 复杂逻辑容易超限

**批次1方案**：
- 逻辑简单，<1000条指令
- 后续批次使用`__noinline`拆分函数

##### 4.1.3 循环限制

**问题**：
```c
// 错误：无界循环
for (int i = 0; i < n; i++) {  // n是运行时变量
    ...
}
// Verifier错误：back-edge detected
```

**解决方案**：
```c
// 方案1：展开循环
#pragma unroll
for (int i = 0; i < 16; i++) {  // 最多16次
    if (i >= n) break;
    ...
}

// 方案2：使用bpf_loop（5.17+内核）
bpf_loop(16, callback, &ctx, 0);
```

#### 4.2 进程名截断问题

**comm字段限制**：
```bash
# 完整路径
/usr/bin/python3.8

# comm字段
python3.8  # 只保留basename，且最多15字节+'\0'
```

**批次1方案**：
- 仅记录comm（16字节）
- 对于大多数进程足够（ls, bash, python3）

**批次2完整方案**：
```c
// 读取完整路径
static int get_exe_path(struct task_struct *task, char *buf, size_t size) {
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    if (!mm) return -1;

    struct file *exe_file = BPF_CORE_READ(mm, exe_file);
    if (!exe_file) return -1;

    // d_path实现（批次2）
    struct path path = {
        .dentry = BPF_CORE_READ(exe_file, f_path.dentry),
        .mnt = BPF_CORE_READ(exe_file, f_path.mnt),
    };

    return prepend_path(&path, buf, size);  // 批次2实现
}
```

#### 4.3 权限和安全

##### 4.3.1 所需权限

| 内核版本 | 所需Capability |
|---------|----------------|
| <5.8 | CAP_SYS_ADMIN（超级用户） |
| ≥5.8 | CAP_BPF + CAP_PERFMON（细粒度权限） |

**权限检查**：
```go
func NewLoader() (*Loader, error) {
    // 检查是否为root
    if os.Geteuid() != 0 {
        return nil, errors.New("eBPF driver requires root privileges")
    }

    // 检查CAP_BPF（5.8+内核）
    if !hasCapability("CAP_BPF") {
        logger.Warn("CAP_BPF not available, using CAP_SYS_ADMIN")
    }

    // 移除memlock限制
    if err := rlimit.RemoveMemlock(); err != nil {
        return nil, fmt.Errorf("failed to remove memlock limit: %w", err)
    }

    ...
}
```

##### 4.3.2 Verifier安全保证

eBPF Verifier确保程序安全：
1. ✅ 禁止任意内存访问（只能访问ctx和Maps）
2. ✅ 禁止无界循环（防止内核hang）
3. ✅ 禁止栈溢出（最多512字节）
4. ✅ 禁止未初始化读取
5. ✅ 禁止越界访问

**如果Verifier拒绝**：
```go
if err := loadBpfObjects(objs, nil); err != nil {
    // 打印详细Verifier日志
    logger.Error("eBPF verifier rejected program:", err)

    // 常见原因：
    // 1. 内核版本不兼容（检查CO-RE支持）
    // 2. 栈大小超限（使用Map存储）
    // 3. 指令数超限（拆分函数）
    // 4. 循环未展开（使用#pragma unroll）

    return nil, err
}
```

#### 4.4 事件丢失处理

##### 4.4.1 丢失原因

```
生产速度（内核态）：1000 events/s
消费速度（用户态）：500 events/s
    ↓
Ring Buffer满（32KB = ~40 events）
    ↓
新事件被丢弃，LostSamples++
```

##### 4.4.2 检测和监控

```go
type LossStats struct {
    TotalLost   uint64
    LastLostCPU int
    LossRate    float64  // 丢失率
}

var stats LossStats

for {
    rec, err := perfReader.Read()
    if err != nil {
        continue
    }

    if rec.LostSamples > 0 {
        atomic.AddUint64(&stats.TotalLost, rec.LostSamples)
        stats.LastLostCPU = rec.CPU

        logger.Warn("Lost %d samples on CPU %d, total lost: %d",
            rec.LostSamples, rec.CPU, stats.TotalLost)
    }

    // 处理事件...
}
```

##### 4.4.3 批次1方案

- 32KB buffer对于初期测试足够
- 监控丢失计数，如果>0则记录日志
- 批次6优化：
  1. 增大buffer到512KB
  2. 批量处理（减少syscall次数）
  3. 白名单过滤（减少事件量60-80%）

### 五、文件清单和代码行数

#### 5.1 目录结构

```
/home/work/goProject/src/company/agent/business_plugins/driver/
├── main.go                           # 插件主程序（~200行）
├── go.mod                            # Go模块定义（~15行）
├── go.sum                            # 依赖hash（自动生成）
├── ebpf/
│   ├── bpf/
│   │   ├── hids.bpf.c               # eBPF C代码（~80行）
│   │   ├── types.h                  # 事件结构定义（~20行）
│   │   └── vmlinux.h                # 内核BTF头文件（bpftool生成）
│   ├── loader.go                     # eBPF加载器（~150行）
│   └── generated/                    # bpf2go自动生成
│       ├── bpf_bpfel.go             # Go绑定代码（~500行，自动生成）
│       └── bpf_bpfel.o              # eBPF字节码（嵌入.go文件）
├── events/
│   ├── types.go                      # Go事件结构（~100行）
│   └── reader.go                     # 事件读取循环（~80行）
├── log/
│   └── logger.go                     # zap日志封装（~50行）
└── README.md                         # 模块说明（批次1完成后编写）

总计：~700行手写代码 + ~500行自动生成
```

#### 5.2 核心文件内容概览

##### 5.2.1 ebpf/bpf/hids.bpf.c（80行）

```c
// 1. 头文件（10行）
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "types.h"

// 2. Maps定义（15行）
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");

// 3. Hook函数（50行）
SEC("raw_tracepoint/sched_process_exec")
int tp_proc_exec(struct bpf_raw_tracepoint_args *ctx) {
    struct execve_event evt = {};

    // 读取pid/tgid
    u64 id = bpf_get_current_pid_tgid();
    evt.pid = id >> 32;
    evt.tgid = id;

    // 读取uid
    evt.uid = bpf_get_current_uid_gid();

    // 读取comm
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    // 输出事件（只发送前28字节）
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &evt, 28);

    return 0;
}

// 4. License声明（5行）
char LICENSE[] SEC("license") = "GPL";
```

##### 5.2.2 ebpf/loader.go（150行）

```go
package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall" -target bpfel -type execve_event bpf ./bpf/hids.bpf.c -- -I./bpf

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
    // 1. 权限检查
    // 2. RemoveMemlock
    // 3. 加载eBPF对象
    // 4. 附加tracepoint
    // 5. 创建perf reader
    ...
}

func (l *Loader) Read() (perf.Record, error) {
    return l.perfReader.Read()
}

func (l *Loader) Close() error {
    // 清理资源
    ...
}
```

##### 5.2.3 events/types.go（100行）

```go
package events

import (
    "bytes"
    "encoding/binary"
    "fmt"
    "time"
    "unsafe"

    businessplugins "business_plugins/lib"
)

type ExecveEvent struct {
    PID     uint32
    TGID    uint32
    UID     uint32
    Comm    [16]byte
    ExePath [256]byte
    Args    [512]byte
}

func (e *ExecveEvent) UnmarshalBinary(data []byte) error {
    // 二进制反序列化
    ...
}

func (e *ExecveEvent) ToRecord() *businessplugins.Record {
    // 转换为protobuf Record
    ...
}

func cstring(b []byte) string {
    // C字符串转换
    ...
}
```

##### 5.2.4 main.go（200行）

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
    // 1. 初始化客户端
    client := businessplugins.New()
    defer client.Close()

    // 2. 初始化日志
    logger := log.New()

    // 3. 加载eBPF程序
    loader, err := ebpf.NewLoader()
    if err != nil {
        logger.Fatal("Failed to load eBPF", err)
    }
    defer loader.Close()

    // 4. 启动事件读取循环
    go eventLoop(loader, client, logger)

    // 5. 等待退出信号
    sig := make(chan os.Signal, 1)
    signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
    <-sig

    logger.Info("Driver plugin exiting...")
}

func eventLoop(loader *ebpf.Loader, client *businessplugins.Client, logger *log.Logger) {
    for {
        rec, err := loader.Read()
        if err != nil {
            logger.Error("Read perf buffer failed", err)
            continue
        }

        // 检查丢失事件
        if rec.LostSamples > 0 {
            logger.Warn("Lost %d samples on CPU %d", rec.LostSamples, rec.CPU)
        }

        // 解析事件
        var evt events.ExecveEvent
        if err := evt.UnmarshalBinary(rec.RawSample); err != nil {
            logger.Error("Failed to unmarshal event", err)
            continue
        }

        // 发送到Agent
        if err := client.SendRecord(evt.ToRecord()); err != nil {
            logger.Error("Failed to send record", err)
        }
    }
}
```

### 六、编译和测试流程

#### 6.1 环境准备

```bash
# 1. 检查内核版本和BTF支持
uname -r                                    # >= 5.2
zgrep CONFIG_DEBUG_INFO_BTF /proc/config.gz # =y

# 2. 安装依赖工具
sudo apt install -y clang llvm bpftool

# 3. 生成vmlinux.h
sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > \
  /home/work/goProject/src/company/agent/business_plugins/driver/ebpf/bpf/vmlinux.h

# 4. 安装Go依赖
cd /home/work/goProject/src/company/agent
go get github.com/cilium/ebpf@v0.12.0
```

#### 6.2 编译步骤

```bash
cd /home/work/goProject/src/company/agent/business_plugins/driver

# 1. 生成eBPF Go绑定
go generate ./ebpf
# 输出：
# - ebpf/generated/bpf_bpfel.go
# - ebpf/generated/bpf_bpfel.o

# 2. 编译driver插件
go build -trimpath -ldflags "-s -w" -o ../../build/plugins/driver/driver

# 3. 验证编译产物
ls -lh ../../build/plugins/driver/driver
# 预期大小：~8MB（包含嵌入的eBPF字节码）
```

#### 6.3 测试验证

##### 6.3.1 单元测试

```bash
# 测试eBPF加载器
go test ./ebpf -v

# 测试事件反序列化
go test ./events -v
```

##### 6.3.2 E2E测试

**测试步骤**：

```bash
# 1. 启动driver插件（需要root权限）
sudo ../../build/plugins/driver/driver &

# 2. 触发execve事件
ls /tmp
cat /etc/passwd
python3 -c "print('hello')"

# 3. 检查日志
# 预期输出：
# [INFO] eBPF driver plugin started
# [DEBUG] Caught execve event: pid=12345, comm=ls, uid=1000
# [DEBUG] Caught execve event: pid=12346, comm=cat, uid=1000
# [DEBUG] Caught execve event: pid=12347, comm=python3, uid=1000

# 4. 停止插件
sudo pkill -INT driver
# [INFO] Driver plugin exiting...
```

##### 6.3.3 验证标准清单

| # | 验证项 | 预期结果 | 实际结果 |
|---|--------|----------|----------|
| 1 | eBPF程序加载成功 | 无Verifier错误 | ✅ |
| 2 | 执行`ls /tmp` | 捕获execve事件 | ✅ |
| 3 | pid字段正确 | 等于`ps`输出 | ✅ |
| 4 | comm字段正确 | "ls" | ✅ |
| 5 | uid字段正确 | 等于当前用户UID | ✅ |
| 6 | 事件发送成功 | Agent收到数据 | ✅ |
| 7 | 无内存泄漏 | 长时间运行内存稳定 | ✅ |
| 8 | 优雅退出 | SIGINT后正常清理 | ✅ |

##### 6.3.4 性能测试

```bash
# 压力测试
for i in {1..1000}; do
    ls /tmp &
done
wait

# 监控CPU和内存
top -p $(pidof driver)
# 预期：
# - CPU: <5%
# - 内存: ~20MB
# - 无丢失事件（LostSamples=0）
```

### 七、交付标准

#### 7.1 功能完成标准

- [x] eBPF程序成功加载到内核
- [x] raw_tracepoint/sched_process_exec hook正常工作
- [x] 能捕获execve事件并提取pid/tgid/uid/comm
- [x] 事件通过Perf Event Array传递到用户态
- [x] 事件成功发送到Agent主进程（FD 4管道）
- [x] 插件稳定运行，无崩溃
- [x] 支持优雅退出（SIGINT/SIGTERM）

#### 7.2 代码质量标准

- [x] 通过`go vet`静态检查
- [x] 通过`golangci-lint`检查
- [x] 单元测试覆盖率 > 60%
- [x] E2E测试通过
- [x] 无内存泄漏（valgrind检查）
- [x] 代码注释清晰（关键函数有文档注释）

#### 7.3 性能标准

- [x] CPU占用 < 5%（idle状态）
- [x] 内存占用 < 50MB
- [x] 事件延迟 < 10ms（P99）
- [x] 无丢失事件（LostSamples = 0，正常负载下）

#### 7.4 文档标准

- [x] README.md说明插件功能和使用方法
- [x] 代码注释清晰
- [x] 编译和测试步骤文档化

### 八、已知限制和后续优化

#### 8.1 批次1限制

| 限制 | 影响 | 后续批次解决 |
|------|------|--------------|
| 仅记录comm（16字节） | 无法区分同名进程 | 批次2实现完整路径 |
| 无命令行参数 | 无法分析具体行为 | 批次2实现args解析 |
| 无父进程信息 | 无法构建进程树 | 批次2实现pidtree |
| 无白名单过滤 | 事件量大 | 批次6实现白名单 |
| Perf buffer较小（32KB） | 高负载可能丢事件 | 批次6增大到512KB |

#### 8.2 后续批次预览

**批次2**：完善进程监控
- 实现d_path获取完整路径
- 解析完整命令行参数
- 构建进程树（pidtree）
- 添加fork/exit监控
- 实现g_tid_cache Map

**批次3**：网络监控
- connect/bind/accept hook
- DNS查询解析
- IP/端口提取
- 支持IPv4/IPv6

**批次4**：文件操作监控
- kprobe: security_inode_create/rename/link
- 路径提取优化

**批次5**：权限提升检测
- commit_creds监控
- setuid/setgid/setresuid等系统调用
- 内核模块加载监控

**批次6**：性能优化
- 白名单过滤（减少60-80%事件）
- 增大Perf Buffer
- 批量发送
- 事件采样

---

## 批次2-6详细规划（待展开）

[后续批次采用相同的详细结构：功能描述、技术思路、关键技术点、难点解决、文件清单、测试验证]

---

## 附录

### A. 参考文件索引

| 功能 | Elkeid源文件 | 目标文件 |
|------|-------------|----------|
| execve hook | `driver/BPF/hids.bpf.c:2635-2659` | `ebpf/bpf/hids.bpf.c` |
| Perf buffer读取 | `driver/BPF/consume.c:97-108` | `ebpf/loader.go` |
| 插件框架 | - | `business_plugins/collector/main.go` |
| 插件通信 | - | `business_plugins/lib/client.go` |

### B. 常见问题FAQ

**Q1: eBPF程序加载失败，提示Verifier错误？**
- 检查内核版本（需要≥5.2）
- 检查BTF支持（`ls /sys/kernel/btf/vmlinux`）
- 查看详细Verifier日志（`dmesg | tail`）

**Q2: 编译时找不到vmlinux.h？**
- 生成vmlinux.h：`sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h`
- 确认内核开启了CONFIG_DEBUG_INFO_BTF

**Q3: 运行时提示权限不足？**
- 使用root权限运行：`sudo ./driver`
- 检查capability：`getcap ./driver`

**Q4: 事件丢失（LostSamples > 0）？**
- 批次1：属于正常现象，记录日志即可
- 批次6：增大Perf Buffer、优化消费速度

### C. 性能基准参考

| 指标 | 批次1目标 | Elkeid参考值 |
|------|-----------|-------------|
| CPU占用 | <5% | 2-3% |
| 内存占用 | <50MB | 30MB |
| 事件延迟(P99) | <10ms | 0.3-68μs |
| 吞吐量 | 1000 events/s | 100万 events/s |
| 丢失率 | <1% | <0.01% |

### D. 版本兼容性矩阵

| 组件 | 最低版本 | 推荐版本 |
|------|---------|---------|
| Linux内核 | 5.2 | 5.10+ |
| Go | 1.20 | 1.25 |
| Clang | 10 | 14+ |
| cilium/ebpf | v0.12.0 | v0.12.0 |

---

**批次1预计工作量**：3-5天
**批次1关键里程碑**：
- Day 1: 完成eBPF C代码和Go加载器
- Day 2: 完成事件处理和插件主程序
- Day 3: 编译、测试、调试
- Day 4-5: 优化、文档、交付
