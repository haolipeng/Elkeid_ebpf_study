// SPDX-License-Identifier: GPL-2.0
/*
 * event_helpers.h
 *
 * Common helper functions for event serialization
 * Replaces the complex macro system in xfer.h
 */

#ifndef _HIDS_EVENT_HELPERS_H_
#define _HIDS_EVENT_HELPERS_H_

#include "vmlinux.h"
#include "hids.h"

/*
 * Constants
 */
#ifndef SD_EVENT_MAX
#define SD_EVENT_MAX    (16384)
#define SD_EVENT_MASK   (SD_EVENT_MAX - 1)
#endif

#define SD_STR_MAX      (2048)
#define SD_STR_MASK     (SD_STR_MAX - 1)

#ifndef ALIGN
#define __ALIGN_KERNEL(x, a)        __ALIGN_KERNEL_MASK(x, (typeof(x))(a) - 1)
#define __ALIGN_KERNEL_MASK(x, mask) (((x) + (mask)) & ~(mask))
#define ALIGN(x, a)                 __ALIGN_KERNEL((x), (a))
#endif

#ifndef likely
#define likely(x)       __builtin_expect(!!(x), 1)
#define unlikely(x)     __builtin_expect(!!(x), 0)
#endif

/*
 * Basic types for event structure
 */

/* Event header - common to all events */
struct sd_event_head {
    uint32_t size;  /* total size in bytes */
    uint32_t eid;   /* event type id */
};

/* IPv4 address */
struct ipaddr_v4 {
    union {
        uint8_t     v4_addr8[4];
        uint32_t    v4_addr32;
    };
} __attribute__((packed));

/* IPv6 address */
struct ipaddr_v6 {
    union {
        uint8_t     v6_addr8[16];
        uint16_t    v6_addr16[8];
        uint32_t    v6_addr32[4];
    };
} __attribute__((packed));

/* User credentials (8 x uint32) */
struct sd_xids {
    uint32_t xids[8];
} __attribute__((packed));

/*
 * String field layout:
 *   uint32_t = (length << 16) | offset
 *   where offset is relative to p_data[0]
 */
#define STR_FIELD_SET(field, off, len)  ((field) = ((uint32_t)(len) << 16) | (off))
#define STR_FIELD_CLEAR(field)          ((field) = 0)

/*
 * Helper functions for packing data into event buffer
 *
 * All pack_* functions operate on:
 *   - ev: pointer to event structure
 *   - p_data: flexible array at end of event for string data
 *   - str_used: current offset in p_data (updated after each string)
 */

/* Pack string with bpf_probe_read_str (auto-detect length, null-terminated) */
static __always_inline void pack_stl(char *p_data, uint32_t *field,
                                      uint32_t *str_used, char *src, int max_len)
{
    if (likely(max_len > 0)) {
        int rc = bpf_probe_read_str(&p_data[*str_used & SD_STR_MASK],
                                     __builtin_constant_p(max_len) ? max_len :
                                           (max_len & SD_STR_MASK), src);
        if (rc > 1) {
            STR_FIELD_SET(*field, *str_used, rc - 1);
            *str_used += rc;
        } else {
            STR_FIELD_CLEAR(*field);
        }
    } else {
        STR_FIELD_CLEAR(*field);
    }
}

/* Pack string from kernel memory */
static __always_inline void pack_ksl(char *p_data, uint32_t *field,
                                      uint32_t *str_used, char *src, int len)
{
    if (likely(len > 0)) {
        STR_FIELD_SET(*field, *str_used, len);
        bpf_probe_read_kernel(&p_data[*str_used & SD_STR_MASK],
                              __builtin_constant_p(len) ? len :
                                    (len & SD_STR_MASK), src);
        *str_used += len;
    } else {
        STR_FIELD_CLEAR(*field);
    }
}

/* Pack string from user memory */
static __always_inline void pack_usl(char *p_data, uint32_t *field,
                                      uint32_t *str_used, char *src, int len)
{
    if (likely(len > 0)) {
        STR_FIELD_SET(*field, *str_used, len);
        bpf_probe_read_user(&p_data[*str_used & SD_STR_MASK],
                            __builtin_constant_p(len) ? len :
                                  (len & SD_STR_MASK), src);
        *str_used += len;
    } else {
        STR_FIELD_CLEAR(*field);
    }
}

/* Pack IPv4 address */
static __always_inline void pack_ip4(struct ipaddr_v4 *dst, uint32_t src)
{
    dst->v4_addr32 = src;
}

/* Pack IPv6 address (from pointer) */
static __always_inline void pack_ip6(struct ipaddr_v6 *dst, void *src)
{
    __builtin_memcpy(dst, src, sizeof(struct ipaddr_v6));
}

/* Pack user credentials */
static __always_inline void pack_xids(struct sd_xids *dst, void *src)
{
    __builtin_memcpy(dst, src, sizeof(struct sd_xids));
}

/*
 * Common field packing for all events (ENTRY_COMMON expansion)
 *
 * This packs the standard fields present in most events:
 *   - xid, uid, exe_path, pid, ppid, pgid, tgid, sid, epoch,
 *   - comm, nodename, mntns_id, root_mntns_id
 */
struct event_common_fields {
    uint32_t e_xid;
    uint32_t d_uid;
    uint32_t s_exe_path;    /* string field */
    uint32_t d_pid;
    uint32_t d_ppid;
    uint32_t d_pgid;
    uint32_t d_tgid;
    uint32_t d_sid;
    uint32_t d_epoch;
    uint32_t s_comm;        /* string field */
    uint32_t s_nodename;    /* string field */
    uint64_t d_mntns_id;
    uint64_t d_root_mntns_id;
};

static __always_inline void pack_common_fields(
    struct event_common_fields *fields,
    char *p_data,
    uint32_t *str_used,
    struct proc_tid *tid,
    uint32_t xid)
{
    fields->e_xid = xid;
    fields->d_uid = tid->xids.uid;
    pack_stl(p_data, &fields->s_exe_path, str_used, tid->exe_path, tid->exe_path_len);
    fields->d_pid = (pid_t)bpf_get_current_pid_tgid();
    fields->d_ppid = tid->ppid;
    fields->d_pgid = tid->pgid;
    fields->d_tgid = (pid_t)(bpf_get_current_pid_tgid() >> 32);
    fields->d_sid = tid->sid;
    fields->d_epoch = tid->epoch;
    pack_stl(p_data, &fields->s_comm, str_used, tid->comm, TASK_COMM_LEN);
    pack_stl(p_data, &fields->s_nodename, str_used, tid->node, tid->node_len);
    fields->d_mntns_id = tid->mntns_id;
    fields->d_root_mntns_id = tid->root_mntns_id;
}

/*
 * Event submission helpers
 *
 * These functions use maps and helpers defined in hids.bpf.c:
 *   - events: perf event array map
 *   - g_percpu_data: per-cpu array for event buffers
 *   - sd_get_percpu_data(): allocate from per-cpu map
 */

/* Forward declarations - defined in hids.bpf.c */
static struct proc_tid *find_current_tid(void);
static void *sd_get_percpu_data(uint32_t size, int id);

#ifndef BPF_F_CURRENT_CPU
#define BPF_F_CURRENT_CPU 4294967295ULL
#endif

/* Allocate event buffer from per-cpu map */
static __always_inline void *event_alloc(uint32_t size)
{
    return sd_get_percpu_data(size, 0);
}

/* Release event buffer (no-op for per-cpu array) */
static __always_inline void event_free(void *ev)
{
    /* no-op: per-cpu array doesn't need explicit release */
}

/* Submit event to perf buffer - events map defined in hids.bpf.c */
#define event_submit(ctx, ev, size) \
    bpf_perf_event_output((ctx), &events, BPF_F_CURRENT_CPU, (ev), (size) & SD_EVENT_MASK)

#endif /* _HIDS_EVENT_HELPERS_H_ */
