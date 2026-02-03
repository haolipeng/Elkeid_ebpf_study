// SPDX-License-Identifier: GPL-2.0
/*
 * event_print.h
 *
 * Event serialization functions
 * Expanded from SD_XFER_DEFINE_N macro
 *
 * Each xxx_print() function:
 *   1. Gets current process info (proc_tid)
 *   2. Calculates required buffer size
 *   3. Allocates event buffer from per-cpu map
 *   4. Packs header, common fields, and event-specific fields
 *   5. Submits event to perf buffer
 */

#ifndef _HIDS_EVENT_PRINT_H_
#define _HIDS_EVENT_PRINT_H_

#include "event_types.h"

/* Forward declaration - implemented in hids.bpf.c */
static struct proc_tid *find_current_tid(void);

/*
 * Helper macro to pack common fields
 * Used by most events except call_usermodehelper_exec
 */
#define PACK_COMMON_FIELDS(ev, tid, xid, p_data, str_used)              \
    do {                                                                 \
        (ev)->e_xid = (xid);                                            \
        (ev)->d_uid = (tid)->xids.uid;                                  \
        pack_stl((p_data), &(ev)->s_exe_path, &(str_used),              \
                 (tid)->exe_path, (tid)->exe_path_len);                 \
        (ev)->d_pid = (pid_t)bpf_get_current_pid_tgid();                \
        (ev)->d_ppid = (tid)->ppid;                                     \
        (ev)->d_pgid = (tid)->pgid;                                     \
        (ev)->d_tgid = (pid_t)(bpf_get_current_pid_tgid() >> 32);       \
        (ev)->d_sid = (tid)->sid;                                       \
        (ev)->d_epoch = (tid)->epoch;                                   \
        pack_stl((p_data), &(ev)->s_comm, &(str_used),                  \
                 (tid)->comm, TASK_COMM_LEN);                           \
        pack_stl((p_data), &(ev)->s_nodename, &(str_used),              \
                 (tid)->node, (tid)->node_len);                         \
        (ev)->d_mntns_id = (tid)->mntns_id;                             \
        (ev)->d_root_mntns_id = (tid)->root_mntns_id;                   \
    } while (0)

/* ============================================================
 * prctl_print - syscall 157
 * ============================================================ */
static __always_inline int prctl_print(void *ctx, int option,
                                        char *newname, int newname_len)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2; /* -ENOENT */

    /* Calculate string data size */
    uint32_t __tr_used = 0;
    uint32_t __tr_size = newname_len;

    /* Calculate total size and validate */
    __tr_size = ALIGN(sizeof(struct event_prctl) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7; /* -E2BIG */

    /* Allocate event buffer */
    struct event_prctl *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    /* Pack header */
    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_PRCTL;
    __ev->e_meta = sizeof(*__ev);

    /* Pack common fields */
    PACK_COMMON_FIELDS(__ev, __tid, 157, __ev->p_data, __tr_used);

    /* Pack event-specific fields */
    __ev->d_option = option;
    pack_stl(__ev->p_data, &__ev->s_newname, &__tr_used, newname, newname_len);

    /* Submit event */
    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * execve0_print - syscall 59, no socket info
 * ============================================================ */
static __always_inline int execve0_print(void *ctx,
                                          char *cwd, int cwd_len,
                                          char *tmp_stdin, int in_len,
                                          char *tmp_stdout, int out_len,
                                          char *tty_name, int tty_len,
                                          char *ssh_conn, int ssh_conn_len,
                                          char *ld_preload, int ld_preload_len,
                                          char *ld_lib_path, int ld_lib_path_len,
                                          int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->args_len + cwd_len + in_len + out_len +
                          __tid->pidtree_len + tty_len + ssh_conn_len +
                          ld_preload_len + ld_lib_path_len;

    __tr_size = ALIGN(sizeof(struct event_execve0) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_execve0 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_EXECVE0;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 59, __ev->p_data, __tr_used);

    /* Event-specific fields */
    pack_stl(__ev->p_data, &__ev->s_args, &__tr_used, __tid->args, __tid->args_len);
    pack_stl(__ev->p_data, &__ev->s_cwd, &__tr_used, cwd, cwd_len);
    pack_stl(__ev->p_data, &__ev->s_tmp_stdin, &__tr_used, tmp_stdin, in_len);
    pack_stl(__ev->p_data, &__ev->s_tmp_stdout, &__tr_used, tmp_stdout, out_len);
    __ev->d_dip = -1;
    __ev->d_dport = -1;
    __ev->d_sip = -1;
    __ev->d_sport = -1;
    __ev->d_sa_family = -1;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);
    pack_stl(__ev->p_data, &__ev->s_tty_name, &__tr_used, tty_name, tty_len);
    __ev->d_socket_pid = -1;
    pack_stl(__ev->p_data, &__ev->s_ssh_conn, &__tr_used, ssh_conn, ssh_conn_len);
    pack_stl(__ev->p_data, &__ev->s_ld_preload, &__tr_used, ld_preload, ld_preload_len);
    pack_stl(__ev->p_data, &__ev->s_ld_lib_path, &__tr_used, ld_lib_path, ld_lib_path_len);
    __ev->d_retval = retval;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * execve4_print - syscall 59, with IPv4 socket info
 * ============================================================ */
static __always_inline int execve4_print(void *ctx,
                                          char *cwd, int cwd_len,
                                          char *tmp_stdin, int in_len,
                                          char *tmp_stdout, int out_len,
                                          __be32 dip, int dport,
                                          __be32 sip, int sport,
                                          int socket_pid,
                                          char *tty_name, int tty_len,
                                          char *ssh_conn, int ssh_conn_len,
                                          char *ld_preload, int ld_preload_len,
                                          char *ld_lib_path, int ld_lib_path_len,
                                          int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->args_len + cwd_len + in_len + out_len +
                          __tid->pidtree_len + tty_len + ssh_conn_len +
                          ld_preload_len + ld_lib_path_len;

    __tr_size = ALIGN(sizeof(struct event_execve4) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_execve4 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_EXECVE4;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 59, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_args, &__tr_used, __tid->args, __tid->args_len);
    pack_stl(__ev->p_data, &__ev->s_cwd, &__tr_used, cwd, cwd_len);
    pack_stl(__ev->p_data, &__ev->s_tmp_stdin, &__tr_used, tmp_stdin, in_len);
    pack_stl(__ev->p_data, &__ev->s_tmp_stdout, &__tr_used, tmp_stdout, out_len);
    pack_ip4(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip4(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_sa_family = 2; /* AF_INET */
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);
    pack_stl(__ev->p_data, &__ev->s_tty_name, &__tr_used, tty_name, tty_len);
    __ev->d_socket_pid = socket_pid;
    pack_stl(__ev->p_data, &__ev->s_ssh_conn, &__tr_used, ssh_conn, ssh_conn_len);
    pack_stl(__ev->p_data, &__ev->s_ld_preload, &__tr_used, ld_preload, ld_preload_len);
    pack_stl(__ev->p_data, &__ev->s_ld_lib_path, &__tr_used, ld_lib_path, ld_lib_path_len);
    __ev->d_retval = retval;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

#if IS_ENABLED(CONFIG_IPV6)
/* ============================================================
 * execve6_print - syscall 59, with IPv6 socket info
 * ============================================================ */
static __always_inline int execve6_print(void *ctx,
                                          char *cwd, int cwd_len,
                                          char *tmp_stdin, int in_len,
                                          char *tmp_stdout, int out_len,
                                          struct in6_addr *dip, int dport,
                                          struct in6_addr *sip, int sport,
                                          int socket_pid,
                                          char *tty_name, int tty_len,
                                          char *ssh_conn, int ssh_conn_len,
                                          char *ld_preload, int ld_preload_len,
                                          char *ld_lib_path, int ld_lib_path_len,
                                          int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->args_len + cwd_len + in_len + out_len +
                          __tid->pidtree_len + tty_len + ssh_conn_len +
                          ld_preload_len + ld_lib_path_len;

    __tr_size = ALIGN(sizeof(struct event_execve6) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_execve6 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_EXECVE6;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 59, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_args, &__tr_used, __tid->args, __tid->args_len);
    pack_stl(__ev->p_data, &__ev->s_cwd, &__tr_used, cwd, cwd_len);
    pack_stl(__ev->p_data, &__ev->s_tmp_stdin, &__tr_used, tmp_stdin, in_len);
    pack_stl(__ev->p_data, &__ev->s_tmp_stdout, &__tr_used, tmp_stdout, out_len);
    pack_ip6(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip6(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_sa_family = 10; /* AF_INET6 */
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);
    pack_stl(__ev->p_data, &__ev->s_tty_name, &__tr_used, tty_name, tty_len);
    __ev->d_socket_pid = socket_pid;
    pack_stl(__ev->p_data, &__ev->s_ssh_conn, &__tr_used, ssh_conn, ssh_conn_len);
    pack_stl(__ev->p_data, &__ev->s_ld_preload, &__tr_used, ld_preload, ld_preload_len);
    pack_stl(__ev->p_data, &__ev->s_ld_lib_path, &__tr_used, ld_lib_path, ld_lib_path_len);
    __ev->d_retval = retval;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}
#endif

/* ============================================================
 * connect4_print - syscall 42, IPv4
 * ============================================================ */
static __always_inline int connect4_print(void *ctx,
                                           __be32 dip, int dport,
                                           __be32 sip, int sport,
                                           int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_connect4) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_connect4 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_CONNECT4;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 42, __ev->p_data, __tr_used);

    __ev->d_sa_family = 2; /* AF_INET */
    pack_ip4(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip4(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_retval = retval;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

#if IS_ENABLED(CONFIG_IPV6)
/* ============================================================
 * connect6_print - syscall 42, IPv6
 * ============================================================ */
static __always_inline int connect6_print(void *ctx,
                                           struct in6_addr *dip, int dport,
                                           struct in6_addr *sip, int sport,
                                           int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_connect6) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_connect6 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_CONNECT6;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 42, __ev->p_data, __tr_used);

    __ev->d_sa_family = 10; /* AF_INET6 */
    pack_ip6(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip6(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_retval = retval;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}
#endif

/* ============================================================
 * dns4_print - syscall 601, IPv4 DNS
 * ============================================================ */
static __always_inline int dns4_print(void *ctx,
                                       __be32 dip, int dport,
                                       __be32 sip, int sport,
                                       int opcode, int rcode,
                                       char *dom, int dom_len,
                                       int type)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = dom_len + __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_dns4) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_dns4 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_DNS4;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 601, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_dom, &__tr_used, dom, dom_len);
    __ev->d_sa_family = 2; /* AF_INET */
    pack_ip4(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip4(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_opcode = opcode;
    __ev->d_rcode = rcode;
    __ev->d_type = type;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

#if IS_ENABLED(CONFIG_IPV6)
/* ============================================================
 * dns6_print - syscall 601, IPv6 DNS
 * ============================================================ */
static __always_inline int dns6_print(void *ctx,
                                       struct in6_addr *dip, int dport,
                                       struct in6_addr *sip, int sport,
                                       int opcode, int rcode,
                                       char *name, int name_len,
                                       int type)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = name_len + __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_dns6) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_dns6 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_DNS6;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 601, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_name, &__tr_used, name, name_len);
    __ev->d_sa_family = 10; /* AF_INET6 */
    pack_ip6(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip6(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_opcode = opcode;
    __ev->d_rcode = rcode;
    __ev->d_type = type;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}
#endif

/* ============================================================
 * create4_print - syscall 602, IPv4 file create
 * ============================================================ */
static __always_inline int create4_print(void *ctx,
                                          char *pathstr, int pathstr_len,
                                          __be32 dip, int dport,
                                          __be32 sip, int sport,
                                          pid_t socket_pid,
                                          char *s_id)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = pathstr_len + 32 + __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_create4) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_create4 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_CREATE4;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 602, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_pathstr, &__tr_used, pathstr, pathstr_len);
    pack_ip4(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip4(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_sa_family = 2; /* AF_INET */
    __ev->d_socket_pid = socket_pid;
    pack_stl(__ev->p_data, &__ev->s_s_id, &__tr_used, s_id, 32);
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * create0_print - syscall 602, file create without socket
 * ============================================================ */
static __always_inline int create0_print(void *ctx,
                                          char *pathstr, int pathstr_len,
                                          char *s_id)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = pathstr_len + 32 + __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_create0) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_create0 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_CREATE0;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 602, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_pathstr, &__tr_used, pathstr, pathstr_len);
    __ev->d_dip = -1;
    __ev->d_dport = -1;
    __ev->d_sip = -1;
    __ev->d_sport = -1;
    __ev->d_sa_family = -1;
    __ev->d_socket_pid = -1;
    pack_stl(__ev->p_data, &__ev->s_s_id, &__tr_used, s_id, 32);
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

#if IS_ENABLED(CONFIG_IPV6)
/* ============================================================
 * create6_print - syscall 602, IPv6 file create
 * ============================================================ */
static __always_inline int create6_print(void *ctx,
                                          char *pathstr, int pathstr_len,
                                          struct in6_addr *dip, int dport,
                                          struct in6_addr *sip, int sport,
                                          pid_t socket_pid,
                                          char *s_id)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = pathstr_len + 32 + __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_create6) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_create6 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_CREATE6;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 602, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_pathstr, &__tr_used, pathstr, pathstr_len);
    pack_ip6(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip6(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_sa_family = 10; /* AF_INET6 */
    __ev->d_socket_pid = socket_pid;
    pack_stl(__ev->p_data, &__ev->s_s_id, &__tr_used, s_id, 32);
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}
#endif

/* ============================================================
 * rename_print - syscall 82
 * ============================================================ */
static __always_inline int rename_print(void *ctx,
                                         char *oldname, int oldname_len,
                                         char *newname, int newname_len,
                                         char *s_id)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = oldname_len + newname_len + 32;

    __tr_size = ALIGN(sizeof(struct event_rename) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_rename *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_RENAME;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 82, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_oldname, &__tr_used, oldname, oldname_len);
    pack_stl(__ev->p_data, &__ev->s_newname, &__tr_used, newname, newname_len);
    pack_stl(__ev->p_data, &__ev->s_s_id, &__tr_used, s_id, 32);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * link_print - syscall 86
 * ============================================================ */
static __always_inline int link_print(void *ctx,
                                       char *oldname, int oldname_len,
                                       char *newname, int newname_len,
                                       char *s_id)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = oldname_len + newname_len + 32;

    __tr_size = ALIGN(sizeof(struct event_link) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_link *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_LINK;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 86, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_oldname, &__tr_used, oldname, oldname_len);
    pack_stl(__ev->p_data, &__ev->s_newname, &__tr_used, newname, newname_len);
    pack_stl(__ev->p_data, &__ev->s_s_id, &__tr_used, s_id, 32);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * bind4_print - syscall 49, IPv4
 * ============================================================ */
static __always_inline int bind4_print(void *ctx,
                                        __be32 sip, int sport,
                                        int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_bind4) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_bind4 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_BIND4;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 49, __ev->p_data, __tr_used);

    __ev->d_sa_family = 2; /* AF_INET */
    pack_ip4(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_retval = retval;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

#if IS_ENABLED(CONFIG_IPV6)
/* ============================================================
 * bind6_print - syscall 49, IPv6
 * ============================================================ */
static __always_inline int bind6_print(void *ctx,
                                        struct in6_addr *in6_addr,
                                        int sport, int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_bind6) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_bind6 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_BIND6;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 49, __ev->p_data, __tr_used);

    __ev->d_sa_family = 10; /* AF_INET6 */
    pack_ip6(&__ev->d_in6_addr, in6_addr);
    __ev->d_sport = sport;
    __ev->d_retval = retval;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}
#endif

/* ============================================================
 * accept4_print - syscall 43, IPv4
 * ============================================================ */
static __always_inline int accept4_print(void *ctx,
                                          __be32 dip, int dport,
                                          __be32 sip, int sport,
                                          int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = 0;

    __tr_size = ALIGN(sizeof(struct event_accept4) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_accept4 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_ACCEPT4;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 43, __ev->p_data, __tr_used);

    __ev->d_sa_family = 2; /* AF_INET */
    pack_ip4(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip4(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_retval = retval;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

#if IS_ENABLED(CONFIG_IPV6)
/* ============================================================
 * accept6_print - syscall 43, IPv6
 * ============================================================ */
static __always_inline int accept6_print(void *ctx,
                                          struct in6_addr *dip, int dport,
                                          struct in6_addr *sip, int sport,
                                          int retval)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = 0;

    __tr_size = ALIGN(sizeof(struct event_accept6) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_accept6 *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_ACCEPT6;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 43, __ev->p_data, __tr_used);

    __ev->d_sa_family = 10; /* AF_INET6 */
    pack_ip6(&__ev->d_dip, dip);
    __ev->d_dport = dport;
    pack_ip6(&__ev->d_sip, sip);
    __ev->d_sport = sport;
    __ev->d_retval = retval;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}
#endif

/* ============================================================
 * call_usermodehelper_exec_print - syscall 607
 * Note: Does NOT use common fields
 * ============================================================ */
static __always_inline int call_usermodehelper_exec_print(void *ctx,
                                                           char *exe, int exe_len,
                                                           char *argv, int argv_len,
                                                           int wait)
{
    /* This event does not require proc_tid */
    uint32_t __tr_used = 0;
    uint32_t __tr_size = exe_len + argv_len;

    __tr_size = ALIGN(sizeof(struct event_call_usermodehelper_exec) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_call_usermodehelper_exec *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_CALL_USERMODEHELPER_EXEC;
    __ev->e_meta = sizeof(*__ev);

    __ev->e_xid = 607;
    pack_stl(__ev->p_data, &__ev->s_exe, &__tr_used, exe, exe_len);
    pack_stl(__ev->p_data, &__ev->s_argv, &__tr_used, argv, argv_len);
    __ev->d_wait = wait;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * init_module_print - syscall 603
 * ============================================================ */
static __always_inline int init_module_print(void *ctx,
                                              char *mod, int mod_len,
                                              char *pwd, int pwd_len)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = mod_len + __tid->pidtree_len + pwd_len;

    __tr_size = ALIGN(sizeof(struct event_init_module) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_init_module *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_INIT_MODULE;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 603, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_mod, &__tr_used, mod, mod_len);
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);
    pack_stl(__ev->p_data, &__ev->s_pwd, &__tr_used, pwd, pwd_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * mount_print - syscall 165
 * ============================================================ */
static __always_inline int mount_print(void *ctx,
                                        char *dev_name, int dev_len,
                                        char *file_path, int path_len,
                                        char *fsid,
                                        char *fstype, int type_len,
                                        unsigned long flags,
                                        char *option, int option_len)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len + dev_len + path_len + 32 + type_len + option_len;

    __tr_size = ALIGN(sizeof(struct event_mount) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_mount *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_MOUNT;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 165, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);
    pack_stl(__ev->p_data, &__ev->s_dev_name, &__tr_used, dev_name, dev_len);
    pack_stl(__ev->p_data, &__ev->s_file_path, &__tr_used, file_path, path_len);
    pack_stl(__ev->p_data, &__ev->s_fsid, &__tr_used, fsid, 32);
    pack_stl(__ev->p_data, &__ev->s_fstype, &__tr_used, fstype, type_len);
    __ev->d_flags = flags;
    pack_stl(__ev->p_data, &__ev->s_option, &__tr_used, option, option_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * ptrace_print - syscall 101
 * ============================================================ */
static __always_inline int ptrace_print(void *ctx,
                                         long request, long owner_pid,
                                         void *addr,
                                         char *data_res, int data_len)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = data_len + __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_ptrace) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_ptrace *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_PTRACE;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 101, __ev->p_data, __tr_used);

    __ev->d_request = request;
    __ev->d_owner_pid = owner_pid;
    __ev->d_addr = (unsigned long)addr;
    pack_stl(__ev->p_data, &__ev->s_data_res, &__tr_used, data_res, data_len);
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * memfd_create_print - syscall 356
 * ============================================================ */
static __always_inline int memfd_create_print(void *ctx,
                                               char *fdname, int name_len,
                                               unsigned long flags)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = name_len;

    __tr_size = ALIGN(sizeof(struct event_memfd_create) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_memfd_create *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_MEMFD_CREATE;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 356, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_fdname, &__tr_used, fdname, name_len);
    __ev->d_flags = flags;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * setsid_print - syscall 112
 * ============================================================ */
static __always_inline int setsid_print(void *ctx, int newsid)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_setsid) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_setsid *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_SETSID;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 112, __ev->p_data, __tr_used);

    __ev->d_newsid = newsid;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * commit_creds_print - syscall 604
 * ============================================================ */
static __always_inline int commit_creds_print(void *ctx,
                                               int v_uid, int v_euid)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_commit_creds) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_commit_creds *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_COMMIT_CREDS;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 604, __ev->p_data, __tr_used);

    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);
    __ev->d_v_uid = v_uid;
    __ev->d_v_euid = v_euid;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * privilege_escalation_print - syscall 611
 * ============================================================ */
static __always_inline int privilege_escalation_print(void *ctx,
                                                       int task_pid,
                                                       struct cred_xids *p_cred,
                                                       struct cred_xids *c_cred)
{
    struct proc_tid *__tid = find_current_tid();
    if (unlikely(!__tid))
        return -2;

    uint32_t __tr_used = 0;
    uint32_t __tr_size = __tid->pidtree_len;

    __tr_size = ALIGN(sizeof(struct event_privilege_escalation) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_privilege_escalation *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_PRIVILEGE_ESCALATION;
    __ev->e_meta = sizeof(*__ev);

    PACK_COMMON_FIELDS(__ev, __tid, 611, __ev->p_data, __tr_used);

    __ev->d_task_pid = task_pid;
    pack_stl(__ev->p_data, &__ev->s_pidtree, &__tr_used, __tid->pidtree, __tid->pidtree_len);
    pack_xids(&__ev->d_p_cred, p_cred);
    pack_xids(&__ev->d_c_cred, c_cred);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * Anti-rootkit events (from anti_rootkit_print.h)
 * These events do NOT require proc_tid
 * ============================================================ */

#define PROC_FILE_HOOK  700
#define SYSCALL_HOOK    701
#define LKM_HIDDEN      702
#define INTERRUPTS_HOOK 703

/* ============================================================
 * fops_print - proc file hook (700)
 * ============================================================ */
static __always_inline int fops_print(void *ctx, char *name)
{
    uint32_t __tr_used = 0;
    uint32_t __tr_size = MODULE_NAME_LEN;

    __tr_size = ALIGN(sizeof(struct event_fops) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_fops *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_FOPS;
    __ev->e_meta = sizeof(*__ev);
    __ev->e_xid = PROC_FILE_HOOK;
    pack_stl(__ev->p_data, &__ev->s_name, &__tr_used, name, MODULE_NAME_LEN);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * syscall_print - syscall hook (701)
 * ============================================================ */
static __always_inline int syscall_print(void *ctx, char *name, int scid)
{
    uint32_t __tr_used = 0;
    uint32_t __tr_size = MODULE_NAME_LEN;

    __tr_size = ALIGN(sizeof(struct event_syscall) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_syscall *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_SYSCALL;
    __ev->e_meta = sizeof(*__ev);
    __ev->e_xid = SYSCALL_HOOK;
    pack_stl(__ev->p_data, &__ev->s_name, &__tr_used, name, MODULE_NAME_LEN);
    __ev->d_scid = scid;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

/* ============================================================
 * mod_print - hidden LKM (702)
 * ============================================================ */
static __always_inline int mod_print(void *ctx, char *name)
{
    uint32_t __tr_used = 0;
    uint32_t __tr_size = MODULE_NAME_LEN;

    __tr_size = ALIGN(sizeof(struct event_mod) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_mod *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_MOD;
    __ev->e_meta = sizeof(*__ev);
    __ev->e_xid = LKM_HIDDEN;
    pack_stl(__ev->p_data, &__ev->s_name, &__tr_used, name, MODULE_NAME_LEN);

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}

#if IS_ENABLED(CONFIG_X86)
/* ============================================================
 * interrupts_print - interrupt hook (703)
 * ============================================================ */
static __always_inline int interrupts_print(void *ctx, char *name, int intno)
{
    uint32_t __tr_used = 0;
    uint32_t __tr_size = MODULE_NAME_LEN;

    __tr_size = ALIGN(sizeof(struct event_interrupts) + __tr_size, 4);
    if (__tr_size > SD_EVENT_MAX)
        return -7;

    struct event_interrupts *__ev = event_alloc(__tr_size);
    if (unlikely(!__ev))
        return 0;

    __ev->e_head.size = __tr_size;
    __ev->e_head.eid = EVENT_ID_INTERRUPTS;
    __ev->e_meta = sizeof(*__ev);
    __ev->e_xid = INTERRUPTS_HOOK;
    pack_stl(__ev->p_data, &__ev->s_name, &__tr_used, name, MODULE_NAME_LEN);
    __ev->d_intno = intno;

    event_submit(ctx, __ev, __tr_size);
    event_free(__ev);
    return __tr_size;
}
#endif

#endif /* _HIDS_EVENT_PRINT_H_ */
