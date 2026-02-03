// SPDX-License-Identifier: GPL-2.0
/*
 * event_meta.h
 *
 * Event metadata definitions for userspace parsing
 * Contains:
 *   - Event format descriptors (field types and sizes)
 *   - Event point table for userspace to locate event definitions
 *
 * This metadata is placed in .rodata section and read by userspace
 * to understand the binary format of events.
 */

#ifndef _HIDS_EVENT_META_H_
#define _HIDS_EVENT_META_H_

#include "event_types.h"

/*
 * Field type definitions for event format description
 */
#define SD_TYPE_U8              (1)
#define SD_TYPE_S8              (SD_TYPE_U8  | 0x40)
#define SD_TYPE_U16             (2)
#define SD_TYPE_S16             (SD_TYPE_U16 | 0x40)
#define SD_TYPE_U32             (3)
#define SD_TYPE_S32             (SD_TYPE_U32 | 0x40)
#define SD_TYPE_U64             (4)
#define SD_TYPE_S64             (SD_TYPE_U64 | 0x40)
#define SD_TYPE_IP4             (5)
#define SD_TYPE_IP6             (6)
#define SD_TYPE_XIDS            (7)
#define SD_TYPE_STR             (8)

/*
 * Field entry for format description
 */
struct sd_field_ent {
    uint32_t type;  /* SD_TYPE_xxx */
    uint32_t size;  /* size in bytes */
};

/*
 * sd_event_point is already defined in hids.h:
 *   struct sd_event_point {
 *       uint32_t  fmt;
 *       uint32_t  eid;
 *       uint64_t  ent;   // pointer as uint64
 *   };
 */

/*
 * Magic markers for locating metadata in ELF
 */
#define SD_EVENT_PROTO_MAGIC  "\x20\x00\x00\x00\x00\x00\x00\x00<<SD_EVENT_PROTO_START>>"
#define SD_EVENT_POINT_MAGIC  "<SD_EVENT_START>"

/*
 * Macro to define field entries for common fields
 */
#define COMMON_FIELD_ENTRIES                    \
    {{SD_TYPE_U32}, {4}},  /* e_xid */          \
    {{SD_TYPE_U32}, {4}},  /* d_uid */          \
    {{SD_TYPE_STR}, {4}},  /* s_exe_path */     \
    {{SD_TYPE_U32}, {4}},  /* d_pid */          \
    {{SD_TYPE_U32}, {4}},  /* d_ppid */         \
    {{SD_TYPE_U32}, {4}},  /* d_pgid */         \
    {{SD_TYPE_U32}, {4}},  /* d_tgid */         \
    {{SD_TYPE_U32}, {4}},  /* d_sid */          \
    {{SD_TYPE_U32}, {4}},  /* d_epoch */        \
    {{SD_TYPE_STR}, {4}},  /* s_comm */         \
    {{SD_TYPE_STR}, {4}},  /* s_nodename */     \
    {{SD_TYPE_U64}, {8}},  /* d_mntns_id */     \
    {{SD_TYPE_U64}, {8}}   /* d_root_mntns_id */

/*
 * Event format descriptors
 * Each array describes the fields of an event type
 */

/* prctl format: common + option(s32) + newname(str) */
struct sd_field_ent event_proto_prctl[] SEC(".rodata") = {
    {{sizeof(struct event_prctl)}, {EVENT_ID_PRCTL}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_S32}, {4}},  /* d_option */
    {{SD_TYPE_STR}, {4}},  /* s_newname */
    {{0}, {0}}
};

/* execve0 format */
struct sd_field_ent event_proto_execve0[] SEC(".rodata") = {
    {{sizeof(struct event_execve0)}, {EVENT_ID_EXECVE0}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_args */
    {{SD_TYPE_STR}, {4}},  /* s_cwd */
    {{SD_TYPE_STR}, {4}},  /* s_tmp_stdin */
    {{SD_TYPE_STR}, {4}},  /* s_tmp_stdout */
    {{SD_TYPE_S32}, {4}},  /* d_dip */
    {{SD_TYPE_S32}, {4}},  /* d_dport */
    {{SD_TYPE_S32}, {4}},  /* d_sip */
    {{SD_TYPE_S32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_sa_family */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{SD_TYPE_STR}, {4}},  /* s_tty_name */
    {{SD_TYPE_S32}, {4}},  /* d_socket_pid */
    {{SD_TYPE_STR}, {4}},  /* s_ssh_conn */
    {{SD_TYPE_STR}, {4}},  /* s_ld_preload */
    {{SD_TYPE_STR}, {4}},  /* s_ld_lib_path */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{0}, {0}}
};

/* execve4 format */
struct sd_field_ent event_proto_execve4[] SEC(".rodata") = {
    {{sizeof(struct event_execve4)}, {EVENT_ID_EXECVE4}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_args */
    {{SD_TYPE_STR}, {4}},  /* s_cwd */
    {{SD_TYPE_STR}, {4}},  /* s_tmp_stdin */
    {{SD_TYPE_STR}, {4}},  /* s_tmp_stdout */
    {{SD_TYPE_IP4}, {4}},  /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP4}, {4}},  /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{SD_TYPE_STR}, {4}},  /* s_tty_name */
    {{SD_TYPE_S32}, {4}},  /* d_socket_pid */
    {{SD_TYPE_STR}, {4}},  /* s_ssh_conn */
    {{SD_TYPE_STR}, {4}},  /* s_ld_preload */
    {{SD_TYPE_STR}, {4}},  /* s_ld_lib_path */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{0}, {0}}
};

#if IS_ENABLED(CONFIG_IPV6)
/* execve6 format */
struct sd_field_ent event_proto_execve6[] SEC(".rodata") = {
    {{sizeof(struct event_execve6)}, {EVENT_ID_EXECVE6}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_args */
    {{SD_TYPE_STR}, {4}},  /* s_cwd */
    {{SD_TYPE_STR}, {4}},  /* s_tmp_stdin */
    {{SD_TYPE_STR}, {4}},  /* s_tmp_stdout */
    {{SD_TYPE_IP6}, {16}}, /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP6}, {16}}, /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{SD_TYPE_STR}, {4}},  /* s_tty_name */
    {{SD_TYPE_S32}, {4}},  /* d_socket_pid */
    {{SD_TYPE_STR}, {4}},  /* s_ssh_conn */
    {{SD_TYPE_STR}, {4}},  /* s_ld_preload */
    {{SD_TYPE_STR}, {4}},  /* s_ld_lib_path */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{0}, {0}}
};
#endif

/* connect4 format */
struct sd_field_ent event_proto_connect4[] SEC(".rodata") = {
    {{sizeof(struct event_connect4)}, {EVENT_ID_CONNECT4}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP4}, {4}},  /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP4}, {4}},  /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};

#if IS_ENABLED(CONFIG_IPV6)
/* connect6 format */
struct sd_field_ent event_proto_connect6[] SEC(".rodata") = {
    {{sizeof(struct event_connect6)}, {EVENT_ID_CONNECT6}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP6}, {16}}, /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP6}, {16}}, /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};
#endif

/* dns4 format */
struct sd_field_ent event_proto_dns4[] SEC(".rodata") = {
    {{sizeof(struct event_dns4)}, {EVENT_ID_DNS4}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_dom */
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP4}, {4}},  /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP4}, {4}},  /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_opcode */
    {{SD_TYPE_S32}, {4}},  /* d_rcode */
    {{SD_TYPE_S32}, {4}},  /* d_type */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};

#if IS_ENABLED(CONFIG_IPV6)
/* dns6 format */
struct sd_field_ent event_proto_dns6[] SEC(".rodata") = {
    {{sizeof(struct event_dns6)}, {EVENT_ID_DNS6}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_name */
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP6}, {16}}, /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP6}, {16}}, /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_opcode */
    {{SD_TYPE_S32}, {4}},  /* d_rcode */
    {{SD_TYPE_S32}, {4}},  /* d_type */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};
#endif

/* create4 format */
struct sd_field_ent event_proto_create4[] SEC(".rodata") = {
    {{sizeof(struct event_create4)}, {EVENT_ID_CREATE4}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_pathstr */
    {{SD_TYPE_IP4}, {4}},  /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP4}, {4}},  /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_U32}, {4}},  /* d_socket_pid */
    {{SD_TYPE_STR}, {4}},  /* s_s_id */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};

/* create0 format */
struct sd_field_ent event_proto_create0[] SEC(".rodata") = {
    {{sizeof(struct event_create0)}, {EVENT_ID_CREATE0}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_pathstr */
    {{SD_TYPE_S32}, {4}},  /* d_dip */
    {{SD_TYPE_S32}, {4}},  /* d_dport */
    {{SD_TYPE_S32}, {4}},  /* d_sip */
    {{SD_TYPE_S32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_sa_family */
    {{SD_TYPE_S32}, {4}},  /* d_socket_pid */
    {{SD_TYPE_STR}, {4}},  /* s_s_id */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};

#if IS_ENABLED(CONFIG_IPV6)
/* create6 format */
struct sd_field_ent event_proto_create6[] SEC(".rodata") = {
    {{sizeof(struct event_create6)}, {EVENT_ID_CREATE6}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_pathstr */
    {{SD_TYPE_IP6}, {16}}, /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP6}, {16}}, /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_U32}, {4}},  /* d_socket_pid */
    {{SD_TYPE_STR}, {4}},  /* s_s_id */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};
#endif

/* rename format */
struct sd_field_ent event_proto_rename[] SEC(".rodata") = {
    {{sizeof(struct event_rename)}, {EVENT_ID_RENAME}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_oldname */
    {{SD_TYPE_STR}, {4}},  /* s_newname */
    {{SD_TYPE_STR}, {4}},  /* s_s_id */
    {{0}, {0}}
};

/* link format */
struct sd_field_ent event_proto_link[] SEC(".rodata") = {
    {{sizeof(struct event_link)}, {EVENT_ID_LINK}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_oldname */
    {{SD_TYPE_STR}, {4}},  /* s_newname */
    {{SD_TYPE_STR}, {4}},  /* s_s_id */
    {{0}, {0}}
};

/* bind4 format */
struct sd_field_ent event_proto_bind4[] SEC(".rodata") = {
    {{sizeof(struct event_bind4)}, {EVENT_ID_BIND4}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP4}, {4}},  /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};

#if IS_ENABLED(CONFIG_IPV6)
/* bind6 format */
struct sd_field_ent event_proto_bind6[] SEC(".rodata") = {
    {{sizeof(struct event_bind6)}, {EVENT_ID_BIND6}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP6}, {16}}, /* d_in6_addr */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};
#endif

/* accept4 format */
struct sd_field_ent event_proto_accept4[] SEC(".rodata") = {
    {{sizeof(struct event_accept4)}, {EVENT_ID_ACCEPT4}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP4}, {4}},  /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP4}, {4}},  /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{0}, {0}}
};

#if IS_ENABLED(CONFIG_IPV6)
/* accept6 format */
struct sd_field_ent event_proto_accept6[] SEC(".rodata") = {
    {{sizeof(struct event_accept6)}, {EVENT_ID_ACCEPT6}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_U32}, {4}},  /* d_sa_family */
    {{SD_TYPE_IP6}, {16}}, /* d_dip */
    {{SD_TYPE_U32}, {4}},  /* d_dport */
    {{SD_TYPE_IP6}, {16}}, /* d_sip */
    {{SD_TYPE_U32}, {4}},  /* d_sport */
    {{SD_TYPE_S32}, {4}},  /* d_retval */
    {{0}, {0}}
};
#endif

/* call_usermodehelper_exec format (no common fields) */
struct sd_field_ent event_proto_call_usermodehelper_exec[] SEC(".rodata") = {
    {{sizeof(struct event_call_usermodehelper_exec)}, {EVENT_ID_CALL_USERMODEHELPER_EXEC}},
    {{SD_TYPE_U32}, {4}},  /* e_xid */
    {{SD_TYPE_STR}, {4}},  /* s_exe */
    {{SD_TYPE_STR}, {4}},  /* s_argv */
    {{SD_TYPE_S32}, {4}},  /* d_wait */
    {{0}, {0}}
};

/* init_module format */
struct sd_field_ent event_proto_init_module[] SEC(".rodata") = {
    {{sizeof(struct event_init_module)}, {EVENT_ID_INIT_MODULE}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_mod */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{SD_TYPE_STR}, {4}},  /* s_pwd */
    {{0}, {0}}
};

/* mount format */
struct sd_field_ent event_proto_mount[] SEC(".rodata") = {
    {{sizeof(struct event_mount)}, {EVENT_ID_MOUNT}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{SD_TYPE_STR}, {4}},  /* s_dev_name */
    {{SD_TYPE_STR}, {4}},  /* s_file_path */
    {{SD_TYPE_STR}, {4}},  /* s_fsid */
    {{SD_TYPE_STR}, {4}},  /* s_fstype */
    {{SD_TYPE_S32}, {4}},  /* d_flags */
    {{SD_TYPE_STR}, {4}},  /* s_option */
    {{0}, {0}}
};

/* ptrace format */
struct sd_field_ent event_proto_ptrace[] SEC(".rodata") = {
    {{sizeof(struct event_ptrace)}, {EVENT_ID_PTRACE}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_S32}, {4}},  /* d_request */
    {{SD_TYPE_U32}, {4}},  /* d_owner_pid */
    {{SD_TYPE_U64}, {8}},  /* d_addr */
    {{SD_TYPE_STR}, {4}},  /* s_data_res */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};

/* memfd_create format */
struct sd_field_ent event_proto_memfd_create[] SEC(".rodata") = {
    {{sizeof(struct event_memfd_create)}, {EVENT_ID_MEMFD_CREATE}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_fdname */
    {{SD_TYPE_S32}, {4}},  /* d_flags */
    {{0}, {0}}
};

/* setsid format */
struct sd_field_ent event_proto_setsid[] SEC(".rodata") = {
    {{sizeof(struct event_setsid)}, {EVENT_ID_SETSID}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_S32}, {4}},  /* d_newsid */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{0}, {0}}
};

/* commit_creds format */
struct sd_field_ent event_proto_commit_creds[] SEC(".rodata") = {
    {{sizeof(struct event_commit_creds)}, {EVENT_ID_COMMIT_CREDS}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{SD_TYPE_U32}, {4}},  /* d_v_uid */
    {{SD_TYPE_S32}, {4}},  /* d_v_euid */
    {{0}, {0}}
};

/* privilege_escalation format */
struct sd_field_ent event_proto_privilege_escalation[] SEC(".rodata") = {
    {{sizeof(struct event_privilege_escalation)}, {EVENT_ID_PRIVILEGE_ESCALATION}},
    COMMON_FIELD_ENTRIES,
    {{SD_TYPE_S32}, {4}},  /* d_task_pid */
    {{SD_TYPE_STR}, {4}},  /* s_pidtree */
    {{SD_TYPE_XIDS}, {sizeof(struct sd_xids)}},  /* d_p_cred */
    {{SD_TYPE_XIDS}, {sizeof(struct sd_xids)}},  /* d_c_cred */
    {{0}, {0}}
};

/*
 * Anti-rootkit event format descriptors
 */

/* fops format (no common fields) */
struct sd_field_ent event_proto_fops[] SEC(".rodata") = {
    {{sizeof(struct event_fops)}, {EVENT_ID_FOPS}},
    {{SD_TYPE_U32}, {4}},  /* e_xid */
    {{SD_TYPE_STR}, {4}},  /* s_name */
    {{0}, {0}}
};

/* syscall format (no common fields) */
struct sd_field_ent event_proto_syscall[] SEC(".rodata") = {
    {{sizeof(struct event_syscall)}, {EVENT_ID_SYSCALL}},
    {{SD_TYPE_U32}, {4}},  /* e_xid */
    {{SD_TYPE_STR}, {4}},  /* s_name */
    {{SD_TYPE_S32}, {4}},  /* d_scid */
    {{0}, {0}}
};

/* mod format (no common fields) */
struct sd_field_ent event_proto_mod[] SEC(".rodata") = {
    {{sizeof(struct event_mod)}, {EVENT_ID_MOD}},
    {{SD_TYPE_U32}, {4}},  /* e_xid */
    {{SD_TYPE_STR}, {4}},  /* s_name */
    {{0}, {0}}
};

#if IS_ENABLED(CONFIG_X86)
/* interrupts format (no common fields) */
struct sd_field_ent event_proto_interrupts[] SEC(".rodata") = {
    {{sizeof(struct event_interrupts)}, {EVENT_ID_INTERRUPTS}},
    {{SD_TYPE_U32}, {4}},  /* e_xid */
    {{SD_TYPE_STR}, {4}},  /* s_name */
    {{SD_TYPE_S32}, {4}},  /* d_intno */
    {{0}, {0}}
};
#endif

/*
 * Event point table
 * Used by userspace to enumerate all event types
 */
char sd_event_proto_start[32] SEC(".rodata") = {
    SD_EVENT_PROTO_MAGIC
};

char sd_event_point_start[16] SEC(".rodata") = {
    SD_EVENT_POINT_MAGIC
};

struct sd_event_point g_sd_events[] SEC(".rodata") = {
    { sizeof(event_proto_prctl), EVENT_ID_PRCTL,
      (uint64_t)(unsigned long)event_proto_prctl, "prctl" },
    { sizeof(event_proto_execve0), EVENT_ID_EXECVE0,
      (uint64_t)(unsigned long)event_proto_execve0, "execve0" },
    { sizeof(event_proto_execve4), EVENT_ID_EXECVE4,
      (uint64_t)(unsigned long)event_proto_execve4, "execve4" },
#if IS_ENABLED(CONFIG_IPV6)
    { sizeof(event_proto_execve6), EVENT_ID_EXECVE6,
      (uint64_t)(unsigned long)event_proto_execve6, "execve6" },
#endif
    { sizeof(event_proto_connect4), EVENT_ID_CONNECT4,
      (uint64_t)(unsigned long)event_proto_connect4, "connect4" },
#if IS_ENABLED(CONFIG_IPV6)
    { sizeof(event_proto_connect6), EVENT_ID_CONNECT6,
      (uint64_t)(unsigned long)event_proto_connect6, "connect6" },
#endif
    { sizeof(event_proto_dns4), EVENT_ID_DNS4,
      (uint64_t)(unsigned long)event_proto_dns4, "dns4" },
#if IS_ENABLED(CONFIG_IPV6)
    { sizeof(event_proto_dns6), EVENT_ID_DNS6,
      (uint64_t)(unsigned long)event_proto_dns6, "dns6" },
#endif
    { sizeof(event_proto_create4), EVENT_ID_CREATE4,
      (uint64_t)(unsigned long)event_proto_create4, "create4" },
    { sizeof(event_proto_create0), EVENT_ID_CREATE0,
      (uint64_t)(unsigned long)event_proto_create0, "create0" },
#if IS_ENABLED(CONFIG_IPV6)
    { sizeof(event_proto_create6), EVENT_ID_CREATE6,
      (uint64_t)(unsigned long)event_proto_create6, "create6" },
#endif
    { sizeof(event_proto_rename), EVENT_ID_RENAME,
      (uint64_t)(unsigned long)event_proto_rename, "rename" },
    { sizeof(event_proto_link), EVENT_ID_LINK,
      (uint64_t)(unsigned long)event_proto_link, "link" },
    { sizeof(event_proto_bind4), EVENT_ID_BIND4,
      (uint64_t)(unsigned long)event_proto_bind4, "bind4" },
#if IS_ENABLED(CONFIG_IPV6)
    { sizeof(event_proto_bind6), EVENT_ID_BIND6,
      (uint64_t)(unsigned long)event_proto_bind6, "bind6" },
#endif
    { sizeof(event_proto_accept4), EVENT_ID_ACCEPT4,
      (uint64_t)(unsigned long)event_proto_accept4, "accept4" },
#if IS_ENABLED(CONFIG_IPV6)
    { sizeof(event_proto_accept6), EVENT_ID_ACCEPT6,
      (uint64_t)(unsigned long)event_proto_accept6, "accept6" },
#endif
    { sizeof(event_proto_call_usermodehelper_exec), EVENT_ID_CALL_USERMODEHELPER_EXEC,
      (uint64_t)(unsigned long)event_proto_call_usermodehelper_exec, "call_usermodehelper_exec" },
    { sizeof(event_proto_init_module), EVENT_ID_INIT_MODULE,
      (uint64_t)(unsigned long)event_proto_init_module, "init_module" },
    { sizeof(event_proto_mount), EVENT_ID_MOUNT,
      (uint64_t)(unsigned long)event_proto_mount, "mount" },
    { sizeof(event_proto_ptrace), EVENT_ID_PTRACE,
      (uint64_t)(unsigned long)event_proto_ptrace, "ptrace" },
    { sizeof(event_proto_memfd_create), EVENT_ID_MEMFD_CREATE,
      (uint64_t)(unsigned long)event_proto_memfd_create, "memfd_create" },
    { sizeof(event_proto_setsid), EVENT_ID_SETSID,
      (uint64_t)(unsigned long)event_proto_setsid, "setsid" },
    { sizeof(event_proto_commit_creds), EVENT_ID_COMMIT_CREDS,
      (uint64_t)(unsigned long)event_proto_commit_creds, "commit_creds" },
    { sizeof(event_proto_privilege_escalation), EVENT_ID_PRIVILEGE_ESCALATION,
      (uint64_t)(unsigned long)event_proto_privilege_escalation, "privilege_escalation" },
    /* anti_rootkit events */
    { sizeof(event_proto_fops), EVENT_ID_FOPS,
      (uint64_t)(unsigned long)event_proto_fops, "fops" },
    { sizeof(event_proto_syscall), EVENT_ID_SYSCALL,
      (uint64_t)(unsigned long)event_proto_syscall, "syscall" },
    { sizeof(event_proto_mod), EVENT_ID_MOD,
      (uint64_t)(unsigned long)event_proto_mod, "mod" },
#if IS_ENABLED(CONFIG_X86)
    { sizeof(event_proto_interrupts), EVENT_ID_INTERRUPTS,
      (uint64_t)(unsigned long)event_proto_interrupts, "interrupts" },
#endif
    /* terminator */
    { .fmt = 0, .eid = 0, .ent = 0, .name = "" }
};

#define N_SD_EVENTS (sizeof(g_sd_events)/sizeof(struct sd_event_point) - 1)

#endif /* _HIDS_EVENT_META_H_ */
