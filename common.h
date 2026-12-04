/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
 * Copyright (c) 2026 UnBuild Labs
 *
 * The three structs shared between the BPF programs and Go. THESE ARE THE
 * SOURCE OF TRUTH: Go mirrors them and a test compares every offset
 * (06 §7.2, D11). Rules: u64 first, then u32, then u16/u8, then arrays;
 * explicit padding; no pointers.
 */
#ifndef PHV_COMMON_H
#define PHV_COMMON_H

#define TASK_COMM_LEN 16

/* RecFlags bits (D11). REC_HAS_IO is set when the seven io accounting fields
 * were read (CONFIG_TASK_XACCT and CONFIG_TASK_IO_ACCOUNTING both present); the
 * /proc fallback sets the same Go-side bit when /proc/[pid]/io was read. */
#define REC_HAS_DELAYS    (1u << 0)
#define REC_IS_LEADER     (1u << 1)
#define REC_STATE_IS_NEW  (1u << 2)
#define REC_HAS_IRQ_DELAY (1u << 3)
#define REC_HAS_WPCOPY    (1u << 4)
#define REC_HAS_IO        (1u << 5)
/* Bits 6 and 7 are Go-side (RecFDFloor, RecPartial). REC_HAS_SCHED_INFO: the
 * task has sched_info (CONFIG_SCHED_INFO, selected by SCHEDSTATS or
 * TASK_DELAY_ACCT); without it run_delay, run_periods and last_queued are
 * unavailable, not zero (I3). The fallback sets the same bit when
 * /proc/[pid]/schedstat exists, which needs the same option. */
#define REC_HAS_SCHED_INFO (1u << 8)
/* REC_HAS_COMPACT: delays->compact_delay exists (5.17+, 04 §5) and was read.
 * Without the member the field is never written, so it stays 0 under
 * REC_HAS_DELAYS and nothing tells it from a measured zero (#1, panel round
 * 1); the flag says it was read, as REC_HAS_WPCOPY and REC_HAS_IRQ_DELAY do
 * for theirs, and like them it is set only after delays itself was read. */
#define REC_HAS_COMPACT    (1u << 9)

/* 336 bytes (D11: 04's "288" was a slip). One per THREAD per Pass A (04 §1.3). */
struct task_record {
	__u64 cgroup_id;        /* task->cgroups->dfl_cgrp->kn->id */
	__u64 start_boottime;

	__u64 utime, stime, gtime, sum_exec_runtime;
	__u64 run_delay;        /* sched_info.run_delay */
	__u64 run_periods;      /* sched_info.pcount */
	__u64 last_queued;
	__u64 nvcsw, nivcsw;

	__u64 min_flt, maj_flt;
	__u64 total_vm, hiwater_rss, data_vm, stack_vm;

	__u64 rchar, wchar, syscr, syscw;
	__u64 read_bytes, write_bytes, cancelled_write_bytes;

	__u64 blkio_delay, swapin_delay, freepages_delay;
	__u64 thrashing_delay, compact_delay;
	__u64 wpcopy_delay, irq_delay;

	__u32 blkio_count, swapin_count, freepages_count, thrashing_count;
	__u32 nr_migrations;    /* se.nr_migrations, its low 32 bits: the count of moves between CPUs (05 bit 7).
	                         * It takes the four bytes that were tail padding, so the record is still 336. */

	__s32 nr_dirtied, nr_dirtied_pause;

	__u32 tgid, pid;
	__s32 num_threads;
	__u32 policy;
	__s32 prio, nice;
	__s32 nr_cpus_allowed;
	__u32 state;
	__s32 last_cpu;
	__u32 flags;

	__s16 oom_score_adj;
	__u16 rec_flags;

	char comm[TASK_COMM_LEN];
};

/* 136 bytes. Per-TGID aggregate written by task_file_iter (§7.2). The sums
 * are over the TCP sockets with an fd in the process at the walk, one term per
 * fd (a socket dup'd into two fds of one process is summed twice).
 * chrono_busy is tcp_get_info's busy time: the total of the three chronos,
 * the in-progress one included, so it is the denominator of the two limited
 * shares (04 §7.3). start_boottime is the group leader's, so user space can
 * check the entry against the process key (I10) before using it. first_tid is
 * the task that created the entry: once the leader has exited its files
 * pointer is NULL and every thread passes the shared-table skip, so only this
 * task's table is summed then (probed on 7.0: one socket read as four). */
struct sock_agg {
	__u64 bytes_sent, bytes_received, total_retrans;
	__u64 chrono_busy, chrono_rwnd_lim, chrono_sndbuf_lim;   /* jiffies */
	__u64 notsent_bytes;
	__u64 wmem_queued, sndbuf;
	__u64 drops;
	__u64 start_boottime;
	__u64 bytes_retrans;       /* tcp_sock.bytes_retrans: bytes retransmitted (04 §7.2) */
	__u32 n_sockets, n_listen, n_err;
	__u32 backlog_ratio_max;   /* x65536 */
	__u32 rcvbuf_ratio_max;    /* x65536 */
	__u32 ca_state_max;
	__u32 first_tid;           /* the task whose fd table the entry sums */
	__u32 n_snd_wnd_zero;      /* established connections whose peer's window is zero (snd_wnd) */
	__u32 dsack_dups;          /* tcp_sock.dsack_dups: segments the peer reported as duplicates (04 §7.5); wraps */
	__u32 _pad;
};

/* 16 bytes. The process a socket's events are counted under: its tgid and its
 * leader's start time, so a reused tgid is another process (I10). The value of
 * sock_owner and listen_owner, and the key of the counts. */
struct sock_owner_id {
	__u64 start_boottime;
	__u32 tgid;
	__u32 flags; /* OWNER_* in a map value; always 0 in the counts' key */
};

/* sock_owner: an accepted connection of a listener several processes hold. Its
 * owner is not known until the walk finds the process holding it, and it is
 * counted then. */
#define OWNER_PENDING 1
/* listen_owner: the walk found the port under more than one process (a
 * pre-fork server, or a listener per worker), so the entry's process is only
 * one of its holders. Bit 0; the bits above it are the number of the walk that
 * set it (tag_listener). The two flags live in different maps. */
#define OWNER_SHARED 1

/* 16 bytes. listen_owner's key: the listener's network namespace (its cookie,
 * never reused) and local port. */
struct listen_key {
	__u64 netns;
	__u16 port;
	__u16 _pad;
	__u32 _pad2;
};

/* 8 bytes. One owner's counts since user space last drained them: TCP
 * connections that reached ESTABLISHED and resets received. */
struct sock_events {
	__u32 established;
	__u32 resets;
};

/* 32 bytes. Pass C ring-buffer record. */
#define EV_OOM_KILL       1
#define EV_BLOCK_RQ_ERROR 2

struct event_record {
	__u64 ts_ns;
	__u64 a, b;
	__u32 tgid;
	__u16 kind;
	__u16 arg;
};

#endif /* PHV_COMMON_H */
