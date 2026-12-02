// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// Copyright (c) 2026 UnBuild Labs
// Pass C: low-rate events into a ring buffer, plus per-CPU drop-reason counters.
//
// Attached in v1: oom/mark_victim, block/block_rq_error (5.14+), skb/kfree_skb.
// Opt-in (D12): tracepoint/syscalls/sys_exit_{openat,write,pwrite64,writev}.
// Not attached (D13): sched_process_{exec,exit}, tcp_retransmit_skb. tcp_receive_reset
// and inet_sock_set_state are in sock_events.bpf.c (D13 as amended, 2026-12-02).
//
// The programs transcribe kernel fields and count; which drops are errors, and
// what a kill or a request error means for a process or the node, is decided in
// Go (condense). The prototypes are the BTF ones, read on 6.8 and 7.0:
// mark_victim(struct task_struct *, uid_t), block_rq_error(struct request *,
// blk_status_t, unsigned int), kfree_skb(struct sk_buff *, void *, enum
// skb_drop_reason[, struct sock *]) -- 3 arguments before 6.11, 4 from it.

#define CTR_RINGBUF_FAIL 3 /* self_counters slot: a reserve the ring refused */

/* drop_reasons holds one value of DROP_SLOTS counters per CPU, so user space
 * reads every reason with one lookup. A reason at or past DROP_OTHER (a
 * subsystem reason carries bits above 0xffff) lands in DROP_OTHER: the index
 * is bounded here, never taken from the kernel as is. */
#define DROP_SLOTS 256
#define DROP_OTHER (DROP_SLOTS - 1)

struct drop_counts {
	__u64 n[DROP_SLOTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

/* bpf2go's -type event_record needs the struct in the object's BTF; a
 * program that only reaches it through a ring-buffer pointer does not put
 * it there (measured with clang-16; see task_iter.bpf.c). Never referenced. */
const struct event_record *phv_event_record_anchor __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct drop_counts);
} drop_reasons SEC(".maps");

/* reserve takes one record from the ring, counting a refusal so user space
 * reads the tick's events as incomplete rather than as none. */
static __always_inline struct event_record *reserve(__u16 kind)
{
	struct event_record *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e) {
		count(CTR_RINGBUF_FAIL);
		return NULL;
	}
	e->ts_ns = bpf_ktime_get_ns();
	e->kind = kind;
	e->tgid = 0;
	e->arg = 0;
	e->a = 0;
	e->b = 0;
	return e;
}

/* The OOM killer chose task: its process (the init-namespace tgid) and that
 * process's start time, so a pid reused before user space reads the record is
 * not taken for the victim. User space drains on its tick and never waits on
 * the ring, so no wakeup is sent. */
SEC("tp_btf/mark_victim")
int BPF_PROG(phv_oom, struct task_struct *task, uid_t uid)
{
	__u32 tgid = task->tgid;
	__u64 start = task->group_leader->start_boottime;
	struct event_record *e;

	/* every field is read before the record is reserved: with the reads after
	 * the reservation, the 6.1 verifier refused phv_blkerr (measured: "Unreleased
	 * reference"); phv_oom follows the same order */
	e = reserve(EV_OOM_KILL);
	if (!e)
		return 0;
	e->tgid = tgid;
	e->a = start;
	bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
	return 0;
}

/* A block request failed: the device (the partition's when the request has
 * one, else the disk's), in the kernel's MKDEV form as /proc/diskstats is
 * read, the first sector and the raw status (BLK_STS_*). */
SEC("tp_btf/block_rq_error")
int BPF_PROG(phv_blkerr, struct request *rq, blk_status_t error, unsigned int nr_bytes)
{
	struct gendisk *disk = rq->q->disk;
	__u64 dev = rq->part ? rq->part->bd_dev : 0;
	__u64 sector = rq->__sector;
	struct event_record *e;

	if (!dev)
		dev = ((__u64)disk->major << 20) | (__u32)disk->first_minor;
	e = reserve(EV_BLOCK_RQ_ERROR); /* after the reads, as in phv_oom */
	if (!e)
		return 0;
	e->a = dev;
	e->b = sector;
	e->arg = error;
	bpf_ringbuf_submit(e, BPF_RB_NO_WAKEUP);
	return 0;
}

/* A packet was dropped for reason: counted per reason on this CPU. Only the
 * first three arguments are read, which both prototypes have. */
SEC("tp_btf/kfree_skb")
int BPF_PROG(phv_kfree_skb, struct sk_buff *skb, void *location, __u32 reason)
{
	__u32 key = 0;
	struct drop_counts *c = bpf_map_lookup_elem(&drop_reasons, &key);

	if (!c)
		return 0;
	if (reason >= DROP_OTHER)
		reason = DROP_OTHER;
	/* atomic: on 5.15 and 6.1 a drop in softirq can run this program inside
	 * one in task context on the same CPU; later kernels skip such a nested
	 * run and count it in the program's recursion_misses (FROM-EXPERIENCE, not
	 * read here), which is a small undercount */
	__sync_fetch_and_add(&c->n[reason & (DROP_SLOTS - 1)], 1);
	return 0;
}

/* TODO(D12): phv_sysexit_* behind collect.syscall_errors. */
