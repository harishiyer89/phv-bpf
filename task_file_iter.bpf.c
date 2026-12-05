// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// Copyright (c) 2026 UnBuild Labs
// Pass B: per-TGID TCP socket aggregate, computed IN THE KERNEL (D2, §7.3).
//
// The program transcribes kernel fields and sums them per process; nothing
// here judges them (owner, 2026-09-15: no threshold, baseline or predicate in
// the C). Rules:
//   - bpf_sock_from_file(file) (5.11+) selects sockets, bpf_skc_to_tcp_sock
//     keeps the full TCP ones; AF_INET/AF_INET6 only
//   - skip a task when task->files == group_leader->files && pid != tgid
//     (the kernel's task_file walk already skips those threads); once the
//     leader has exited its files pointer is NULL and neither skip matches, so
//     then only the task that created the entry (first_tid) is summed: a
//     process whose leader called pthread_exit with four threads and one
//     socket read four sockets before this (probed on 7.0)
//   - chronos in jiffies including the in-progress chrono (tcp_get_info
//     semantics: busy is the total of the three, 04 §7.3)
//   - icsk_ca_state and chrono_type via BPF_CORE_READ_BITFIELD_PROBED:
//     chrono_type is a 2-bit field on 6.8 and a whole byte on 7.0 (probed)

#define PHV_AF_INET  2
#define PHV_AF_INET6 10

/* self_counters slots 4 and 5 (slot 3 is events.bpf.c's). */
#define CTR_SOCK_MAP_FULL 4 /* a process's first socket found the map full */
#define CTR_SOCK_NDC      5 /* a TCP socket carried sk_drop_counters: its drops are not in sk_drops */

#define SOCK_FIXED_ONE 65536
#define SOCK_RATIO_MAX 0xffffffffULL

/* TCP chrono types (tcp_get_info_chrono_stats: BUSY 1, RWND_LIMITED 2,
 * SNDBUF_LIMITED 3; chrono_stat[i - 1] holds type i). */
#define CHRONO_BUSY   1
#define CHRONO_RWND   2
#define CHRONO_SNDBUF 3

/* sk_drop_counters (present on 7.0, absent on 6.8: probed). Where a socket
 * has one, the kernel counts its drops there and not in sk_drops; TCP never
 * sets it (net/ipv4/raw.c is the setter read), so a non-NULL one is counted
 * rather than summed. */
struct sock___ndc {
	void *sk_drop_counters;
} __attribute__((preserve_access_index));

/* Named sock_agg in 06 §7.3; bpf2go's -type sock_agg then finds both the
 * struct and this variable and refuses ("found multiple types"), so the map
 * carries the _by_tgid suffix (amendment recorded on #1). 8,192 entries, more
 * than the default collect.max_procs (3,072); a process that finds it full is
 * counted (CTR_SOCK_MAP_FULL) and user space leaves every absent process
 * unread that tick (I3). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u32);
	__type(value, struct sock_agg);
} sock_agg_by_tgid SEC(".maps");

/* The walk's place for its markers (#156 step d): the tgid of the process the
 * last file visited belonged to. The walk writes the tgid (4 bytes) to the
 * seq_file on the first file of each process, so a reader that asks for 4k
 * bytes ends its read after k processes, and the next read goes on from the
 * next file, inside the same process or not (probed on 5.15, 6.1, 6.6, 6.8,
 * 6.12 and 7.0, 2026-12-05: every file visited once, the final call once). The
 * marker only says which process the walk reached in which read; the map's
 * sums are the walk's output, as before. A process met again after another's
 * files (a thread with its own fd table, or an exited leader's threads) is
 * marked again. The walk's final call clears the place, and user space clears
 * it as a pass opens (a walk closed before its end makes no final call). Two
 * walks read at once share it, which can move where a read ends, add a marker
 * or drop one: it paces the walk and carries no figure. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} walk_place SEC(".maps");

/* mark_process writes the walk's marker, the tgid, on a process's first file. */
static __always_inline void mark_process(struct bpf_iter__task_file *ctx, __u32 tgid)
{
	__u32 zero = 0;
	__u32 *last = bpf_map_lookup_elem(&walk_place, &zero);

	if (!last || *last == tgid)
		return;

	*last = tgid;
	bpf_seq_write(ctx->meta->seq, &tgid, sizeof(tgid));
}

/* clear_place forgets the last process at the walk's end. */
static __always_inline void clear_place(void)
{
	__u32 zero = 0;
	__u32 *last = bpf_map_lookup_elem(&walk_place, &zero);

	if (last)
		*last = 0;
}

/* agg_of is the process's entry, created zeroed on its first socket. */
static __always_inline struct sock_agg *agg_of(__u32 tgid, __u32 tid, __u64 start)
{
	struct sock_agg *a = bpf_map_lookup_elem(&sock_agg_by_tgid, &tgid);
	struct sock_agg zero = {};

	if (a)
		return a;

	zero.start_boottime = start;
	zero.first_tid = tid;
	if (bpf_map_update_elem(&sock_agg_by_tgid, &tgid, &zero, BPF_NOEXIST)) {
		count(CTR_SOCK_MAP_FULL);
		return NULL;
	}

	return bpf_map_lookup_elem(&sock_agg_by_tgid, &tgid);
}

/* add_chronos sums the three chronos the way tcp_get_info does: the running
 * one gains tcp_jiffies32 - chrono_start ((u32)jiffies, include/net/tcp.h). */
static __always_inline void add_chronos(struct sock_agg *a, struct tcp_sock *tp)
{
	__u32 type = BPF_CORE_READ_BITFIELD_PROBED(tp, chrono_type);
	__u32 run = (__u32)bpf_jiffies64() - tp->chrono_start;
	__u64 busy = tp->chrono_stat[0];
	__u64 rwnd = tp->chrono_stat[1];
	__u64 sndbuf = tp->chrono_stat[2];

	if (type == CHRONO_BUSY)
		busy += run;
	else if (type == CHRONO_RWND)
		rwnd += run;
	else if (type == CHRONO_SNDBUF)
		sndbuf += run;

	a->chrono_busy += busy + rwnd + sndbuf;
	a->chrono_rwnd_lim += rwnd;
	a->chrono_sndbuf_lim += sndbuf;
}

/* ratio is num * 65536 / den, saturated at u32 (den > 0). */
static __always_inline __u32 ratio(__u64 num, __u64 den)
{
	__u64 r = num * SOCK_FIXED_ONE / den;

	return r > SOCK_RATIO_MAX ? (__u32)SOCK_RATIO_MAX : (__u32)r;
}

/* add_listener records a listening socket's accept-queue fill. */
static __always_inline void add_listener(struct sock_agg *a, struct sock *sk)
{
	__u32 max = sk->sk_max_ack_backlog;
	__u32 r;

	a->n_listen++;
	if (max == 0)
		return;

	r = ratio(sk->sk_ack_backlog, max);
	if (r > a->backlog_ratio_max)
		a->backlog_ratio_max = r;
}

/* add_window counts a connection whose peer's window is zero (snd_wnd, 04
 * §7.3: the peer has stopped taking data). A socket still connecting has a
 * snd_wnd of zero (probed on 5.15, 6.1, 6.6, 6.8 and 6.12), so only
 * TCP_ESTABLISHED is looked at; a half-closed connection (CLOSE_WAIT) that is
 * still sending is therefore not counted. */
static __always_inline void add_window(struct sock_agg *a, struct tcp_sock *tp, struct sock *sk)
{
	if (sk->__sk_common.skc_state == TCP_ESTABLISHED && tp->snd_wnd == 0)
		a->n_snd_wnd_zero++;
}

/* add_conn sums a connection's counters and keeps its maxima. notsent is
 * max(0, write_seq - snd_nxt) in 32-bit sequence space, as tcp_get_info. */
static __always_inline void add_conn(struct sock_agg *a, struct tcp_sock *tp, struct sock *sk)
{
	__s32 notsent = (__s32)(tp->write_seq - tp->snd_nxt);
	int rmem = sk->sk_backlog.rmem_alloc.counter;
	int rcvbuf = sk->sk_rcvbuf;
	__u32 ca = BPF_CORE_READ_BITFIELD_PROBED(&tp->inet_conn, icsk_ca_state);

	a->bytes_sent += tp->bytes_sent;
	a->bytes_received += tp->bytes_received;
	a->total_retrans += tp->total_retrans;
	a->bytes_retrans += tp->bytes_retrans;
	a->dsack_dups += tp->dsack_dups;
	add_chronos(a, tp);
	add_window(a, tp, sk);

	if (notsent > 0)
		a->notsent_bytes += (__u32)notsent;

	if (rcvbuf > 0 && rmem > 0) {
		__u32 r = ratio((__u32)rmem, (__u32)rcvbuf);

		if (r > a->rcvbuf_ratio_max)
			a->rcvbuf_ratio_max = r;
	}

	if (ca > a->ca_state_max)
		a->ca_state_max = ca;
}

/* add_common sums what every TCP socket carries, listener or not. */
static __always_inline void add_common(struct sock_agg *a, struct sock *sk)
{
	a->n_sockets++;
	if (sk->sk_err)
		a->n_err++;

	if (sk->sk_wmem_queued > 0)
		a->wmem_queued += (__u32)sk->sk_wmem_queued;
	if (sk->sk_sndbuf > 0)
		a->sndbuf += (__u32)sk->sk_sndbuf;

	a->drops += (__u32)sk->sk_drops.counter;
	if (bpf_core_field_exists(((struct sock___ndc *)sk)->sk_drop_counters) &&
	    ((struct sock___ndc *)sk)->sk_drop_counters)
		count(CTR_SOCK_NDC);
}

/* tag_mptcp_listener is the socket walk's part for a file that is not a TCP
 * socket. A listener opened as MPTCP (protocol 262) is one: the kernel keeps
 * the TCP listener that accepts inside it, in no file table, so the walk never
 * meets that one and its port has no entry unless listen() ran after the
 * programs were attached. The MPTCP socket carries the same network namespace
 * and local port and is in TCP_LISTEN (probed on 6.8: getsockname and
 * SO_ACCEPTCONN on such a socket, and the entries a walk wrote for it), which
 * is all a port's entry is keyed by, so the entry is written from it and the
 * TCP listener is not looked for. The caller (mptcp_listener) has asked the
 * protocol and the state. The family is not asked (reasoned, not probed: an
 * MPTCP socket is created only for IPv4 or IPv6).
 *
 * Only the entry: the MPTCP socket gets no tag of its own, because no program
 * here sees it close (phv_sock_state takes TCP sockets), and a port held
 * under several processes is still marked shared from the entry (tag_listener
 * in sock_events.bpf.c). A shared port's connections are then pending as any
 * shared listener's are, and the walk can count one only if it finds it as a
 * TCP socket in a file table (one that stayed MPTCP is not one; what becomes
 * of its count is not probed). When a listener older than the programs
 * closes, its entry stays -- its TCP listener had no tag, so untag does not
 * reach the entry -- until a listen() on that port rewrites it or the table
 * drops it; meanwhile it names a port nothing accepts on. A process whose
 * leader has exited is visited once per thread and writes the same entry each
 * time. */
static __always_inline void tag_mptcp_listener(struct task_struct *t, struct sock *sk)
{
	struct sock_owner_id id = {};
	struct walk_clock *w;

	w = walk_clock_get();
	if (w && w->off)
		return;

	id.start_boottime = t->group_leader->start_boottime;
	id.tgid = t->tgid;
	tag_listener(sk, &id, 0);
}

/* add_mptcp_listener counts the TCP listener an MPTCP listener keeps inside
 * it, and reads that one's accept queue. The MPTCP socket's own
 * sk_ack_backlog over sk_max_ack_backlog read 0 with three plain TCP
 * connections waiting (probed on 6.8, 2026-12-03); the socket
 * mptcp_sock.first points at read three of the backlog asked for (the kernel
 * tests hold it to that on 5.15, 6.1, 6.6, 6.8 and 6.12). It is reached with
 * probe reads, because the walk's pointer is typed as a sock. Where the
 * kernel's BTF has no mptcp_sock.first the loader sets the guard to 0 and
 * nothing is read (cilium/ebpf coreCalculateFixups, read; no such kernel was
 * run). A first that is NULL, or not itself in TCP_LISTEN, counts nothing:
 * nothing holds first for the walk as the file holds the MPTCP socket, so a
 * listener being torn down can be read stale for one walk, into its own
 * process's figures. No test builds that state.
 *
 * It is counted as a plain TCP listener is, as one socket and one listener,
 * so a server reads the same whichever way it listens. The inner socket's
 * error, queued bytes, send buffer and drops (add_common) are not read. */
static __always_inline void add_mptcp_listener(struct sock_agg *a, struct sock *sk)
{
	struct mptcp_sock *msk = (struct mptcp_sock *)sk;
	struct sock *first;
	__u32 max, r;

	if (!bpf_core_field_exists(msk->first))
		return;

	first = BPF_CORE_READ(msk, first);
	if (!first || BPF_CORE_READ(first, __sk_common.skc_state) != TCP_LISTEN)
		return;

	a->n_sockets++;
	a->n_listen++;

	max = BPF_CORE_READ(first, sk_max_ack_backlog);
	if (max == 0)
		return;

	r = ratio(BPF_CORE_READ(first, sk_ack_backlog), max);
	if (r > a->backlog_ratio_max)
		a->backlog_ratio_max = r;
}

/* mptcp_listener is the walk's whole part for a socket that is not a TCP
 * one. The protocol is asked first and decides alone: every UDP and Unix
 * socket on the node comes this way, and a listening Unix socket is in
 * TCP_LISTEN too. The port's entry is written before the process's sums are
 * looked for, so a full sums table costs no entry; the sums follow the rule
 * of the TCP sockets below (a process whose leader has exited is summed by
 * the task that created its entry). */
static __always_inline void mptcp_listener(struct task_struct *t, struct sock *sk)
{
	struct sock_agg *a;

	if (sk->sk_protocol != IPPROTO_MPTCP || sk->__sk_common.skc_state != TCP_LISTEN)
		return;

	tag_mptcp_listener(t, sk);

	a = agg_of(t->tgid, t->pid, t->group_leader->start_boottime);
	if (!a)
		return;

	if (t->pid != a->first_tid && !t->group_leader->files)
		return;

	add_mptcp_listener(a, sk);
}

SEC("iter/task_file")
int phv_task_file(struct bpf_iter__task_file *ctx)
{
	struct task_struct *t = ctx->task;
	struct file *f = ctx->file;
	struct socket *so;
	struct tcp_sock *tp;
	struct sock *sk;
	struct sock_agg *a;

	if (!t || !f) { /* the walk's final call (stop) carries no object */
		walk_done();
		clear_place();
		return 0;
	}

	if (t->pid != t->tgid && t->files == t->group_leader->files)
		return 0;

	mark_process(ctx, t->tgid);

	so = bpf_sock_from_file(f);
	if (!so)
		return 0;

	tp = bpf_skc_to_tcp_sock(so->sk);
	if (!tp) {
		mptcp_listener(t, so->sk); /* its TCP listener is in no file table (#151) */
		return 0;
	}

	sk = &tp->inet_conn.icsk_inet.sk;
	if (sk->__sk_common.skc_family != PHV_AF_INET && sk->__sk_common.skc_family != PHV_AF_INET6)
		return 0;

	a = agg_of(t->tgid, t->pid, t->group_leader->start_boottime);
	if (!a)
		return 0;

	if (t->pid != a->first_tid && !t->group_leader->files)
		return 0; /* the leader exited: its threads share one table, summed once */

	tag_walked(t, sk);
	add_common(a, sk);
	if (sk->__sk_common.skc_state == TCP_LISTEN)
		add_listener(a, sk);
	else
		add_conn(a, tp, sk);

	return 0;
}
