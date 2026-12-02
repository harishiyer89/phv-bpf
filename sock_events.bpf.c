// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// Copyright (c) 2026 UnBuild Labs
// TCP connections established and resets received, counted per owning process.
//
// The two tracepoints fire mostly in softirq, where the current task is
// whichever one the packet interrupted (probed on 5.15 to 6.12: the wrong
// process for every accepted connection and every reset over loopback), so a
// socket's owner -- the tgid and the leader's start time -- is kept in
// sock_owner, keyed by the socket's cookie. connect() and listen() run in
// their caller's context and tag the socket there; the socket walk
// (task_file_iter) tags what is older than the programs and moves a
// connection's tag to the process it finds holding it. An accepted connection
// takes its listener's owner from listen_owner, keyed by network namespace
// and local port -- unless the walk has found that listener under several
// processes (a pre-fork server: the master listens, workers accept). A
// listener opened as MPTCP keeps its TCP listener inside the MPTCP socket, in
// no file table; the walk writes the port's entry from the MPTCP socket it
// does find (tag_mptcp_listener), which covers the connections that reach a
// file table as TCP sockets. When the listener is shared, the
// owner is not known at ESTABLISHED: the connection is tagged pending, and it
// is counted for the process the next walk finds holding it. One that closes
// before a walk sees it is counted for no process (CTR_SOCK_PENDING, apart
// from CTR_SOCK_UNOWNED so that user space can tell a shared listener's short
// connections from a tag the node lost).
//
// Every map here is bounded and nothing is allocated per socket: socket-local
// storage would be kernel memory charged to the agent for every TCP socket on
// the node, without limit, and cloned at accept it makes the kernel drop the
// new connection when the clone cannot allocate (sk_clone_lock, read in v5.15
// and v6.8). A full or evicting map only ever loses a count.
//
// The programs count; what a rate of connections or resets means for a
// process is decided in Go (condense).

#define CTR_SOCK_UNOWNED  6 /* an event on a socket with no owner tag, or an accept on a port with no entry: not counted for any process */
#define CTR_SOCK_TAG_FAIL 7 /* an owner tag or a count entry the kernel could not allocate */
#define CTR_SOCK_PENDING  8 /* an event on a connection accepted from a shared listener that no walk had yet found a holder for: not counted for any process */

/* Owner tags by socket cookie. LRU and bounded: past 65,536 tagged sockets
 * the least recently used tag is dropped, that socket's events are counted for
 * no process (CTR_SOCK_UNOWNED) until the next walk tags it again, and each
 * walk re-tags. A tag is deleted when its socket closes. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct sock_owner_id);
} sock_owner SEC(".maps");

/* Listeners' owners. LRU: an evicted or stale entry is put right by the next
 * walk, which writes every listener it finds. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct listen_key);
	__type(value, struct sock_owner_id);
} listen_owner SEC(".maps");

/* Counts since user space last drained the map (every socket walk). 8,192
 * owners, as sock_agg_by_tgid; an owner that finds it full is counted in
 * CTR_SOCK_TAG_FAIL and its events are lost until the drain. Not
 * preallocated: a drained entry's memory is not handed to another owner while
 * a program still holds it. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct sock_owner_id);
	__type(value, struct sock_events);
} sock_events_by_owner SEC(".maps");

/* The walk's own clock: seq counts finished socket walks, and tag_until is the
 * walk number before which every walk must look at each connection's tag,
 * because a pending connection is waiting to be counted (accepted sets it two
 * walks ahead: the one that may be running and the next). Looking up 100,000
 * tags took the walk from 35 to 53 ms (measured, colima VM), so a walk does it
 * only then, and on every WALK_TAG_EVERY-th walk, the first included: that is
 * when sockets older than the programs, tags the LRU dropped and connections
 * passed between processes are put right. Listeners are few and are handled on
 * every walk. off is written once by the loader when the two programs below
 * are left unattached by configuration: the walk then tags nothing, so no
 * part of this file costs anything on such a node. */
#define WALK_TAG_EVERY 12

struct walk_clock {
	__u64 seq;
	__u64 tag_until;
	__u32 off;
	__u32 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct walk_clock);
} walk_clock SEC(".maps");

static __always_inline struct walk_clock *walk_clock_get(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&walk_clock, &zero);
}

static __always_inline void listen_key_of(struct listen_key *k, struct sock *sk)
{
	k->netns = sk->__sk_common.skc_net.net->net_cookie;
	k->port = sk->__sk_common.skc_num;
	k->_pad = 0;
	k->_pad2 = 0;
}

/* same_owner reports whether a and b name one process. */
static __always_inline int same_owner(struct sock_owner_id *a, struct sock_owner_id *b)
{
	return a->tgid == b->tgid && a->start_boottime == b->start_boottime;
}

/* add_event counts one establishment or one reset for the owner. */
static __always_inline void add_event(struct sock_owner_id *id, int reset)
{
	struct sock_events zero = {};
	struct sock_events *e = bpf_map_lookup_elem(&sock_events_by_owner, id);

	if (!e) {
		bpf_map_update_elem(&sock_events_by_owner, id, &zero, BPF_NOEXIST);
		e = bpf_map_lookup_elem(&sock_events_by_owner, id);
		if (!e) {
			count(CTR_SOCK_TAG_FAIL);
			return;
		}
	}

	if (reset)
		__sync_fetch_and_add(&e->resets, 1);
	else
		__sync_fetch_and_add(&e->established, 1);
}

/* tag_current tags sk with the calling process: connect() and listen() run in
 * their caller's context. A tag the socket already has is kept (the walk
 * moves it if another process holds the socket). A listener's owner is also
 * written to listen_owner, the last listen() on a port winning. */
static __always_inline void tag_current(struct sock *sk, int listening)
{
	struct task_struct *t = bpf_get_current_task_btf();
	__u64 cookie = bpf_get_socket_cookie(sk);
	struct sock_owner_id id = {};
	struct listen_key k;

	id.start_boottime = t->group_leader->start_boottime;
	id.tgid = t->tgid;
	bpf_map_update_elem(&sock_owner, &cookie, &id, BPF_NOEXIST); /* an LRU map makes room; a tag already there is kept */

	if (listening) {
		listen_key_of(&k, sk);
		bpf_map_update_elem(&listen_owner, &k, &id, BPF_ANY);
	}
}

/* untag forgets a closing socket: its tag, and for a listener its port's
 * entry when that entry is its own (another listener on the port keeps its). */
static __always_inline void untag(struct sock *sk, int listening)
{
	__u64 cookie = bpf_get_socket_cookie(sk);
	struct sock_owner_id *owner = bpf_map_lookup_elem(&sock_owner, &cookie);
	struct sock_owner_id id, *lo;
	struct listen_key k;

	if (!owner)
		return;

	id = *owner;
	bpf_map_delete_elem(&sock_owner, &cookie);
	if (id.flags & OWNER_PENDING)
		count(CTR_SOCK_PENDING); /* closed before a walk found its holder */
	if (!listening)
		return;

	listen_key_of(&k, sk);
	lo = bpf_map_lookup_elem(&listen_owner, &k);
	if (lo && same_owner(lo, &id))
		bpf_map_delete_elem(&listen_owner, &k);
}

/* accepted tags a connection that reached ESTABLISHED with no tag, an
 * accepted one, from its listener's entry, and returns 1 with the owner to
 * count it under. It returns 0, nothing to count now, when the port has no
 * entry (CTR_SOCK_UNOWNED) and when the listener is shared: the tag is then
 * pending and the walk counts the connection for its holder. */
static __always_inline int accepted(struct sock *sk, __u64 cookie, struct sock_owner_id *id)
{
	struct sock_owner_id *lo;
	struct listen_key k;
	int shared;

	listen_key_of(&k, sk);
	lo = bpf_map_lookup_elem(&listen_owner, &k);
	if (!lo) {
		count(CTR_SOCK_UNOWNED);
		return 0;
	}

	*id = *lo;
	shared = id->flags & OWNER_SHARED;
	id->flags = shared ? OWNER_PENDING : 0;
	bpf_map_update_elem(&sock_owner, &cookie, id, BPF_NOEXIST);
	if (shared) {
		struct walk_clock *w = walk_clock_get();

		if (w)
			w->tag_until = w->seq + 2;
	}

	return !shared;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(phv_sock_state, struct sock *sk, int oldstate, int newstate)
{
	struct sock_owner_id id, *owner;
	__u64 cookie;

	if (sk->sk_protocol != IPPROTO_TCP)
		return 0;

	if (newstate == TCP_SYN_SENT || newstate == TCP_LISTEN) {
		tag_current(sk, newstate == TCP_LISTEN);
		return 0;
	}

	if (newstate == TCP_CLOSE) {
		untag(sk, oldstate == TCP_LISTEN);
		return 0;
	}

	if (newstate != TCP_ESTABLISHED)
		return 0;

	cookie = bpf_get_socket_cookie(sk);
	owner = bpf_map_lookup_elem(&sock_owner, &cookie);
	if (owner)
		id = *owner;
	else if (!accepted(sk, cookie, &id))
		return 0;

	id.flags = 0;
	add_event(&id, 0);
	return 0;
}

SEC("tp_btf/tcp_receive_reset")
int BPF_PROG(phv_tcp_reset, struct sock *sk)
{
	__u64 cookie = bpf_get_socket_cookie(sk);
	struct sock_owner_id id, *owner = bpf_map_lookup_elem(&sock_owner, &cookie);

	if (!owner) {
		count(CTR_SOCK_UNOWNED);
		return 0;
	}

	if (owner->flags & OWNER_PENDING) {
		count(CTR_SOCK_PENDING); /* a holder the walk has not found yet */
		return 0;
	}

	id = *owner;
	id.flags = 0;
	add_event(&id, 1);
	return 0;
}

/* walk_done ends a socket walk: the iterator's last call. */
static __always_inline void walk_done(void)
{
	struct walk_clock *w = walk_clock_get();

	if (w)
		w->seq++;
}

/* walk_tags reports whether this walk looks at every connection's tag. */
static __always_inline int walk_tags(void)
{
	struct walk_clock *w = walk_clock_get();

	return !w || w->seq % WALK_TAG_EVERY == 0 || w->seq < w->tag_until;
}

/* tag_listener writes a listener's port entry with the process the walk found
 * holding it, which also puts right an entry left by a listener that has
 * gone, and marks it shared when the port is held by more than one process:
 * the tag the last visitor left on this socket names another (one listener
 * inherited by workers), or the port's entry does (a listener per worker on
 * one port, SO_REUSEPORT). The mark carries the walk's number, and a visit
 * that sees nothing shared keeps a mark this same walk set: a process that
 * holds the listener through two descriptors is visited twice, and its second
 * visit sees only itself (measured: the mark was cleared). A port one process
 * holds is unmarked by its next walk. */
static __always_inline void tag_listener(struct sock *sk, struct sock_owner_id *id, int moved)
{
	struct walk_clock *w = walk_clock_get();
	__u32 walk = w ? (__u32)w->seq << 1 : 0;
	struct sock_owner_id *lo;
	struct listen_key k;
	int shared = moved;

	listen_key_of(&k, sk);
	lo = bpf_map_lookup_elem(&listen_owner, &k);
	if (lo && (!same_owner(lo, id) || lo->flags == (OWNER_SHARED | walk)))
		shared = 1;

	id->flags = shared ? OWNER_SHARED | walk : 0;
	bpf_map_update_elem(&listen_owner, &k, id, BPF_ANY);
}

/* tag_walked is the socket walk's part. A listener is tagged with the process
 * holding it on every walk (tag_listener). A connection is looked at only on
 * the walks walk_tags names: it is tagged with the process holding it -- one
 * older than the programs for the first time, one whose tag the LRU dropped,
 * one inherited or passed moved to its holder -- and a pending one (see
 * accepted) is counted for its holder now. A socket held by several processes
 * ends such a walk under the last one walked. */
static __always_inline void tag_walked(struct task_struct *t, struct sock *sk)
{
	int listening = sk->__sk_common.skc_state == TCP_LISTEN;
	struct walk_clock *w = walk_clock_get();
	struct sock_owner_id id = {}, *owner;
	int moved, pending;
	__u64 cookie;

	if (w && w->off)
		return;

	if (!listening && !walk_tags())
		return;

	cookie = bpf_get_socket_cookie(sk);
	id.start_boottime = t->group_leader->start_boottime;
	id.tgid = t->tgid;

	owner = bpf_map_lookup_elem(&sock_owner, &cookie);
	moved = owner && !same_owner(owner, &id);
	pending = owner && (owner->flags & OWNER_PENDING);
	if (!owner || moved || pending)
		if (bpf_map_update_elem(&sock_owner, &cookie, &id, BPF_ANY))
			count(CTR_SOCK_TAG_FAIL);

	if (pending)
		add_event(&id, 0);

	if (listening)
		tag_listener(sk, &id, moved);
}
