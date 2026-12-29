/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Astra hardware-aware sched_ext scheduler.
 *
 * CPU placement uses the kernel's default sched_ext selector, preserving
 * affinity, idle-CPU and architecture-specific topology handling. Astra adds
 * bounded workload hints and per-CPU runtime counters.
 *
 * Accelerator tags are explicit hints for CPU-side submission threads. They
 * are not automatic GPU/NPU detection or accelerator dispatch.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define ASTRA_SHARED_DSQ 0
#define ASTRA_SCHED_BATCH 3
#define ASTRA_ACCEL_BIAS (SCX_SLICE_DFL / 8)
#define ASTRA_BATCH_PENALTY (SCX_SLICE_DFL / 4)

struct astra_stats {
	__u64 select_calls;
	__u64 previous_cpu_reuse;
	__u64 idle_selections;
	__u64 batch_enqueues;
	__u64 accelerator_hints;
};

static u64 vtime_now;
UEI_DEFINE(uei);

/* Per-CPU counters avoid a contended global atomic on scheduler hot paths. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct astra_stats);
	__uint(max_entries, 1);
} astra_stats SEC(".maps");

/* Up to 128 explicitly tagged process TGIDs. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u8);
	__uint(max_entries, 128);
} accel_tasks SEC(".maps");

static __always_inline struct astra_stats *get_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&astra_stats, &zero);
}

s32 BPF_STRUCT_OPS(astra_select_cpu, struct task_struct *p,
		   s32 prev_cpu, u64 wake_flags)
{
	bool is_idle = false;
	s32 cpu;
	struct astra_stats *stats;

	cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

	stats = get_stats();
	if (stats) {
		stats->select_calls++;
		if (prev_cpu >= 0 && cpu == prev_cpu)
			stats->previous_cpu_reuse++;
		if (is_idle)
			stats->idle_selections++;
	}

	if (is_idle)
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, 0);

	return cpu;
}

void BPF_STRUCT_OPS(astra_enqueue, struct task_struct *p, u64 enq_flags)
{
	u64 vtime = p->scx.dsq_vtime;
	u32 tgid = p->tgid;
	u8 *accelerator_hint;
	struct astra_stats *stats;

	if (time_before(vtime, vtime_now - SCX_SLICE_DFL))
		vtime = vtime_now - SCX_SLICE_DFL;

	stats = get_stats();
	if (p->policy == ASTRA_SCHED_BATCH) {
		vtime += ASTRA_BATCH_PENALTY;
		if (stats)
			stats->batch_enqueues++;
	}

	accelerator_hint = bpf_map_lookup_elem(&accel_tasks, &tgid);
	if (accelerator_hint && *accelerator_hint) {
		vtime = vtime > ASTRA_ACCEL_BIAS ? vtime - ASTRA_ACCEL_BIAS : 0;
		if (stats)
			stats->accelerator_hints++;
	}

	scx_bpf_dsq_insert_vtime(p, ASTRA_SHARED_DSQ, SCX_SLICE_DFL,
				 vtime, enq_flags);
}

void BPF_STRUCT_OPS(astra_dispatch, s32 cpu, struct task_struct *prev)
{
	scx_bpf_dsq_move_to_local(ASTRA_SHARED_DSQ, 0);
}

void BPF_STRUCT_OPS(astra_running, struct task_struct *p)
{
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;
}

void BPF_STRUCT_OPS(astra_stopping, struct task_struct *p, bool runnable)
{
	u64 used_slice = p->scx.slice < SCX_SLICE_DFL ?
			 SCX_SLICE_DFL - p->scx.slice : 0;
	u64 delta = scale_by_task_weight_inverse(p, used_slice);

	scx_bpf_task_set_dsq_vtime(p, p->scx.dsq_vtime + delta);
}

void BPF_STRUCT_OPS(astra_enable, struct task_struct *p)
{
	scx_bpf_task_set_dsq_vtime(p, vtime_now);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(astra_init)
{
	int ret = scx_bpf_create_dsq(ASTRA_SHARED_DSQ, -1);

	if (ret) {
		scx_bpf_error("failed to create Astra DSQ (%d)", ret);
		return ret;
	}

	return 0;
}

void BPF_STRUCT_OPS(astra_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(astra_ops,
	       .select_cpu	= (void *)astra_select_cpu,
	       .enqueue		= (void *)astra_enqueue,
	       .dispatch	= (void *)astra_dispatch,
	       .running		= (void *)astra_running,
	       .stopping	= (void *)astra_stopping,
	       .enable		= (void *)astra_enable,
	       .init		= (void *)astra_init,
	       .exit		= (void *)astra_exit,
	       .name		= "astra");
