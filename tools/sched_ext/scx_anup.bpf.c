/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ANUP hardware-aware sched_ext scheduler.
 *
 * This first version deliberately builds on sched_ext's default CPU selector
 * instead of reimplementing architecture-specific topology decisions. The
 * default selector receives prev_cpu and applies the kernel's allowed-CPU and
 * idle-CPU heuristics, preserving the kernel's existing placement behaviour.
 *
 * Workload hints:
 *   - SCHED_BATCH tasks receive a small virtual-time penalty.
 *   - A process explicitly tagged by the userspace loader with -a TGID gets a
 *     small latency preference. This is intended for accelerator submission /
 *     coordination threads; it does not detect GPU/NPU activity automatically.
 *
 * All tasks share one weighted-vtime DSQ, so workload hints do not create
 * isolated queues or bypass normal task-weight accounting.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define ANUP_SHARED_DSQ 0
#define ANUP_SCHED_BATCH 3
#define ANUP_ACCEL_BIAS (SCX_SLICE_DFL / 8)
#define ANUP_BATCH_PENALTY (SCX_SLICE_DFL / 4)

static u64 vtime_now;
UEI_DEFINE(uei);

/*
 * Userspace may mark up to 128 process TGIDs as accelerator-associated.
 * The hint is advisory only: userspace must remove a tag when it is no longer
 * appropriate. The scheduler remains fully functional with an empty map.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u32);
	__type(value, u8);
	__uint(max_entries, 128);
} accel_tasks SEC(".maps");

s32 BPF_STRUCT_OPS(anup_select_cpu, struct task_struct *p,
		   s32 prev_cpu, u64 wake_flags)
{
	bool is_idle = false;
	s32 cpu;

	/*
	 * Keep the upstream selector in charge of CPU topology, affinity and
	 * idle-CPU heuristics. prev_cpu is supplied as the cache-locality hint.
	 */
	cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

	if (is_idle)
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, 0);

	return cpu;
}

void BPF_STRUCT_OPS(anup_enqueue, struct task_struct *p, u64 enq_flags)
{
	u64 vtime = p->scx.dsq_vtime;
	u32 tgid = p->tgid;
	u8 *accelerator_hint;

	/* Bound accumulated sleep credit, as in the upstream simple example. */
	if (time_before(vtime, vtime_now - SCX_SLICE_DFL))
		vtime = vtime_now - SCX_SLICE_DFL;

	/*
	 * Batch workloads are throughput-oriented and yield a little virtual
	 * time to latency-sensitive work. This is a bounded preference, not a
	 * separate queue or a starvation-prone strict priority.
	 */
	if (p->policy == ANUP_SCHED_BATCH)
		vtime += ANUP_BATCH_PENALTY;

	/*
	 * Explicit accelerator hint: prioritize short CPU-side submission /
	 * coordination bursts slightly. No GPU/NPU hardware is inferred here.
	 */
	accelerator_hint = bpf_map_lookup_elem(&accel_tasks, &tgid);
	if (accelerator_hint && *accelerator_hint)
		vtime = vtime > ANUP_ACCEL_BIAS ? vtime - ANUP_ACCEL_BIAS : 0;

	scx_bpf_dsq_insert_vtime(p, ANUP_SHARED_DSQ, SCX_SLICE_DFL,
				 vtime, enq_flags);
}

void BPF_STRUCT_OPS(anup_dispatch, s32 cpu, struct task_struct *prev)
{
	scx_bpf_dsq_move_to_local(ANUP_SHARED_DSQ, 0);
}

void BPF_STRUCT_OPS(anup_running, struct task_struct *p)
{
	/*
	 * Concurrent updates may race, as in scx_simple. The value is a
	 * scheduling reference, not accounting data; a temporary stale read is
	 * harmless and the value advances as tasks run.
	 */
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;
}

void BPF_STRUCT_OPS(anup_stopping, struct task_struct *p, bool runnable)
{
	u64 delta;

	delta = scale_by_task_weight_inverse(p,
					     SCX_SLICE_DFL - p->scx.slice);
	scx_bpf_task_set_dsq_vtime(p, p->scx.dsq_vtime + delta);
}

void BPF_STRUCT_OPS(anup_enable, struct task_struct *p)
{
	scx_bpf_task_set_dsq_vtime(p, vtime_now);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(anup_init)
{
	int ret;

	ret = scx_bpf_create_dsq(ANUP_SHARED_DSQ, -1);
	if (ret) {
		scx_bpf_error("failed to create ANUP DSQ (%d)", ret);
		return ret;
	}

	return 0;
}

void BPF_STRUCT_OPS(anup_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(anup_ops,
	       .select_cpu	= (void *)anup_select_cpu,
	       .enqueue		= (void *)anup_enqueue,
	       .dispatch	= (void *)anup_dispatch,
	       .running		= (void *)anup_running,
	       .stopping	= (void *)anup_stopping,
	       .enable		= (void *)anup_enable,
	       .init		= (void *)anup_init,
	       .exit		= (void *)anup_exit,
	       .name		= "anup");
