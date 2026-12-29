/* SPDX-License-Identifier: GPL-2.0 */
/* Userspace loader and runtime telemetry for the Astra sched_ext scheduler. */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libgen.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <scx/common.h>
#include "scx_astra.bpf.skel.h"

struct astra_stats {
	__u64 select_calls;
	__u64 previous_cpu_reuse;
	__u64 idle_selections;
	__u64 batch_enqueues;
	__u64 accelerator_hints;
};

static const char help_fmt[] =
"Astra hardware-aware sched_ext scheduler.\n"
"\n"
"Usage: %s [-a TGID] [-q] [-v] [-h]\n"
"\n"
"  -a TGID  Mark a process as accelerator-associated (advisory hint)\n"
"  -q       Disable periodic runtime statistics\n"
"  -v       Print libbpf debug messages\n"
"  -h       Display this help and exit\n";

static bool verbose;
static bool quiet;
static volatile sig_atomic_t exit_req;

static int libbpf_print_fn(enum libbpf_print_level level,
			   const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG && !verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static void sigint_handler(int sig)
{
	exit_req = 1;
}

static void print_stats(int map_fd, int nr_cpus,
			struct astra_stats *percpu_stats)
{
	struct astra_stats total = {};
	__u32 key = 0;
	int cpu;

	memset(percpu_stats, 0, sizeof(*percpu_stats) * nr_cpus);
	if (bpf_map_lookup_elem(map_fd, &key, percpu_stats)) {
		fprintf(stderr, "Astra: unable to read runtime statistics: %s\n",
			strerror(errno));
		return;
	}

	for (cpu = 0; cpu < nr_cpus; cpu++) {
		total.select_calls += percpu_stats[cpu].select_calls;
		total.previous_cpu_reuse += percpu_stats[cpu].previous_cpu_reuse;
		total.idle_selections += percpu_stats[cpu].idle_selections;
		total.batch_enqueues += percpu_stats[cpu].batch_enqueues;
		total.accelerator_hints += percpu_stats[cpu].accelerator_hints;
	}

	fprintf(stderr,
		"Astra stats | selections=%llu | prev_cpu_reuse=%llu "
		"| idle=%llu | batch=%llu | accelerator_hints=%llu\n",
		(unsigned long long)total.select_calls,
		(unsigned long long)total.previous_cpu_reuse,
		(unsigned long long)total.idle_selections,
		(unsigned long long)total.batch_enqueues,
		(unsigned long long)total.accelerator_hints);
}

int main(int argc, char **argv)
{
	struct scx_astra *skel;
	struct bpf_link *link;
	struct astra_stats *percpu_stats;
	__u32 accel_tgid = 0;
	__u8 accel_hint = 1;
	int stats_fd;
	int nr_cpus;
	int opt;
	__u64 ecode;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sigint_handler);
	signal(SIGTERM, sigint_handler);

	while ((opt = getopt(argc, argv, "a:qvh")) != -1) {
		switch (opt) {
		case 'a': {
			char *end = NULL;
			unsigned long value;

			errno = 0;
			value = strtoul(optarg, &end, 10);
			if (errno || !end || *end || value == 0 ||
			    value > UINT32_MAX) {
				fprintf(stderr, "Invalid TGID: %s\n", optarg);
				return 2;
			}
			accel_tgid = (__u32)value;
			break;
		}
		case 'q':
			quiet = true;
			break;
		case 'v':
			verbose = true;
			break;
		case 'h':
			fprintf(stderr, help_fmt, basename(argv[0]));
			return 0;
		default:
			fprintf(stderr, help_fmt, basename(argv[0]));
			return 2;
		}
	}

	nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0) {
		fprintf(stderr, "Unable to determine possible CPU count: %d\n",
			nr_cpus);
		return 1;
	}

	percpu_stats = calloc(nr_cpus, sizeof(*percpu_stats));
	if (!percpu_stats) {
		fprintf(stderr, "Unable to allocate per-CPU statistics buffer\n");
		return 1;
	}

	skel = SCX_OPS_OPEN(astra_ops, scx_astra);
	if (!skel) {
		fprintf(stderr, "Failed to open Astra scheduler skeleton\n");
		free(percpu_stats);
		return 1;
	}

	SCX_OPS_LOAD(skel, astra_ops, scx_astra, uei);

	/*
	 * Map file descriptors become available after the BPF object is loaded.
	 * Set the optional TGID hint now, before attaching the scheduler.
	 */
	stats_fd = bpf_map__fd(skel->maps.astra_stats);
	if (stats_fd < 0) {
		fprintf(stderr, "Failed to access Astra statistics map\n");
		scx_astra__destroy(skel);
		free(percpu_stats);
		return 1;
	}

	if (accel_tgid) {
		int map_fd = bpf_map__fd(skel->maps.accel_tasks);

		if (map_fd < 0 ||
		    bpf_map_update_elem(map_fd, &accel_tgid, &accel_hint,
					BPF_ANY)) {
			fprintf(stderr, "Failed to set accelerator hint for TGID %u: %s\n",
				accel_tgid, strerror(errno));
			scx_astra__destroy(skel);
			free(percpu_stats);
			return 1;
		}
	}

	link = SCX_OPS_ATTACH(skel, astra_ops, scx_astra);
	if (!link) {
		fprintf(stderr, "Failed to attach Astra scheduler\n");
		scx_astra__destroy(skel);
		free(percpu_stats);
		return 1;
	}

	fprintf(stderr, "Astra scheduler active; press Ctrl-C to detach.\n");
	if (accel_tgid)
		fprintf(stderr, "Accelerator-associated TGID hint: %u\n",
			accel_tgid);

	while (!exit_req && !UEI_EXITED(skel, uei)) {
		if (!quiet)
			print_stats(stats_fd, nr_cpus, percpu_stats);
		sleep(5);
	}

	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	scx_astra__destroy(skel);
	free(percpu_stats);

	return UEI_ECODE_RESTART(ecode) ? 1 : 0;
}
