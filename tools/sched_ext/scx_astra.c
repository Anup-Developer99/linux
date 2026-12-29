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

static void print_stats(int map_fd)
{
	struct astra_stats stats = {};
	__u32 key = 0;

	if (bpf_map_lookup_elem(map_fd, &key, &stats)) {
		fprintf(stderr, "Astra: unable to read runtime statistics: %s\n",
			strerror(errno));
		return;
	}

	fprintf(stderr,
		"Astra stats | selections=%llu | prev_cpu_reuse=%llu "
		"| idle=%llu | batch=%llu | accelerator_hints=%llu\n",
		(unsigned long long)stats.select_calls,
		(unsigned long long)stats.previous_cpu_reuse,
		(unsigned long long)stats.idle_selections,
		(unsigned long long)stats.batch_enqueues,
		(unsigned long long)stats.accelerator_hints);
}

int main(int argc, char **argv)
{
	struct scx_astra *skel;
	struct bpf_link *link;
	__u32 accel_tgid = 0;
	__u8 accel_hint = 1;
	int stats_fd;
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

	skel = SCX_OPS_OPEN(astra_ops, scx_astra);
	if (!skel) {
		fprintf(stderr, "Failed to open Astra scheduler skeleton\n");
		return 1;
	}

	if (accel_tgid) {
		int map_fd = bpf_map__fd(skel->maps.accel_tasks);

		if (map_fd < 0 ||
		    bpf_map_update_elem(map_fd, &accel_tgid, &accel_hint,
					BPF_ANY)) {
			fprintf(stderr, "Failed to set accelerator hint for TGID %u\n",
				accel_tgid);
			scx_astra__destroy(skel);
			return 1;
		}
	}

	SCX_OPS_LOAD(skel, astra_ops, scx_astra, uei);
	link = SCX_OPS_ATTACH(skel, astra_ops, scx_astra);
	stats_fd = bpf_map__fd(skel->maps.astra_stats);
	if (stats_fd < 0) {
		fprintf(stderr, "Failed to access Astra statistics map\\n");
		bpf_link__destroy(link);
		scx_astra__destroy(skel);
		return 1;
	}

	fprintf(stderr, "Astra scheduler active; press Ctrl-C to detach.\n");
	if (accel_tgid)
		fprintf(stderr, "Accelerator-associated TGID hint: %u\n",
			accel_tgid);

	while (!exit_req && !UEI_EXITED(skel, uei)) {
		if (!quiet)
			print_stats(stats_fd);
		sleep(5);
	}

	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	scx_astra__destroy(skel);

	return UEI_ECODE_RESTART(ecode) ? 1 : 0;
}
