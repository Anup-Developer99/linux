/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace loader for the ANUP hardware-aware sched_ext scheduler.
 *
 * -a TGID adds an advisory accelerator-associated process hint.
 * The hint is not automatic GPU/NPU detection.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <libgen.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "scx_anup.bpf.skel.h"

static const char help_fmt[] =
"ANUP hardware-aware sched_ext scheduler.\n"
"\n"
"Usage: %s [-a TGID] [-v] [-h]\n"
"\n"
"  -a TGID  Mark a process as accelerator-associated (advisory hint)\n"
"  -v       Print libbpf debug messages\n"
"  -h       Display this help and exit\n";

static bool verbose;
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

int main(int argc, char **argv)
{
	struct scx_anup *skel;
	struct bpf_link *link;
	__u32 accel_tgid = 0;
	__u8 accel_hint = 1;
	__s32 opt;
	__u64 ecode;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sigint_handler);
	signal(SIGTERM, sigint_handler);

	while ((opt = getopt(argc, argv, "a:vh")) != -1) {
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

	skel = SCX_OPS_OPEN(anup_ops, scx_anup);
	if (!skel) {
		fprintf(stderr, "Failed to open ANUP scheduler skeleton\n");
		return 1;
	}

	if (accel_tgid) {
		int map_fd = bpf_map__fd(skel->maps.accel_tasks);

		if (map_fd < 0 ||
		    bpf_map_update_elem(map_fd, &accel_tgid, &accel_hint,
					BPF_ANY)) {
			fprintf(stderr, "Failed to set accelerator hint for TGID %u\n",
				accel_tgid);
			scx_anup__destroy(skel);
			return 1;
		}
	}

	SCX_OPS_LOAD(skel, anup_ops, scx_anup, uei);
	link = SCX_OPS_ATTACH(skel, anup_ops, scx_anup);

	fprintf(stderr, "ANUP scheduler active; press Ctrl-C to detach.\n");
	if (accel_tgid)
		fprintf(stderr, "Accelerator-associated TGID hint: %u\n",
			accel_tgid);

	while (!exit_req && !UEI_EXITED(skel, uei))
		sleep(1);

	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	scx_anup__destroy(skel);

	return UEI_ECODE_RESTART(ecode) ? 1 : 0;
}
