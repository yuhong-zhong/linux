// SPDX-License-Identifier: GPL-2.0
/*
 * Demonstrate 2MB-granular copy-on-write for a MAP_PRIVATE mapping of a
 * shmem/tmpfs file backed by a transparent huge page.
 *
 * Expected behaviour:
 *   - stock v6.8:           a single write CoWs ONE 4K page  -> AnonHugePages == 0
 *   - patched v6.8:         a single write CoWs the whole 2M -> AnonHugePages == 2048 kB
 *
 * Prerequisites on the running kernel:
 *   - tmpfs mounted with huge pages, e.g.
 *       mount -t tmpfs -o huge=always tmpfs /mnt/huge
 *     (or echo always > /sys/kernel/mm/transparent_hugepage/shmem_enabled)
 *
 * Build:  cc -O2 -o test_private_cow test_private_cow.c
 * Run:    ./test_private_cow /mnt/huge/cowfile
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define HPAGE_SIZE (2UL * 1024 * 1024)
#define FILE_SIZE  (4UL * HPAGE_SIZE)	/* a few huge pages */

/* Report AnonHugePages (kB) for the VA range starting at `addr` via smaps. */
static long anon_hugepages_kb(unsigned long addr)
{
	char line[256];
	FILE *f = fopen("/proc/self/smaps", "r");
	int in_range = 0;
	long kb = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		unsigned long start, end;

		if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
			in_range = (addr >= start && addr < end);
			continue;
		}
		if (in_range && strncmp(line, "AnonHugePages:", 14) == 0) {
			sscanf(line + 14, "%ld", &kb);
			break;
		}
	}
	fclose(f);
	return kb;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/mnt/huge/cowfile";
	void *map;
	int fd;

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		fprintf(stderr, "open(%s): %s\n", path, strerror(errno));
		fprintf(stderr, "Mount a huge tmpfs first, e.g.:\n"
			"  mount -t tmpfs -o huge=always tmpfs /mnt/huge\n");
		return 1;
	}
	if (ftruncate(fd, FILE_SIZE)) {
		perror("ftruncate");
		return 1;
	}

	/* Populate the file so the page cache holds real huge folios. */
	{
		char *w = mmap(NULL, FILE_SIZE, PROT_READ | PROT_WRITE,
			       MAP_SHARED, fd, 0);
		if (w == MAP_FAILED) { perror("mmap shared"); return 1; }
		memset(w, 'A', FILE_SIZE);
		msync(w, FILE_SIZE, MS_SYNC);
		munmap(w, FILE_SIZE);
	}

	/* The mapping under test: MAP_PRIVATE => copy-on-write. */
	map = mmap(NULL, FILE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (map == MAP_FAILED) { perror("mmap private"); return 1; }

	/* Align to a 2MB boundary inside the mapping. */
	unsigned long base = ((unsigned long)map + HPAGE_SIZE - 1) & ~(HPAGE_SIZE - 1);
	volatile char *p = (volatile char *)base;

	/*
	 * READ first: this installs a read-only PMD pointing at the file THP
	 * (do_set_pmd()).  Without this step there is no 2MB source to CoW
	 * from and even the patched kernel falls back to 4K.
	 */
	char sink = p[0];
	(void)sink;
	printf("after read : AnonHugePages = %ld kB (expect 0)\n",
	       anon_hugepages_kb(base));

	/* WRITE one byte: triggers the copy-on-write fault on the PMD. */
	p[0] = 'B';

	long kb = anon_hugepages_kb(base);
	printf("after write: AnonHugePages = %ld kB\n", kb);

	if (kb >= 2048) {
		printf("RESULT: 2MB-granular CoW (patched kernel)\n");
		return 0;
	}
	printf("RESULT: 4K CoW / PMD split (stock kernel)\n");
	return 2;
}
