/* SPDX-License-Identifier: ISC */
/* Daily history: one gzip text file per local day, merged on demand. */

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>

#include "connstats.h"
#include "history.h"

void
history_day(int back, char *buf)
{
	time_t now = time(NULL);
	struct tm tm;

	localtime_r(&now, &tm);
	tm.tm_mday -= back;
	tm.tm_hour = 12;	/* stay clear of DST edges */
	tm.tm_isdst = -1;
	mktime(&tm);

	snprintf(buf, 9, "%04u%02u%02u", (unsigned)(tm.tm_year + 1900) % 10000, (unsigned)(tm.tm_mon + 1) % 100, (unsigned)tm.tm_mday % 100);
}

long
history_ms_to_midnight(void)
{
	time_t now = time(NULL);
	struct tm tm;
	time_t next;

	localtime_r(&now, &tm);
	tm.tm_mday++;
	tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
	tm.tm_isdst = -1;
	next = mktime(&tm);

	if (next <= now)
		return 60 * 1000;

	return (long)(next - now + 1) * 1000;
}

static void
mkdir_p(const char *path)
{
	char tmp[160], *p;

	snprintf(tmp, sizeof(tmp), "%s", path);

	for (p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = 0;
			mkdir(tmp, 0755);
			*p = '/';
		}
	}

	mkdir(tmp, 0755);
}

static bool
is_day_file(const char *name)
{
	int i;

	if (strlen(name) != 14 || strcmp(name + 8, ".db.gz"))
		return false;

	for (i = 0; i < 8; i++)
		if (name[i] < '0' || name[i] > '9')
			return false;

	return true;
}

void
history_prune(void)
{
	char cutoff[9], path[512];
	struct dirent *de;
	DIR *dir;

	/* keep history_days - 1 finished days next to today */
	history_day(cfg.history_days - 1, cutoff);

	dir = opendir(cfg.history_dir);
	if (!dir)
		return;

	while ((de = readdir(dir))) {
		if (!is_day_file(de->d_name) || strncmp(de->d_name, cutoff, 8) >= 0)
			continue;

		snprintf(path, sizeof(path), "%s/%s", cfg.history_dir, de->d_name);
		unlink(path);
	}

	closedir(dir);
}

int
history_write(const struct table *t, const char *day)
{
	char path[512];
	int err;

	mkdir_p(cfg.history_dir);
	snprintf(path, sizeof(path), "%s/%s.db.gz", cfg.history_dir, day);
	err = store_save_gz(t, path, day);
	history_prune();

	return err;
}

int
history_merge(struct table *dst, int days)
{
	char day[9], path[256];
	int back, n = 0;

	for (back = 1; back < days; back++) {
		history_day(back, day);
		snprintf(path, sizeof(path), "%s/%s.db.gz", cfg.history_dir, day);

		if (store_merge_gz(dst, path) >= 0)
			n++;
	}

	return n;
}
