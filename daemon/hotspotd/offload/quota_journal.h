/* 本次内核启动内的可恢复配额，只有热点守护进程写入。
 * SPDX-License-Identifier: GPL-2.0
 */
#ifndef HNC_QUOTA_JOURNAL_H
#define HNC_QUOTA_JOURNAL_H

#include <stdint.h>

#define HNC_QUOTA_MAX 32

struct hnc_quota_entry {
    int32_t ifindex;
    uint32_t reserved;
    uint64_t original; /* 0 只表示 HNC 新建的键，外部原本就是 0 的键永远不登记。 */
};

/* 旧内核或旧表的记录不可重放，无法判定归属时拒绝接管。调用方负责互斥。 */
int hnc_quota_load(uint32_t map_id, struct hnc_quota_entry *entries, int *count);
int hnc_quota_save(uint32_t map_id, const struct hnc_quota_entry *entries, int count);

#endif
