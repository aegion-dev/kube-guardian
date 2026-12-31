// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2023-2026 Michael Fornaro and Mahesh Rayas

// When something that keeps happening is reported: at once, and then at most
// every KG_REPORT_NS, with how often it happened (shared by the exec-guard and
// file-changes objects).
//
// Needs -mcpu=v3 for the atomics: two CPUs can be here for the same thing.

#ifndef KG_REPORT_ONCE_H
#define KG_REPORT_ONCE_H

#define KG_REPORT_NS (10ULL * 1000 * 1000 * 1000)

struct kg_seen
{
    __u64 reported_ns;
    __u64 count;
};

// Counts it. When it is to be reported now, by this CPU: how often it happened,
// this time included; else 0.
static __always_inline __u64 kg_count_and_claim(struct kg_seen *seen, __u64 *before)
{
    __sync_fetch_and_add(&seen->count, 1);
    __u64 now = bpf_ktime_get_ns();
    *before = seen->reported_ns;
    if (*before && now - *before < KG_REPORT_NS)
        return 0;
    if (__sync_val_compare_and_swap(&seen->reported_ns, *before, now) != *before)
        return 0;
    return __sync_lock_test_and_set(&seen->count, 0);
}

// It could not be sent: report it the next time instead.
static __always_inline void kg_unclaim(struct kg_seen *seen, __u64 before, __u64 n)
{
    __sync_fetch_and_add(&seen->count, n);
    seen->reported_ns = before;
}

#endif
