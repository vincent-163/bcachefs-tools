// SPDX-License-Identifier: GPL-2.0

/*
 * The C that the kernel port's Rust calls: what C has as a macro - lockdep's
 * classes and asserts, spin_lock_irqsave() - or as a static inline.
 *
 * A lock initialized from Rust has a lockdep class per call site, as C's
 * init macros give theirs: Rust passes its own, @key.
 */

#include <linux/blkdev.h>
#include <linux/gfp.h>
#include <linux/irqflags.h>
#include <linux/jump_label.h>
#include <linux/local_lock.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/percpu-rwsem.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/srcu.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <trace/events/lock.h>

#include "shim.h"

/* os/linux_kernel/lockdep.rs: the C locks' asserts */

void rust_mutex_assert_held(struct mutex *lock)
{
	lockdep_assert_held(lock);
}

void rust_spin_lock_assert_held(spinlock_t *lock)
{
	lockdep_assert_held(lock);
}

void rust_raw_spin_lock_assert_held(raw_spinlock_t *lock)
{
	lockdep_assert_held(lock);
}

void rust_rwsem_assert_held(struct rw_semaphore *sem)
{
	lockdep_assert_held(sem);
}

void rust_rwsem_assert_held_write(struct rw_semaphore *sem)
{
	lockdep_assert_held_write(sem);
}

void rust_percpu_rwsem_assert_held(struct percpu_rw_semaphore *sem)
{
	percpu_rwsem_assert_held(sem);
}

void rust_percpu_rwsem_assert_held_write(struct percpu_rw_semaphore *sem)
{
	lockdep_assert_held_write(sem);
}

/* a lock whose state is Rust's - six - by its map: the macro wants the lock */
void rust_lockdep_set_notrack_class(struct lockdep_map *map)
{
	lockdep_set_notrack_class((struct { struct lockdep_map dep_map; } *) map);
}

/* os/linux_kernel/lockdep.rs: lockdep's hooks, for a lock whose state is ours */

#ifdef CONFIG_DEBUG_LOCK_ALLOC
void rust_lockdep_init_map(void *map, const char *name, void *key)
{
	lockdep_init_map(map, name, key, 0);
}

void rust_lock_acquire(void *map, int trylock, int read, unsigned long ip)
{
	lock_acquire(map, 0, trylock, read, 1, NULL, ip);
}

void rust_lock_release(void *map, unsigned long ip)
{
	lock_release(map, ip);
}

void rust_lock_contended(void *map, unsigned long ip)
{
	lock_contended(map, ip);
}

void rust_lock_acquired(void *map, unsigned long ip)
{
	lock_acquired(map, ip);
}

void rust_debug_check_no_locks_freed(const void *p, unsigned long len)
{
	debug_check_no_locks_freed(p, len);
}
#endif

/* os/linux_kernel/spinlock.rs: spinlock_t, as the kernel's Rust helper initializes it */

void rust_spin_lock_init(spinlock_t *lock, const char *name, void *key)
{
#ifdef CONFIG_DEBUG_SPINLOCK
# ifdef CONFIG_PREEMPT_RT
	__spin_lock_init(lock, name, key, false);
# else
	__raw_spin_lock_init(spinlock_check(lock), name, key, LD_WAIT_CONFIG);
# endif
#else
	spin_lock_init(lock);
#endif
}

unsigned long rust_spin_lock_irqsave(spinlock_t *lock)
{
	unsigned long flags;

	spin_lock_irqsave(lock, flags);
	return flags;
}

unsigned long rust_spin_lock_irqsave_nested(spinlock_t *lock, unsigned subclass)
{
	unsigned long flags;

	spin_lock_irqsave_nested(lock, flags, subclass);
	return flags;
}

void rust_spin_unlock_irqrestore(spinlock_t *lock, unsigned long flags)
{
	spin_unlock_irqrestore(lock, flags);
}

/* os/linux_kernel/spinlock.rs: raw_spinlock_t */

void rust_raw_spin_lock_init(raw_spinlock_t *lock, const char *name, void *key)
{
#ifdef CONFIG_DEBUG_SPINLOCK
	__raw_spin_lock_init(lock, name, key, LD_WAIT_SPIN);
#else
	raw_spin_lock_init(lock);
#endif
}

void rust_raw_spin_lock(raw_spinlock_t *lock)
{
	raw_spin_lock(lock);
}

void rust_raw_spin_unlock(raw_spinlock_t *lock)
{
	raw_spin_unlock(lock);
}

/* os/linux_kernel/rwsem.rs: rw_semaphore */

void rust_init_rwsem(struct rw_semaphore *sem, const char *name, void *key)
{
	__init_rwsem(sem, name, key);
}

/* os/linux_kernel/mutex.rs: struct mutex */

void rust_mutex_init(struct mutex *lock, const char *name, void *key)
{
	__mutex_init(lock, name, key);
}

/* os/linux_kernel/lockdep.rs: the contention tracepoints, for a lock whose state is ours */

void rust_trace_contention_begin(const void *lock, unsigned int flags)
{
	trace_contention_begin((void *) lock, flags);
}

void rust_trace_contention_end(const void *lock, int ret)
{
	trace_contention_end((void *) lock, ret);
}

/*
 * os/linux_kernel/percpu.rs: local_lock_t - one cpu's copy initialized, and
 * this cpu's taken irqsave, by its percpu pointer, as the percpu helpers
 * below take theirs
 */

void rust_local_lock_init(local_lock_t *lock)
{
	local_lock_init(lock);
}

unsigned long rust_local_lock_irqsave(local_lock_t *pcp)
{
	unsigned long flags;

	local_lock_irqsave((local_lock_t __percpu *) (unsigned long) pcp, flags);
	return flags;
}

void rust_local_unlock_irqrestore(local_lock_t *pcp, unsigned long flags)
{
	local_unlock_irqrestore((local_lock_t __percpu *) (unsigned long) pcp, flags);
}

/* os/linux_kernel/percpu.rs: IrqGuard - this cpu's interrupts off, for what they change too */

unsigned long rust_local_irq_save(void)
{
	unsigned long flags;

	local_irq_save(flags);
	return flags;
}

void rust_local_irq_restore(unsigned long flags)
{
	local_irq_restore(flags);
}

/*
 * 7.1 introduced bdev_rot() and removed bdev_nonrot(). Shim bdev_rot for
 * older kernels so call sites can always use bdev_rot.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(7,0,0)
static inline bool bdev_rot(struct block_device *bdev)
{
	return !bdev_nonrot(bdev);
}
#endif

/*
 * this_cpu_add() and _cmpxchg(), for Rust where it has no asm of its own
 * (util/percpu.rs). @pcp is a _t __percpu *: the prototype Rust generates
 * can't say so, and on x86 __percpu can be an address space of its own.
 */
#define BCH2_THIS_CPU_OPS(_t)							\
void bch2_this_cpu_add_##_t(_t *pcp, _t val)					\
{										\
	this_cpu_add(*(_t __percpu *) (unsigned long) pcp, val);		\
}										\
										\
_t bch2_this_cpu_cmpxchg_##_t(_t *pcp, _t old, _t new)				\
{										\
	return this_cpu_cmpxchg(*(_t __percpu *) (unsigned long) pcp, old, new);\
}

BCH2_THIS_CPU_OPS(u32)
BCH2_THIS_CPU_OPS(u64)
#undef BCH2_THIS_CPU_OPS

/* ...per_cpu_ptr() */
void *bch2_per_cpu_ptr(void *pcp, unsigned cpu)
{
	return per_cpu_ptr((void __percpu *) (unsigned long) pcp, cpu);
}

/* ...this CPU's copy */
void *bch2_this_cpu_ptr(void *pcp)
{
	return this_cpu_ptr((void __percpu *) (unsigned long) pcp);
}

/* ...this CPU's: preemption and migration, and its id */
void bch2_preempt_disable(void)
{
	preempt_disable();
}

void bch2_preempt_enable(void)
{
	preempt_enable();
}

/* preempt_enable()'s reschedule, for Rust's inline preempt count */
void bch2_preempt_schedule(void)
{
#ifdef CONFIG_PREEMPTION
	__preempt_schedule();
#endif
}

unsigned bch2_raw_smp_processor_id(void)
{
	return raw_smp_processor_id();
}

void bch2_migrate_disable(void)
{
	migrate_disable();
}

void bch2_migrate_enable(void)
{
	migrate_enable();
}

/* ...and a task's: its pid, and the CPU it's to be woken on */
int bch2_task_pid(struct task_struct *task)
{
	return task->pid;
}

/*
 * Compiled out under CONFIG_SCHED_ALT (BMQ/PDS): those schedulers don't have
 * select_task_rq_fair() and drop task_struct.wake_cpu.
 */
void bch2_set_current_wake_cpu(int cpu)
{
#ifndef CONFIG_SCHED_ALT
	WRITE_ONCE(current->wake_cpu, cpu);
#endif
}

bool bch2_fatal_signal_pending(void)
{
	return fatal_signal_pending(current);
}

unsigned bch2_num_online_cpus(void)
{
	return num_online_cpus();
}

/* bdev_rot() is the shim's above, before 7.0 */
bool bch2_bdev_rot(struct block_device *bdev)
{
	return bdev_rot(bdev);
}

bool bch2_bdev_is_zoned(struct block_device *bdev)
{
#ifdef CONFIG_BLK_DEV_ZONED
	return bdev_is_zoned(bdev);
#else
	return false;
#endif
}

u64 bch2_bdev_zone_sectors(struct block_device *bdev)
{
#ifdef CONFIG_BLK_DEV_ZONED
	return bdev_zone_sectors(bdev);
#else
	return 0;
#endif
}

u32 bch2_bdev_nr_zones(struct block_device *bdev)
{
#ifdef CONFIG_BLK_DEV_ZONED
	return bdev_nr_zones(bdev);
#else
	return 0;
#endif
}

u32 bch2_bdev_max_open_zones(struct block_device *bdev)
{
#ifdef CONFIG_BLK_DEV_ZONED
	return bdev_max_open_zones(bdev);
#else
	return 0;
#endif
}

u32 bch2_bdev_max_active_zones(struct block_device *bdev)
{
#ifdef CONFIG_BLK_DEV_ZONED
	return bdev_max_active_zones(bdev);
#else
	return 0;
#endif
}

u32 bch2_bdev_max_zone_append_sectors(struct block_device *bdev)
{
#ifdef CONFIG_BLK_DEV_ZONED
	struct request_queue *q = bdev_get_queue(bdev);
	u32 max_append = bdev_max_zone_append_sectors(bdev);

	if (!max_append)
		return 0;

	/*
	 * REQ_OP_ZONE_APPEND bios cannot be split by the block layer
	 * (bio_split_zone_append() fails with -EINVAL if a bio exceeds
	 * max_segments, max_sectors, or max_zone_append_sectors).
	 * Cap by max_sectors and (max_segments * PAGE_SIZE) so writes
	 * stay within HBA scatter-gather limits (e.g. mpt3sas max_segments=128).
	 */
	if (q) {
		const struct queue_limits *lim = &q->limits;
		u32 max_seg_sectors = (u32)lim->max_segments << (PAGE_SHIFT - SECTOR_SHIFT);

		if (lim->max_sectors && lim->max_sectors < max_append)
			max_append = lim->max_sectors;
		if (max_seg_sectors && max_seg_sectors < max_append)
			max_append = max_seg_sectors;
	}
	return max_append;
#else
	return 0;
#endif
}

u32 bch2_bvec_zone_append_max_bytes(struct block_device *bdev,
				    const struct bio_vec *vecs,
				    unsigned short vcnt,
				    const struct bvec_iter *iter,
				    u32 max_bytes)
{
#ifdef CONFIG_BLK_DEV_ZONED
	struct request_queue *q = bdev_get_queue(bdev);
	const struct queue_limits *lim;
	struct bio tmp;
	unsigned int nr_segs = 0;
	u64 append_bytes;
	u32 cap_bytes;
	int split_sectors;

	if (!q || !bdev_max_zone_append_sectors(bdev))
		return max_bytes;

	lim = &q->limits;
	append_bytes = (u64)lim->max_zone_append_sectors << SECTOR_SHIFT;
	cap_bytes = (append_bytes < max_bytes) ? (u32)append_bytes : max_bytes;

	bio_init(&tmp, bdev, (struct bio_vec *)vecs, vcnt, REQ_OP_ZONE_APPEND);
	tmp.bi_iter = *iter;
	if (tmp.bi_iter.bi_size > cap_bytes)
		tmp.bi_iter.bi_size = cap_bytes;

	split_sectors = bio_split_rw_at(&tmp, lim, &nr_segs, cap_bytes);
	if (split_sectors == 0)
		return tmp.bi_iter.bi_size;
	if (split_sectors > 0)
		return (u32)split_sectors << SECTOR_SHIFT;
	return 0;
#else
	return max_bytes;
#endif
}

#ifdef CONFIG_BLK_DEV_ZONED
struct bch2_report_zones_ctx {
	bch2_report_zone_cb cb;
	void *data;
};

static int bch2_report_zones_trampoline(struct blk_zone *zone, unsigned int idx, void *data)
{
	struct bch2_report_zones_ctx *ctx = data;
	u64 cap = zone->capacity ? zone->capacity : zone->len;

	return ctx->cb(zone->start, zone->len, cap, zone->wp,
		       zone->type, zone->cond, idx, ctx->data);
}
#endif

int bch2_blkdev_report_zones(struct block_device *bdev, u64 sector, u32 nr_zones,
			     bch2_report_zone_cb cb, void *data)
{
#ifdef CONFIG_BLK_DEV_ZONED
	struct bch2_report_zones_ctx ctx = { .cb = cb, .data = data };

	return blkdev_report_zones(bdev, sector, nr_zones,
				   bch2_report_zones_trampoline, &ctx);
#else
	return -EOPNOTSUPP;
#endif
}

int bch2_blkdev_zone_mgmt(struct block_device *bdev, u32 op, u64 sector, u64 nr_sectors)
{
#ifdef CONFIG_BLK_DEV_ZONED
	return blkdev_zone_mgmt(bdev, (enum req_op)op, sector, nr_sectors);
#else
	return -EOPNOTSUPP;
#endif
}

int bch2_blkdev_zero_pad(struct block_device *bdev, u64 sector, u64 nr_sectors)
{
	if (!nr_sectors)
		return 0;

#ifdef CONFIG_BLK_DEV_ZONED
	if (bdev_is_zoned(bdev)) {
		u64 zone_sectors = bdev_zone_sectors(bdev);
		u32 max_append = bdev_max_zone_append_sectors(bdev);

		/*
		 * Use native REQ_OP_ZONE_APPEND when supported so we never mix
		 * regular REQ_OP_WRITE/WRITE_ZEROES (which allocate a zone
		 * write plug) with native ZONE_APPEND on the same SWR zone.
		 */
		if (zone_sectors && max_append) {
			u64 zone_start = sector - (sector % zone_sectors);
			u64 rem = nr_sectors;

			while (rem) {
				u32 chunk_sectors = (u32)min_t(u64, rem, max_append);
				u32 max_bio_sectors = (u32)BIO_MAX_VECS * (PAGE_SIZE >> SECTOR_SHIFT);
				struct bio *bio;
				u32 left_bytes;
				int ret;

				if (chunk_sectors > max_bio_sectors)
					chunk_sectors = max_bio_sectors;

				left_bytes = chunk_sectors << SECTOR_SHIFT;
				bio = bio_alloc(bdev,
						DIV_ROUND_UP(left_bytes, PAGE_SIZE),
						REQ_OP_ZONE_APPEND, GFP_NOIO);
				bio->bi_iter.bi_sector = zone_start;

				while (left_bytes) {
					unsigned int len = min_t(u32, left_bytes, PAGE_SIZE);

					if (bio_add_page(bio, ZERO_PAGE(0), len, 0) != len)
						break;
					left_bytes -= len;
				}

				if (unlikely(bio->bi_iter.bi_size == 0)) {
					bio_put(bio);
					return -EIO;
				}

				chunk_sectors = bio->bi_iter.bi_size >> SECTOR_SHIFT;
				ret = submit_bio_wait(bio);
				bio_put(bio);
				if (ret)
					return ret;

				rem -= chunk_sectors;
			}
			return 0;
		}
	}
#endif

	return blkdev_issue_zeroout(bdev, sector, nr_sectors, GFP_NOIO,
				    BLKDEV_ZERO_NOUNMAP);
}

/* For os/linux_kernel/workqueue.rs: alloc_workqueue() is a macro, its name a format */
struct workqueue_struct *bch2_alloc_workqueue(const char *name, unsigned flags, int max_active)
{
	return alloc_workqueue("%s", flags, max_active, name);
}

#include <linux/kthread.h>

/* For os/linux_kernel/kthread.rs: kthread_create() is a macro */
struct task_struct *bch2_kthread_create(int (*fn)(void *), void *data, const char *name)
{
	return kthread_create(fn, data, "%s", name);
}

/*
 * os/linux_kernel/sched.rs: current and signal_pending_state() are macros, or
 * inlines over current
 */
struct task_struct *bch2_current(void)
{
	return current;
}

bool bch2_signal_pending_state(unsigned int state)
{
	return signal_pending_state(state, current);
}

#ifdef CONFIG_SMP
#include <linux/sched/rt.h>

/*
 * For locking/six.rs's optimistic spin: inlines over current and its owner -
 * sched.h's, which codegen can't unblocklist: its structs don't bind
 */
bool bch2_owner_on_cpu(struct task_struct *owner)
{
	return owner_on_cpu(owner);
}

bool bch2_rt_or_dl_task_current(void)
{
	return rt_or_dl_task(current);
}
#endif

/* For os/linux_kernel/workqueue.rs: flush_workqueue() is a macro/inline */
void bch2_flush_workqueue(struct workqueue_struct *wq)
{
	flush_workqueue(wq);
}

/* For os/linux_kernel/workqueue.rs: set_worker_desc() takes a format */
void bch2_set_worker_desc(const char *desc)
{
	set_worker_desc("%s", desc);
}

#include <linux/cpumask.h>

/*
 * For os/linux_kernel/printk.rs's warn_at(), warn_on!()'s: the kernel's own
 * warn_on!() pulls the arch's WARN asm from a file generated in the kernel's
 * build tree (rust/kernel/generated_arch_warn_asm.rs), which distro headers
 * packages don't ship, so a DKMS build against them fails:
 */
void bch2_rust_warn(const char *file, unsigned line)
{
	WARN(1, "WARNING at %s:%u\n", file, line);
}

/* os/linux_kernel/kernel.rs: cond_resched() is a macro, or an inline over current */
void bch2_cond_resched(void)
{
	cond_resched();
}

/* ...and capable(), a function: whether the current task has @cap */
bool bch2_capable(int cap)
{
	return capable(cap);
}

/*
 * static_branch_unlikely(), for Rust where it has no asm of its own
 * (jump_label.rs): out of line, @key isn't a constant the asm can name -
 * the key's count, as static_branch_unlikely() reads it without
 * CONFIG_JUMP_LABEL.
 */
bool bch2_static_branch_unlikely(struct static_key_false *key)
{
	return static_key_enabled(&key->key);
}

/* os/linux_kernel/sched.rs: set_current_state() is a macro */
void bch2_set_current_state(unsigned int state)
{
	set_current_state(state);
}

void bch2_set_current_state_running(void)
{
	__set_current_state(TASK_RUNNING);
}

/* os/linux_kernel/percpu_rwsem.rs: percpu_rw_semaphore */

int rust_percpu_init_rwsem(struct percpu_rw_semaphore *sem, const char *name, void *key)
{
	return __percpu_init_rwsem(sem, name, key);
}

void rust_percpu_free_rwsem(struct percpu_rw_semaphore *sem)
{
	percpu_free_rwsem(sem);
}

void rust_percpu_down_read(struct percpu_rw_semaphore *sem)
{
	percpu_down_read(sem);
}

void rust_percpu_up_read(struct percpu_rw_semaphore *sem)
{
	percpu_up_read(sem);
}

void rust_percpu_down_write(struct percpu_rw_semaphore *sem)
{
	percpu_down_write(sem);
}

void rust_percpu_up_write(struct percpu_rw_semaphore *sem)
{
	percpu_up_write(sem);
}

/*
 * kvfree_rcu(p, field), for a head the macro can't name: anywhere in @p. As a
 * void *, as the macro casts it: newer kernels take a struct kvfree_rcu_head,
 * no bigger than an rcu_head.
 */
void rust_kvfree_rcu(void *p, struct rcu_head *head)
{
	kvfree_call_rcu((void *) head, p);
}

void rust_kfree_rcu_mightsleep(void *p)
{
	kfree_rcu_mightsleep(p);
}

/* ...and __get_free_pages() is a macro: page aligned, as we don't know the device's dma alignment */
void *rust_bio_pages_alloc(size_t size, gfp_t gfp)
{
	return (void *) __get_free_pages(gfp, get_order(size));
}

void rust_bio_pages_free(void *p, size_t size)
{
	free_pages((unsigned long) p, get_order(size));
}
