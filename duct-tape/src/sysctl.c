#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape/task.h>

#include <sys/proc_internal.h>
#include <sys/sysctl.h>
#include <sys/sysproto.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <kern/counter.h>
#include <kern/startup.h>

#include <stdlib.h>
#include <string.h>

extern struct proc* current_proc(void);

//
// support for XNU's sysctl core (bsd/kern/kern_newsysctl.c)
//

// the BSD kernel's security level; darlingserver has no secure levels, so it stays at the "permanently insecure" default
int securelevel = -1;

// the sysctl core only registers nodes before the sysctl startup phase; darlingserver runs no startup phases,
// so it is always in the earliest one.
startup_subsystem_id_t startup_phase = STARTUP_SUB_NONE;

// darlingserver does not track credentials, so nobody counts as the super-user.
// this leaves reads open and denies writes to all nodes that are not marked CTLFLAG_ANYBODY.
int proc_suser(proc_t p) {
	return EPERM;
};

// kern_newsysctl.c only reads scalable counters through counter_load();
// since darlingserver has a single "CPU" from the counters' point of view, the counter is a plain value.
OS_OVERLOADABLE
uint64_t counter_load(scalable_counter_t* counter) {
	return __atomic_load_n((uint64_t*)*counter, __ATOMIC_RELAXED);
};

//
// the sysctl tree
//
// XNU registers its sysctl nodes through startup entries, which darlingserver does not run.
// instead, the nodes that are served are registered explicitly by dtape_sysctl_init().
// any name that is not registered resolves to ENOENT, which lets the caller fall back to its own answer.
//

SYSCTL_NODE(, 0, sysctl, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "Sysctl internal magic");
SYSCTL_NODE(, CTL_KERN, kern, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "High kernel, proc, limits &c");
SYSCTL_NODE(_kern, KERN_PROC, proc, CTLFLAG_RD | CTLFLAG_LOCKED, 0, "");

// IOKit defines nodes under these; they are not registered yet, so names under them still resolve to ENOENT
SYSCTL_NODE(, CTL_HW, hw, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "hardware");
SYSCTL_EXTENSIBLE_NODE(, CTL_DEBUG, debug, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "Debugging");

// the nodes defined by kern_newsysctl.c itself
extern struct sysctl_oid sysctl__sysctl_debug;
extern struct sysctl_oid sysctl__sysctl_name;
extern struct sysctl_oid sysctl__sysctl_next;
extern struct sysctl_oid sysctl__sysctl_name2oid;
extern struct sysctl_oid sysctl__sysctl_oidfmt;

//
// kern.proc
//
// the records returned are the user-space `struct kinfo_proc` (see <sys/sysctl.h>) for each process.
// callers get the layout that matches their own pointer size.
//

struct dtape_kinfo_ctx {
	int cmd;
	int arg;
	bool is_64_bit;
	size_t record_size;
	uint8_t* records;
	size_t count;
	size_t capacity;
	int error;
};

// darlingserver keeps the credentials in the task's audit token (see dtape_task_uidgid)
#define DTAPE_FILL_KINFO_CREDS(proc, ep) do { \
	audit_token_t* token = &dtape_task_for_proc(proc)->xnu_task.audit_token; \
	(ep)->e_pcred.p_ruid = (ep)->e_pcred.p_svuid = token->val[1]; \
	(ep)->e_pcred.p_rgid = (ep)->e_pcred.p_svgid = token->val[2]; \
	(ep)->e_ucred.cr_uid = token->val[1]; \
	(ep)->e_ucred.cr_ngroups = 1; \
	(ep)->e_ucred.cr_groups[0] = token->val[2]; \
} while (0)

static void dtape_fill_user64_proc(struct proc* proc, struct user64_kinfo_proc* kp) {
	struct user64_extern_proc* exp = &kp->kp_proc;
	struct user64_eproc* ep = &kp->kp_eproc;

	exp->p_starttime.tv_sec = proc->p_start.tv_sec;
	exp->p_starttime.tv_usec = proc->p_start.tv_usec;
	exp->p_flag = proc->p_flag;
	exp->p_stat = SRUN;
	exp->p_pid = proc->p_pid;
	exp->p_oppid = proc->p_oppid;
	exp->p_nice = proc->p_nice;
	memcpy(exp->p_comm, proc->p_comm, MAXCOMLEN);

	ep->e_ppid = proc->p_ppid;
	ep->e_pgid = proc->p_pgrpid;
	ep->e_tdev = NODEV;
	DTAPE_FILL_KINFO_CREDS(proc, ep);
};

static void dtape_fill_user32_proc(struct proc* proc, struct user32_kinfo_proc* kp) {
	struct user32_extern_proc* exp = &kp->kp_proc;
	struct user32_eproc* ep = &kp->kp_eproc;

	exp->p_starttime.tv_sec = (user32_time_t)proc->p_start.tv_sec;
	exp->p_starttime.tv_usec = proc->p_start.tv_usec;
	exp->p_flag = proc->p_flag;
	exp->p_stat = SRUN;
	exp->p_pid = proc->p_pid;
	exp->p_oppid = proc->p_oppid;
	exp->p_nice = proc->p_nice;
	memcpy(exp->p_comm, proc->p_comm, MAXCOMLEN);

	ep->e_ppid = proc->p_ppid;
	ep->e_pgid = proc->p_pgrpid;
	ep->e_tdev = NODEV;
	DTAPE_FILL_KINFO_CREDS(proc, ep);
};

static bool dtape_kinfo_cb(struct proc* proc, void* context) {
	struct dtape_kinfo_ctx* ctx = context;
	uint8_t* record;

	// the proc of the server's own kernel task is not a process of the guest
	if (proc->p_pid == 0) {
		return true;
	}

	switch (ctx->cmd) {
		case KERN_PROC_ALL:
			break;
		case KERN_PROC_PID:
			if (proc->p_pid != (pid_t)ctx->arg) {
				return true;
			}
			break;
		case KERN_PROC_PGRP:
			if (proc->p_pgrpid != (pid_t)ctx->arg) {
				return true;
			}
			break;
		default:
			return true;
	}

	if (ctx->count == ctx->capacity) {
		size_t new_capacity = ctx->capacity ? ctx->capacity * 2 : 16;
		uint8_t* new_records = realloc(ctx->records, new_capacity * ctx->record_size);
		if (!new_records) {
			ctx->error = ENOMEM;
			return false;
		}
		ctx->records = new_records;
		ctx->capacity = new_capacity;
	}

	record = ctx->records + (ctx->count * ctx->record_size);
	memset(record, 0, ctx->record_size);
	if (ctx->is_64_bit) {
		dtape_fill_user64_proc(proc, (struct user64_kinfo_proc*)record);
	} else {
		dtape_fill_user32_proc(proc, (struct user32_kinfo_proc*)record);
	}
	ctx->count++;
	return true;
};

// try over-estimating by a few processes, as XNU does when the caller only asks for the size
#define DTAPE_KERN_PROC_SLOP 5

static int dtape_sysctl_prochandle SYSCTL_HANDLER_ARGS {
	int cmd = oidp->oid_arg2;
	int* name = arg1;
	int namelen = arg2;
	struct dtape_kinfo_ctx ctx;
	size_t returnable;
	int error = 0;

	if (namelen != 1 && !(namelen == 0 && cmd == KERN_PROC_ALL)) {
		return EINVAL;
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.cmd = cmd;
	ctx.arg = namelen ? name[0] : 0;
	ctx.is_64_bit = (current_proc()->p_flag & P_LP64) != 0;
	ctx.record_size = ctx.is_64_bit ? sizeof(struct user64_kinfo_proc) : sizeof(struct user32_kinfo_proc);

	dtape_proc_iterate(dtape_kinfo_cb, &ctx);

	if (ctx.error) {
		error = ctx.error;
		goto out;
	}

	if (req->oldptr == USER_ADDR_NULL) {
		// only the size was asked for
		req->oldidx += (ctx.count + DTAPE_KERN_PROC_SLOP) * ctx.record_size;
		goto out;
	}

	returnable = req->oldlen / ctx.record_size;
	if (returnable > ctx.count) {
		returnable = ctx.count;
	}

	error = SYSCTL_OUT(req, ctx.records, returnable * ctx.record_size);
	if (error == 0 && returnable < ctx.count) {
		error = ENOMEM;
	}

out:
	free(ctx.records);
	return error;
};

SYSCTL_PROC(_kern_proc, KERN_PROC_ALL, all, CTLTYPE_NODE | CTLFLAG_RD | CTLFLAG_LOCKED,
    0,
    KERN_PROC_ALL,
    dtape_sysctl_prochandle,
    NULL,
    "");
SYSCTL_PROC(_kern_proc, KERN_PROC_PID, pid, CTLTYPE_NODE | CTLFLAG_RD | CTLFLAG_LOCKED,
    0,
    KERN_PROC_PID,
    dtape_sysctl_prochandle,
    NULL,
    "");
SYSCTL_PROC(_kern_proc, KERN_PROC_PGRP, pgrp, CTLTYPE_NODE | CTLFLAG_RD | CTLFLAG_LOCKED,
    0,
    KERN_PROC_PGRP,
    dtape_sysctl_prochandle,
    NULL,
    "");

//
// initialization and entry point
//

void dtape_sysctl_init(void) {
	// parents are registered before their children
	sysctl_register_oid_early(&sysctl__sysctl);
	sysctl_register_oid_early(&sysctl__kern);
	sysctl_register_oid_early(&sysctl__kern_proc);

	sysctl_register_oid_early(&sysctl__sysctl_debug);
	sysctl_register_oid_early(&sysctl__sysctl_name);
	sysctl_register_oid_early(&sysctl__sysctl_next);
	sysctl_register_oid_early(&sysctl__sysctl_name2oid);
	sysctl_register_oid_early(&sysctl__sysctl_oidfmt);

	sysctl_register_oid_early(&sysctl__kern_proc_all);
	sysctl_register_oid_early(&sysctl__kern_proc_pid);
	sysctl_register_oid_early(&sysctl__kern_proc_pgrp);
};

int dtape_sysctl(uint64_t name, uint32_t namelen, uint64_t oldp, uint64_t oldlenp, uint64_t newp, uint64_t newlen, uint32_t* retval) {
	struct sysctl_args args = {
		.name = name,
		.namelen = namelen,
		.old = oldp,
		.oldlenp = oldlenp,
		.new = newp,
		.newlen = newlen,
	};
	int32_t result = 0;
	int error = sysctl(current_proc(), &args, &result);

	if (retval) {
		*retval = result;
	}
	return error;
};
