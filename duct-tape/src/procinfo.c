#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape/task.h>

#include <sys/proc_internal.h>
#include <libkern/copyio.h>
#include <darlingserver/duct-tape/procinfo-abi.h>
#include <sys/errno.h>

#include <stdlib.h>
#include <string.h>

// the process-information syscall (proc_info), served from the proc table kept in task.c.
// the semantics follow the documented contract of <sys/proc_info.h> and libproc.


//
// proc_listpids
//

struct dtape_listpids_ctx {
	uint32_t type;
	uint32_t typeinfo;
	int* pids;
	uint32_t count;
	uint32_t capacity;
};

static bool dtape_listpids_cb(struct proc* proc, void* context) {
	struct dtape_listpids_ctx* ctx = context;

	// the proc of the server's own kernel task is not a process of the guest
	if (proc->p_pid == 0) {
		return true;
	}

	switch (ctx->type) {
		case PROC_ALL_PIDS:
			break;
		case PROC_PGRP_ONLY:
			if (proc->p_pgrpid != (pid_t)ctx->typeinfo) {
				return true;
			}
			break;
		case PROC_PPID_ONLY:
			if (proc->p_ppid != (pid_t)ctx->typeinfo) {
				return true;
			}
			break;
		default:
			return true;
	}

	if (ctx->count >= ctx->capacity) {
		return false;
	}

	ctx->pids[ctx->count++] = proc->p_pid;
	return true;
};

static bool dtape_count_procs_cb(struct proc* proc, void* context) {
	++*(uint32_t*)context;
	return true;
};

static int dtape_proc_listpids(uint32_t type, uint32_t typeinfo, uint64_t buffer, int32_t buffersize, uint32_t* retval) {
	struct dtape_listpids_ctx ctx;
	uint32_t nprocs = 0;
	int error = 0;

	switch (type) {
		case PROC_ALL_PIDS:
		case PROC_PGRP_ONLY:
		case PROC_PPID_ONLY:
			break;
		default:
			// e.g. PROC_TTY_ONLY, PROC_UID_ONLY, PROC_RUID_ONLY: no controlling terminals or credentials are tracked here
			return ENOTSUP;
	}

	if (buffer == 0) {
		// like XNU, report a little more than the current number of processes to allow for growth
		dtape_proc_iterate(dtape_count_procs_cb, &nprocs);
		*retval = (nprocs + 20) * sizeof(int);
		return 0;
	}

	if (buffersize < (int32_t)sizeof(int)) {
		return ENOMEM;
	}

	ctx.type = type;
	ctx.typeinfo = typeinfo;
	ctx.count = 0;
	ctx.capacity = (uint32_t)buffersize / sizeof(int);

	// as in XNU, never report more than the current number of processes plus some slack for new ones
	dtape_proc_iterate(dtape_count_procs_cb, &nprocs);
	if (ctx.capacity > nprocs + 20) {
		ctx.capacity = nprocs + 20;
	}
	ctx.pids = malloc(ctx.capacity * sizeof(int));
	if (!ctx.pids) {
		return ENOMEM;
	}
	memset(ctx.pids, 0, ctx.capacity * sizeof(int));

	// iteration stops early once the caller's buffer is full, so
	// the array never grows beyond the space the caller provided
	dtape_proc_iterate(dtape_listpids_cb, &ctx);

	if (copyout(ctx.pids, buffer, ctx.count * sizeof(int)) != 0) {
		error = EFAULT;
	} else {
		*retval = ctx.count * sizeof(int);
	}

	free(ctx.pids);
	return error;
};

//
// proc_pidinfo
//

struct dtape_pidinfo_ctx {
	pid_t pid;
	bool found;
	pid_t ppid;
	pid_t pgid;
	char comm[MAXCOMLEN + 1];
	char name[(2 * MAXCOMLEN) + 1];
	struct timeval start;
	unsigned int flag;
	char nice;
	uint64_t uniqueid;
	uint64_t puniqueid;
	int idversion;
	uint32_t uid;
	uint32_t gid;
};

static bool dtape_pidinfo_cb(struct proc* proc, void* context) {
	struct dtape_pidinfo_ctx* ctx = context;

	if (proc->p_pid != ctx->pid) {
		return true;
	}

	ctx->found = true;
	ctx->ppid = proc->p_ppid;
	ctx->pgid = proc->p_pgrpid;
	memcpy(ctx->comm, proc->p_comm, sizeof(ctx->comm));
	memcpy(ctx->name, proc->p_name, sizeof(ctx->name));
	ctx->start = proc->p_start;
	ctx->flag = proc->p_flag;
	ctx->nice = proc->p_nice;
	ctx->uniqueid = proc->p_uniqueid;
	ctx->puniqueid = proc->p_puniqueid;
	ctx->idversion = proc->p_idversion;

	// darlingserver keeps the credentials in the task's audit token (see dtape_task_uidgid)
	dtape_task_t* task = dtape_task_for_proc(proc);
	ctx->uid = task->xnu_task.audit_token.val[1];
	ctx->gid = task->xnu_task.audit_token.val[2];
	return false;
};

static uint32_t dtape_pbi_flags(const struct dtape_pidinfo_ctx* ctx) {
	uint32_t flags = 0;
	if (ctx->flag & P_LP64) {
		flags |= PROC_FLAG_LP64;
	}
	return flags;
};

static int dtape_proc_pidinfo(pid_t pid, uint32_t flavor, uint64_t buffer, int32_t buffersize, uint32_t* retval) {
	size_t size;
	struct dtape_pidinfo_ctx ctx;

	union {
		struct proc_bsdinfo bsdinfo;
		struct proc_bsdshortinfo shortinfo;
		struct proc_uniqidentifierinfo uniqidinfo;
	} out;

	switch (flavor) {
		case PROC_PIDTBSDINFO:
			size = sizeof(struct proc_bsdinfo);
			break;
		case PROC_PIDT_SHORTBSDINFO:
			size = sizeof(struct proc_bsdshortinfo);
			break;
		case PROC_PIDUNIQIDENTIFIERINFO:
			size = sizeof(struct proc_uniqidentifierinfo);
			break;
		default:
			return ENOTSUP;
	}

	if (buffer == 0 || buffersize < 0 || (size_t)buffersize < size) {
		return ENOMEM;
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.pid = pid;
	dtape_proc_iterate(dtape_pidinfo_cb, &ctx);
	if (!ctx.found) {
		return ESRCH;
	}

	memset(&out, 0, sizeof(out));

	switch (flavor) {
		case PROC_PIDTBSDINFO:
			out.bsdinfo.pbi_flags = dtape_pbi_flags(&ctx);
			out.bsdinfo.pbi_status = SRUN;
			out.bsdinfo.pbi_pid = pid;
			out.bsdinfo.pbi_ppid = ctx.ppid;
			out.bsdinfo.pbi_pgid = ctx.pgid;
			out.bsdinfo.pbi_uid = out.bsdinfo.pbi_ruid = out.bsdinfo.pbi_svuid = ctx.uid;
			out.bsdinfo.pbi_gid = out.bsdinfo.pbi_rgid = out.bsdinfo.pbi_svgid = ctx.gid;
			out.bsdinfo.pbi_nice = ctx.nice;
			out.bsdinfo.pbi_start_tvsec = ctx.start.tv_sec;
			out.bsdinfo.pbi_start_tvusec = ctx.start.tv_usec;
			memcpy(out.bsdinfo.pbi_comm, ctx.comm, MAXCOMLEN);
			out.bsdinfo.pbi_comm[MAXCOMLEN - 1] = '\0';
			memcpy(out.bsdinfo.pbi_name, ctx.name, 2 * MAXCOMLEN);
			out.bsdinfo.pbi_name[(2 * MAXCOMLEN) - 1] = '\0';
			break;
		case PROC_PIDT_SHORTBSDINFO:
			out.shortinfo.pbsi_pid = pid;
			out.shortinfo.pbsi_ppid = ctx.ppid;
			out.shortinfo.pbsi_pgid = ctx.pgid;
			out.shortinfo.pbsi_uid = out.shortinfo.pbsi_ruid = out.shortinfo.pbsi_svuid = ctx.uid;
			out.shortinfo.pbsi_gid = out.shortinfo.pbsi_rgid = out.shortinfo.pbsi_svgid = ctx.gid;
			out.shortinfo.pbsi_status = SRUN;
			memcpy(out.shortinfo.pbsi_comm, ctx.comm, MAXCOMLEN);
			out.shortinfo.pbsi_comm[MAXCOMLEN - 1] = '\0';
			out.shortinfo.pbsi_flags = dtape_pbi_flags(&ctx);
			break;
		case PROC_PIDUNIQIDENTIFIERINFO:
			out.uniqidinfo.p_uniqueid = ctx.uniqueid;
			out.uniqidinfo.p_puniqueid = ctx.puniqueid;
			out.uniqidinfo.p_idversion = ctx.idversion;
			break;
	}

	if (copyout(&out, buffer, size) != 0) {
		return EFAULT;
	}

	*retval = size;
	return 0;
};

int dtape_proc_info(int32_t callnum, int32_t pid, uint32_t flavor, uint64_t arg, uint64_t buffer, int32_t buffersize, uint32_t* retval) {
	uint32_t scratch = 0;

	if (!retval) {
		retval = &scratch;
	}

	switch (callnum) {
		case PROC_INFO_CALL_LISTPIDS:
			// as in the syscall, `pid` carries the list type and `flavor` carries the type-specific argument
			return dtape_proc_listpids((uint32_t)pid, flavor, buffer, buffersize, retval);
		case PROC_INFO_CALL_PIDINFO:
			return dtape_proc_pidinfo(pid, flavor, buffer, buffersize, retval);
		default:
			return ENOTSUP;
	}
};
