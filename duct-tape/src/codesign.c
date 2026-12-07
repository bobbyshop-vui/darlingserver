#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape/task.h>

#include <sys/proc_internal.h>
#include <libkern/copyio.h>
#include <kern/cs_blobs.h>
#include <sys/errno.h>

#include <stdlib.h>
#include <string.h>

// the code-signing status syscall (csops), backed by the code-signing flags kept in each process's p_csflags.
// the flag operations follow csops_internal() in XNU. signatures are never validated here, so the operations
// that need a signature blob are not served.

extern struct proc* current_proc(void);

// csops operations (see <sys/codesign.h>)
#define DTAPE_CS_OPS_STATUS 0
#define DTAPE_CS_OPS_MARKINVALID 1
#define DTAPE_CS_OPS_MARKHARD 2
#define DTAPE_CS_OPS_MARKKILL 3
#define DTAPE_CS_OPS_PIDOFFSET 6
#define DTAPE_CS_OPS_MARKRESTRICT 8
#define DTAPE_CS_OPS_SET_STATUS 9
#define DTAPE_CS_OPS_CLEARINSTALLER 12

struct dtape_csops_ctx {
	pid_t pid;
	int ops;
	uint32_t new_flags;
	bool found;
	int error;
	uint32_t status;
};

static bool dtape_csops_cb(struct proc* proc, void* context) {
	struct dtape_csops_ctx* ctx = context;
	uint32_t* flags = &proc->p_csflags;

	if (proc->p_pid != ctx->pid) {
		return true;
	}

	ctx->found = true;

	switch (ctx->ops) {
		case DTAPE_CS_OPS_STATUS:
			ctx->status = __atomic_load_n(flags, __ATOMIC_RELAXED);
			break;

		case DTAPE_CS_OPS_MARKINVALID:
			// like XNU, only a currently valid process can become invalid. a CS_KILL process is
			// flagged as killed, but not actually signaled: darlingserver does not enforce code signing.
			if (__atomic_load_n(flags, __ATOMIC_RELAXED) & CS_VALID) {
				uint32_t old = __atomic_fetch_and(flags, ~(uint32_t)CS_VALID, __ATOMIC_RELAXED);
				if (old & CS_KILL) {
					__atomic_fetch_or(flags, CS_KILLED, __ATOMIC_RELAXED);
				}
			}
			break;

		case DTAPE_CS_OPS_MARKHARD:
			if ((__atomic_fetch_or(flags, CS_HARD, __ATOMIC_RELAXED) & CS_VALID) == 0) {
				ctx->error = EINVAL;
			}
			break;

		case DTAPE_CS_OPS_MARKKILL:
			__atomic_fetch_or(flags, CS_KILL, __ATOMIC_RELAXED);
			break;

		case DTAPE_CS_OPS_MARKRESTRICT:
			__atomic_fetch_or(flags, CS_RESTRICT, __ATOMIC_RELAXED);
			break;

		case DTAPE_CS_OPS_SET_STATUS:
			if (__atomic_load_n(flags, __ATOMIC_RELAXED) & CS_VALID) {
				__atomic_fetch_or(flags, ctx->new_flags, __ATOMIC_RELAXED);
			} else {
				ctx->error = EINVAL;
			}
			break;

		case DTAPE_CS_OPS_CLEARINSTALLER:
			__atomic_fetch_and(flags, ~(uint32_t)(CS_INSTALLER | CS_DATAVAULT_CONTROLLER | CS_EXEC_INHERIT_SIP), __ATOMIC_RELAXED);
			break;
	}

	return false;
};

int dtape_csops(int32_t pid, uint32_t ops, uint64_t useraddr, uint64_t usersize, uint32_t* retval) {
	struct dtape_csops_ctx ctx;

	// csops returns 0 on success; never leave the thread's previous BSD return value in place
	*retval = 0;

	if (pid == 0) {
		pid = current_proc()->p_pid;
	}

	switch (ops) {
		case DTAPE_CS_OPS_STATUS:
		case DTAPE_CS_OPS_MARKINVALID:
		case DTAPE_CS_OPS_MARKHARD:
		case DTAPE_CS_OPS_MARKKILL:
		case DTAPE_CS_OPS_PIDOFFSET:
		case DTAPE_CS_OPS_MARKRESTRICT:
		case DTAPE_CS_OPS_SET_STATUS:
		case DTAPE_CS_OPS_CLEARINSTALLER:
			break;
		default:
			// blob, entitlement, identity, team ID and cdhash queries need a validated signature,
			// and the remaining operations are not applicable; let the caller keep its own answer
			return ENOTSUP;
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.pid = pid;
	ctx.ops = ops;

	if (ops == DTAPE_CS_OPS_SET_STATUS) {
		uint32_t requested;

		if (usersize < sizeof(requested)) {
			return ERANGE;
		}
		if (copyin(useraddr, &requested, sizeof(requested)) != 0) {
			return EFAULT;
		}

		// only a subset of the code-signing flags may be set this way
		ctx.new_flags = requested & (CS_HARD | CS_EXEC_SET_HARD | CS_KILL | CS_EXEC_SET_KILL | CS_RESTRICT | CS_REQUIRE_LV | CS_ENFORCEMENT | CS_EXEC_SET_ENFORCEMENT);
	}

	dtape_proc_iterate(dtape_csops_cb, &ctx);
	if (!ctx.found) {
		return ESRCH;
	}
	if (ctx.error != 0) {
		return ctx.error;
	}

	if (ops == DTAPE_CS_OPS_STATUS) {
		if (useraddr != 0 && copyout(&ctx.status, useraddr, sizeof(ctx.status)) != 0) {
			return EFAULT;
		}
	} else if (ops == DTAPE_CS_OPS_PIDOFFSET) {
		// no Mach-O slice offset is tracked: the executable's text starts at the beginning of the file
		off_t offset = 0;
		if (copyout(&offset, useraddr, sizeof(offset)) != 0) {
			return EFAULT;
		}
	}

	return 0;
};
