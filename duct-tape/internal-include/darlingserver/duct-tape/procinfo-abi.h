#ifndef _DARLINGSERVER_DUCT_TAPE_PROCINFO_ABI_H_
#define _DARLINGSERVER_DUCT_TAPE_PROCINFO_ABI_H_

// The subset of the proc_info ABI (see <sys/proc_info.h> and libproc) that duct-tape serves.
//
// <sys/proc_info.h> cannot be included here: it pulls in the BSD networking headers, which
// do not combine with the host headers duct-tape is built against. The values and layouts
// below are the public Darwin ones and are verified by the size assertions at the end.

#include <stdint.h>
#include <sys/types.h>

// proc_info() call numbers
#define PROC_INFO_CALL_LISTPIDS 0x1
#define PROC_INFO_CALL_PIDINFO  0x2

// proc_listpids() types
#define PROC_ALL_PIDS  1
#define PROC_PGRP_ONLY 2
#define PROC_TTY_ONLY  3
#define PROC_UID_ONLY  4
#define PROC_RUID_ONLY 5
#define PROC_PPID_ONLY 6

// proc_pidinfo() flavors
#define PROC_PIDTBSDINFO           3
#define PROC_PIDT_SHORTBSDINFO     13
#define PROC_PIDUNIQIDENTIFIERINFO 17

#define PROC_FLAG_LP64 0x10

#define DTAPE_PROC_MAXCOMLEN 16

struct proc_bsdinfo {
	uint32_t pbi_flags;
	uint32_t pbi_status;
	uint32_t pbi_xstatus;
	uint32_t pbi_pid;
	uint32_t pbi_ppid;
	uint32_t pbi_uid;
	uint32_t pbi_gid;
	uint32_t pbi_ruid;
	uint32_t pbi_rgid;
	uint32_t pbi_svuid;
	uint32_t pbi_svgid;
	uint32_t rfu_1;
	char pbi_comm[DTAPE_PROC_MAXCOMLEN];
	char pbi_name[2 * DTAPE_PROC_MAXCOMLEN];
	uint32_t pbi_nfiles;
	uint32_t pbi_pgid;
	uint32_t pbi_pjobc;
	uint32_t e_tdev;
	uint32_t e_tpgid;
	int32_t pbi_nice;
	uint64_t pbi_start_tvsec;
	uint64_t pbi_start_tvusec;
};

struct proc_bsdshortinfo {
	uint32_t pbsi_pid;
	uint32_t pbsi_ppid;
	uint32_t pbsi_pgid;
	uint32_t pbsi_status;
	char pbsi_comm[DTAPE_PROC_MAXCOMLEN];
	uint32_t pbsi_flags;
	uint32_t pbsi_uid;
	uint32_t pbsi_gid;
	uint32_t pbsi_ruid;
	uint32_t pbsi_rgid;
	uint32_t pbsi_svuid;
	uint32_t pbsi_svgid;
	uint32_t pbsi_rfu;
};

struct proc_uniqidentifierinfo {
	uint8_t p_uuid[16];
	uint64_t p_uniqueid;
	uint64_t p_puniqueid;
	int32_t p_idversion;
	uint32_t p_reserve2;
	uint64_t p_reserve3;
	uint64_t p_reserve4;
};

_Static_assert(sizeof(struct proc_bsdinfo) == 136, "proc_bsdinfo ABI size");
_Static_assert(sizeof(struct proc_bsdshortinfo) == 64, "proc_bsdshortinfo ABI size");
_Static_assert(sizeof(struct proc_uniqidentifierinfo) == 56, "proc_uniqidentifierinfo ABI size");

#endif // _DARLINGSERVER_DUCT_TAPE_PROCINFO_ABI_H_
