/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_RESOURCE_H
#define _LINUX_RESOURCE_H

#include <uapi/linux/resource.h>


struct task_struct;

void getrusage(struct task_struct *p, int who, struct rusage *ru);
int setrlimit_embryo(struct task_struct *tsk, unsigned int resource,
		     struct rlimit *new_rlim);

#endif
