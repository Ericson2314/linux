/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PERSONALITY_H
#define _LINUX_PERSONALITY_H

#include <uapi/linux/personality.h>

/*
 * Return the base personality without flags.
 */
#define personality(pers)	(pers & PER_MASK)

/*
 * Change personality of the currently running process.
 */
#define set_personality(pers)	(current->personality = (pers))

/* @pers with the execution domain set to Linux, its flags kept. */
static inline unsigned int per_linux(unsigned int pers)
{
	return PER_LINUX | (pers & ~PER_MASK);
}

/* As per_linux(), but PER_LINUX32 is kept too, as set by setarch(8). */
static inline unsigned int per_linux_or_linux32(unsigned int pers)
{
	return personality(pers) == PER_LINUX32 ? pers : per_linux(pers);
}

#endif /* _LINUX_PERSONALITY_H */
