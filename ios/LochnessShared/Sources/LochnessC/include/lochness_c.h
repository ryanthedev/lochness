/* lochness_c.h: the kernel-control definitions the utun fd scan needs.
 * <sys/kern_control.h> is not in the iOS SDK, so the shapes are copied
 * from it (as wireguard-apple's WireGuardKitC.h does) with an lc_ prefix,
 * so they never clash with Darwin's own types on macOS. */
#ifndef LOCHNESS_C_H
#define LOCHNESS_C_H

#include <stdint.h>

#define LC_CTLIOCGINFO 0xc0644e03UL
#define LC_AF_SYSTEM 32
#define LC_UTUN_CONTROL_NAME "com.apple.net.utun_control"

struct lc_ctl_info {
    uint32_t ctl_id;
    char ctl_name[96];
};

struct lc_sockaddr_ctl {
    unsigned char sc_len;
    unsigned char sc_family;
    uint16_t ss_sysaddr;
    uint32_t sc_id;
    uint32_t sc_unit;
    uint32_t sc_reserved[5];
};

/* Reads fd's peer address as a kernel-control address. Returns 0 and sets
 * *family and *sc_id on success, or -1 (errno set) when getpeername fails. */
int lc_peer_ctl(int fd, uint32_t *family, uint32_t *sc_id);

/* Looks up the utun control's id through fd (ioctl CTLIOCGINFO). Returns 0
 * and sets *ctl_id, or -1 (errno set). */
int lc_utun_ctl_id(int fd, uint32_t *ctl_id);

#endif /* LOCHNESS_C_H */
