#include "lochness_c.h"

#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

_Static_assert(sizeof(struct lc_ctl_info) == 100, "lc_ctl_info shape");
_Static_assert(sizeof(struct lc_sockaddr_ctl) == 32, "lc_sockaddr_ctl shape");

int lc_peer_ctl(int fd, uint32_t *family, uint32_t *sc_id) {
    struct lc_sockaddr_ctl addr;
    memset(&addr, 0, sizeof addr);
    socklen_t len = sizeof addr;
    if (getpeername(fd, (struct sockaddr *)&addr, &len) != 0) {
        return -1;
    }
    *family = addr.sc_family;
    *sc_id = addr.sc_id;
    return 0;
}

int lc_utun_ctl_id(int fd, uint32_t *ctl_id) {
    struct lc_ctl_info info;
    memset(&info, 0, sizeof info);
    strncpy(info.ctl_name, LC_UTUN_CONTROL_NAME, sizeof info.ctl_name - 1);
    if (ioctl(fd, LC_CTLIOCGINFO, &info) != 0) {
        return -1;
    }
    *ctl_id = info.ctl_id;
    return 0;
}
