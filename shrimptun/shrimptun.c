/*
 * shrimptun: the root-mode tun for the ryNet core (ShrimpNG).
 *
 * Run as root. Creates the tun interface <ifname> and hands its file descriptor to the app over
 * the abstract unix socket <socket> (SCM_RIGHTS), then exits. The app is not allowed to open
 * /dev/tun itself; it can only read, write and query a tun it was given, the way a VpnService
 * gets one. The interface is not persistent: it goes away when the app closes the last copy.
 *
 * Usage: libshrimptun.so <ifname> <socket>
 * Exit codes: 0 handed over, 1 failed (reason on stderr), 2 bad arguments.
 *
 * Built by compile-shrimptun.sh into V2rayNG/app/libs/<abi>/libshrimptun.so (an executable with a
 * library's name, so that it is installed with the app's native libraries, like libhevsockstun.so).
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static int open_tun(const char *name) {
    int fd = open("/dev/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror("shrimptun: open tun");
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("shrimptun: TUNSETIFF");
        close(fd);
        return -1;
    }
    return fd;
}

static int send_fd(const char *socket_name, int fd) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        perror("shrimptun: socket");
        return -1;
    }
    struct timeval tv = {5, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    size_t n = strlen(socket_name);
    if (n == 0 || n + 1 > sizeof addr.sun_path) {
        fprintf(stderr, "shrimptun: bad socket name\n");
        close(s);
        return -1;
    }
    /* Abstract namespace: a leading NUL, no terminating one (what android.net.LocalServerSocket binds). */
    memcpy(addr.sun_path + 1, socket_name, n);
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
    if (connect(s, (struct sockaddr *)&addr, len) < 0) {
        perror("shrimptun: connect");
        close(s);
        return -1;
    }

    char byte = 'T';
    struct iovec iov = {&byte, 1};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } control;
    memset(&control, 0, sizeof control);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.buf;
    msg.msg_controllen = sizeof control.buf;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (!c) {
        fprintf(stderr, "shrimptun: CMSG_FIRSTHDR failed\n");
        close(s);
        return -1;
    }
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    if (sendmsg(s, &msg, 0) != 1) {
        perror("shrimptun: sendmsg");
        close(s);
        return -1;
    }
    /* Wait for the app's answer: it has its copy then, and closing ours cannot take the interface down. */
    char ack = 0;
    ssize_t r = read(s, &ack, 1);
    close(s);
    if (r != 1 || ack != 'K') {
        fprintf(stderr, "shrimptun: no answer from the app\n");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <ifname> <socket>\n", argv[0]);
        return 2;
    }
    if (strlen(argv[1]) == 0 || strlen(argv[1]) >= IFNAMSIZ) {
        fprintf(stderr, "shrimptun: bad interface name\n");
        return 2;
    }
    int fd = open_tun(argv[1]);
    if (fd < 0) return 1;
    int r = send_fd(argv[2], fd);
    close(fd);
    return r == 0 ? 0 : 1;
}
