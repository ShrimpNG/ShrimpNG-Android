#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include <hev-task.h>
#include <hev-task-system.h>
#include <lwip/init.h>

#include "hev-config.h"
#include "hev-socks5-tunnel.h"

struct Watch
{
    const char *name;
    HevTask *task;
    HevTaskEntry entry;
    void *data;
    int fd;
    int registered;
    int finished;
};

static struct Watch tun = { .name = "TUN reader" };
static struct Watch stop = { .name = "stop event" };
static int tun_fd = -1;

int __real_hev_task_add_fd (HevTask *, int, unsigned int);
int __real_hev_task_del_fd (HevTask *, int);
void __real_hev_task_run (HevTask *, HevTaskEntry, void *);

static void
require (int condition, const char *message)
{
    if (!condition) {
        fprintf (stderr, "%s\n", message);
        exit (EXIT_FAILURE);
    }
}

int
__wrap_hev_task_add_fd (HevTask *task, int fd, unsigned int events)
{
    int result = __real_hev_task_add_fd (task, fd, events);
    struct Watch *watch = fd == tun_fd ? &tun : &stop;

    if (result == 0 && tun_fd >= 0) {
        require (!watch->registered, "descriptor registered twice");
        watch->task = task;
        watch->fd = fd;
        watch->registered = 1;
    }
    return result;
}

int
__wrap_hev_task_del_fd (HevTask *task, int fd)
{
    int result = __real_hev_task_del_fd (task, fd);
    struct Watch *watch = fd == tun_fd ? &tun : &stop;

    if (task == watch->task && fd == watch->fd) {
        require (result == 0, "descriptor deregistration failed or ran twice");
        watch->registered = 0;
    }
    return result;
}

static void
check_task_return (void *data)
{
    struct Watch *watch = data;

    watch->entry (watch->data);
    if (watch->registered) {
        fprintf (stderr, "%s returned with its descriptor still registered\n",
                 watch->name);
        exit (EXIT_FAILURE);
    }
    watch->finished = 1;
}

void
__wrap_hev_task_run (HevTask *task, HevTaskEntry entry, void *data)
{
    struct Watch *watch = task == tun.task ? &tun : task == stop.task ? &stop : NULL;

    if (watch) {
        watch->entry = entry;
        watch->data = data;
        __real_hev_task_run (task, check_task_return, watch);
    } else {
        __real_hev_task_run (task, entry, data);
    }
}

int
main (void)
{
    static const unsigned char config[] = "socks5:\n  address: 127.0.0.1\n  port: 10808\n";
    int pair[2];

    require (socketpair (AF_UNIX, SOCK_DGRAM, 0, pair) == 0, "socketpair failed");
    require (hev_config_init_from_str (config, sizeof (config) - 1) == 0, "config failed");
    require (hev_task_system_init () == 0, "task system failed");
    lwip_init ();

    tun_fd = pair[0];
    require (hev_socks5_tunnel_init (tun_fd) == 0, "tunnel init failed");
    require (tun.registered && stop.registered, "descriptors are not ready before run");
    // Queue an ordinary stop once initialization is complete. There is no packet traffic.
    hev_socks5_tunnel_stop ();
    require (hev_socks5_tunnel_run () == 0, "run failed");
    require (tun.finished && stop.finished, "did not check both task returns");
    hev_socks5_tunnel_fini ();
    hev_task_system_fini ();
    hev_config_fini ();
    require (fcntl (tun_fd, F_GETFD) != -1, "tunnel closed the borrowed descriptor");
    close (pair[0]);
    close (pair[1]);
    puts ("Both tasks unregistered their descriptors before returning; the borrowed FD stayed open.");
    return 0;
}
