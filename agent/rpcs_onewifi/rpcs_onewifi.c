/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief onewifi-ts agent RPC library
 *
 * The RPCs of tarpc_onewifi.x.m4. They run in the RPC server of a Test
 * Agent, as root:
 *
 * - onewifi_radio_new / onewifi_radio_del make and remove a
 *   mac80211_hwsim radio over the generic netlink family of the driver,
 *   so each test gets radios of its own and leaves none behind;
 * - onewifi_radio_give moves the wiphy of a radio into the network
 *   namespace of a container (nl80211) and names its interface there
 *   (rtnetlink): the DUT and the station each own one radio, and the
 *   medium of mac80211_hwsim joins them;
 * - onewifi_wpa_request speaks the control interface protocol of
 *   wpa_supplicant over its datagram socket, the native interface of the
 *   station (decision D-7);
 * - onewifi_proc_owners reads the UIDs of every process from /proc, for
 *   the host-baseline group.
 *
 * Netlink is spoken directly: the messages are few and fixed, and the
 * agent needs no libnl.
 */
#define TE_LGR_USER "RPC ONEWIFI"

#include "te_config.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <grp.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>

/* from <linux/if.h>, which clashes with <net/if.h> */
#ifndef IF_LINK_MODE_DEFAULT
#define IF_LINK_MODE_DEFAULT 0
#endif
#include <linux/nl80211.h>

#include "te_defs.h"
#include "te_errno.h"
#include "rpc_server.h"
#include "agentlib.h"

/*
 * mac80211_hwsim is not a uapi header: the numbers below are those of
 * drivers/net/wireless/virtual/mac80211_hwsim.h, stable since Linux 4.1.
 */
#define HWSIM_FAMILY            "MAC80211_HWSIM"
#define HWSIM_CMD_NEW_RADIO     4
#define HWSIM_CMD_DEL_RADIO     5
#define HWSIM_ATTR_RADIO_NAME   17
#define HWSIM_GENL_VERSION      2

/* One netlink request: header, family header and attributes. */
#define NL_BUF                  4096
/* wpa_supplicant answers BSS and SCAN_RESULTS in one datagram. */
#define WPA_REPLY_MAX           16384

typedef struct nl_req {
    union {
        struct nlmsghdr hdr;
        char            buf[NL_BUF];
    } u;
} nl_req;

static void
nl_init(nl_req *r, uint16_t type, uint16_t flags)
{
    memset(r, 0, sizeof(*r));
    r->u.hdr.nlmsg_len = NLMSG_LENGTH(0);
    r->u.hdr.nlmsg_type = type;
    r->u.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
}

static void *
nl_put(nl_req *r, const void *data, size_t len)
{
    char *p = r->u.buf + NLMSG_ALIGN(r->u.hdr.nlmsg_len);

    if (NLMSG_ALIGN(r->u.hdr.nlmsg_len) + NLMSG_ALIGN(len) > NL_BUF)
        return NULL;
    if (data != NULL)
        memcpy(p, data, len);
    else
        memset(p, 0, len);
    r->u.hdr.nlmsg_len = NLMSG_ALIGN(r->u.hdr.nlmsg_len) + len;
    return p;
}

static struct nlattr *
nl_attr(nl_req *r, uint16_t type, const void *data, size_t len)
{
    struct nlattr  a = { .nla_len = NLA_HDRLEN + len, .nla_type = type };
    struct nlattr *pa = nl_put(r, &a, NLA_HDRLEN);

    if (pa != NULL && len > 0 && nl_put(r, data, len) == NULL)
        return NULL;
    return pa;
}

static void
nl_attr_end(nl_req *r, struct nlattr *nest)
{
    nest->nla_len = (char *)r->u.buf + r->u.hdr.nlmsg_len - (char *)nest;
}

static int
nl_open(int proto)
{
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    struct timeval     tv = { .tv_sec = 5 };
    int                s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, proto);

    if (s < 0)
        return -1;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0)
    {
        int err = errno;

        close(s);
        errno = err;
        return -1;
    }
    return s;
}

/*
 * Send a request and read up to its acknowledgement. Return the error of
 * the acknowledgement: 0, a negative errno, or the positive value
 * HWSIM_CMD_NEW_RADIO answers with (the radio id). on_msg, if not NULL,
 * sees every other message of the answer.
 */
static int
nl_talk(int s, nl_req *r, void (*on_msg)(struct nlmsghdr *, void *),
        void *opaque)
{
    static uint32_t seq;
    char            buf[8192];

    r->u.hdr.nlmsg_seq = ++seq;
    if (send(s, r->u.buf, r->u.hdr.nlmsg_len, 0) < 0)
        return -errno;
    for (;;)
    {
        ssize_t          n = recv(s, buf, sizeof(buf), 0);
        struct nlmsghdr *h;

        if (n < 0)
            return -errno;
        for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)n);
             h = NLMSG_NEXT(h, n))
        {
            if (h->nlmsg_seq != r->u.hdr.nlmsg_seq)
                continue;
            if (h->nlmsg_type == NLMSG_ERROR)
                return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
            if (h->nlmsg_type == NLMSG_DONE)
                return 0;
            if (on_msg != NULL)
                on_msg(h, opaque);
        }
    }
}

static void
family_id_msg(struct nlmsghdr *h, void *opaque)
{
    struct nlattr *a = (struct nlattr *)((char *)NLMSG_DATA(h) + GENL_HDRLEN);
    int            left = h->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);

    while (left >= NLA_HDRLEN && a->nla_len >= NLA_HDRLEN &&
           a->nla_len <= left)
    {
        if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID)
            *(uint16_t *)opaque = *(uint16_t *)((char *)a + NLA_HDRLEN);
        left -= NLA_ALIGN(a->nla_len);
        a = (struct nlattr *)((char *)a + NLA_ALIGN(a->nla_len));
    }
}

/* Resolve a generic netlink family: its id, or a negative errno. */
static int
genl_family(int s, const char *name)
{
    struct genlmsghdr g = { .cmd = CTRL_CMD_GETFAMILY, .version = 1 };
    nl_req            r;
    uint16_t          id = 0;
    int               rc;

    nl_init(&r, GENL_ID_CTRL, 0);
    nl_put(&r, &g, sizeof(g));
    nl_attr(&r, CTRL_ATTR_FAMILY_NAME, name, strlen(name) + 1);
    rc = nl_talk(s, &r, family_id_msg, &id);
    if (rc < 0)
        return rc;
    return id == 0 ? -ENOENT : id;
}

static int
hwsim_cmd(uint8_t cmd, const char *name)
{
    struct genlmsghdr g = { .cmd = cmd, .version = HWSIM_GENL_VERSION };
    nl_req            r;
    int               s = nl_open(NETLINK_GENERIC);
    int               fam;
    int               rc;

    if (s < 0)
        return -errno;
    fam = genl_family(s, HWSIM_FAMILY);
    if (fam < 0)
    {
        close(s);
        return fam;
    }
    nl_init(&r, fam, 0);
    nl_put(&r, &g, sizeof(g));
    nl_attr(&r, HWSIM_ATTR_RADIO_NAME, name, strlen(name));
    rc = nl_talk(s, &r, NULL, NULL);
    close(s);
    return rc;
}

/* The permanent address of a wiphy, from sysfs. */
static te_errno
phy_mac(const char *phy, tarpc_onewifi_radio_new_out *out)
{
    unsigned int m[6];
    char         path[160];
    FILE        *f;
    int          n;
    int          i;

    snprintf(path, sizeof(path), "/sys/class/ieee80211/%s/macaddress", phy);
    f = fopen(path, "r");
    if (f == NULL)
        return TE_OS_RC(TE_RPC, errno);
    n = fscanf(f, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4],
               &m[5]);
    fclose(f);
    if (n != 6)
        return TE_RC(TE_RPC, TE_EIO);
    out->mac.mac_val = malloc(6);
    if (out->mac.mac_val == NULL)
        return TE_RC(TE_RPC, TE_ENOMEM);
    for (i = 0; i < 6; i++)
        out->mac.mac_val[i] = m[i];
    out->mac.mac_len = 6;
    return 0;
}

/*
 * Delete a radio by name. A radio in another network namespace cannot be
 * deleted from here (ENODEV); after its container is removed the kernel
 * moves it back to this namespace from a work queue, so wait for that.
 * A radio that is gone from sysfs is not there to delete.
 */
static int
radio_del(const char *name)
{
    char path[128];
    int  rc;
    int  i;

    snprintf(path, sizeof(path), "/sys/class/ieee80211/%s", name);
    for (i = 0; i < 50; i++)
    {
        rc = hwsim_cmd(HWSIM_CMD_DEL_RADIO, name);
        if (rc != -ENODEV)
            return rc < 0 ? rc : 0;
        if (access(path, F_OK) != 0)
            return 0;
        usleep(100000);
    }
    return -EBUSY;
}

static int phy_lookup(const char *phy, uint32_t *index, char *ifname,
                      size_t size);

static te_errno
onewifi_radio_new(const char *name, tarpc_onewifi_radio_new_out *out)
{
    char     ifname[IFNAMSIZ];
    uint32_t wiphy;
    int      rc;

    if (name[0] == '\0' || strlen(name) >= 64 || strchr(name, '/') != NULL)
        return TE_RC(TE_RPC, TE_EINVAL);
    /* a radio of that name left by an aborted test. ENOENT is the answer
     * of the family lookup: the driver is not loaded. */
    rc = radio_del(name);
    if (rc == -ENOENT)
        return TE_RC(TE_RPC, TE_ENOENT);
    if (rc < 0)
        return TE_OS_RC(TE_RPC, -rc);
    rc = hwsim_cmd(HWSIM_CMD_NEW_RADIO, name);
    if (rc < 0)
        return TE_OS_RC(TE_RPC, -rc);
    out->radio_id = rc;
    rc = phy_lookup(name, &wiphy, ifname, sizeof(ifname));
    if (rc < 0)
        return TE_OS_RC(TE_RPC, -rc);
    out->wiphy = wiphy;
    return phy_mac(name, out);
}

TARPC_FUNC_STATIC(onewifi_radio_new, {},
{
    MAKE_CALL(out->retval = func(in->name, out));
    out->common.errno_changed = false;
})

static te_errno
onewifi_radio_del(const char *name)
{
    int rc = radio_del(name);

    return rc < 0 ? TE_OS_RC(TE_RPC, -rc) : 0;
}

TARPC_FUNC_STATIC(onewifi_radio_del, {},
{
    MAKE_CALL(out->retval = func(in->name));
    out->common.errno_changed = false;
})

/* The wiphy index and the one interface of a phy, from sysfs. */
static int
phy_lookup(const char *phy, uint32_t *index, char *ifname, size_t size)
{
    char           path[256];
    struct dirent *de;
    DIR           *d;
    FILE          *f;
    int            n = 0;

    snprintf(path, sizeof(path), "/sys/class/ieee80211/%s/index", phy);
    f = fopen(path, "r");
    if (f == NULL)
        return -errno;
    if (fscanf(f, "%u", index) != 1)
        n = -EIO;
    fclose(f);
    if (n < 0)
        return n;

    snprintf(path, sizeof(path), "/sys/class/ieee80211/%s/device/net", phy);
    d = opendir(path);
    if (d == NULL)
        return -errno;
    while ((de = readdir(d)) != NULL)
    {
        if (de->d_name[0] == '.')
            continue;
        snprintf(ifname, size, "%s", de->d_name);
        n++;
    }
    closedir(d);
    /* a new hwsim radio has exactly one interface */
    return n == 1 ? 0 : -EMLINK;
}

static int
link_set(int s, int ifindex, const char *name, bool up)
{
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC, .ifi_index = ifindex };
    nl_req           r;

    if (up)
    {
        ifi.ifi_flags = IFF_UP;
        ifi.ifi_change = IFF_UP;
    }
    nl_init(&r, RTM_NEWLINK, 0);
    nl_put(&r, &ifi, sizeof(ifi));
    if (name != NULL)
        nl_attr(&r, IFLA_IFNAME, name, strlen(name) + 1);
    return nl_talk(s, &r, NULL, NULL);
}

/*
 * The default link mode for an interface. A supplicant sets the dormant
 * mode, and the mode stays when the interface changes namespace: the
 * host network manager starts its supplicant on every new radio before
 * the suite moves it (decision D-14). An access point in the dormant
 * mode never gets the operational state up, and a bridge keeps its port
 * disabled: the EAPOL frames of the access point do not leave the bridge.
 */
static int
link_mode_default(int s, int ifindex)
{
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC, .ifi_index = ifindex };
    uint8_t          mode = IF_LINK_MODE_DEFAULT;
    nl_req           r;

    nl_init(&r, RTM_NEWLINK, 0);
    nl_put(&r, &ifi, sizeof(ifi));
    nl_attr(&r, IFLA_LINKMODE, &mode, sizeof(mode));
    return nl_talk(s, &r, NULL, NULL);
}

static int
bridge_add(int s, const char *name)
{
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC };
    struct nlattr   *info;
    nl_req           r;
    int              rc;

    nl_init(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL);
    nl_put(&r, &ifi, sizeof(ifi));
    nl_attr(&r, IFLA_IFNAME, name, strlen(name) + 1);
    info = nl_attr(&r, IFLA_LINKINFO, NULL, 0);
    nl_attr(&r, IFLA_INFO_KIND, "bridge", strlen("bridge"));
    nl_attr_end(&r, info);
    rc = nl_talk(s, &r, NULL, NULL);
    if (rc < 0)
        return rc;
    return link_set(s, if_nametoindex(name), NULL, true);
}

/*
 * The part that runs in the namespace of the container: in a child
 * process, so the RPC server stays in its own. Returns an errno.
 */
static int
give_in_ns(int pid, const char *oldname, const char *ifname,
           const char *bridge)
{
    char path[64];
    int  fd;
    int  s;
    int  rc;
    int  ifindex;

    snprintf(path, sizeof(path), "/proc/%d/ns/net", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno;
    if (setns(fd, CLONE_NEWNET) != 0)
        return errno;
    close(fd);

    s = nl_open(NETLINK_ROUTE);
    if (s < 0)
        return errno;
    ifindex = if_nametoindex(oldname);
    if (ifindex == 0)
        return errno;
    rc = strcmp(oldname, ifname) == 0 ? 0 : link_set(s, ifindex, ifname,
                                                      false);
    if (rc == 0)
        rc = link_mode_default(s, ifindex);
    if (rc == 0 && bridge[0] != '\0')
        rc = bridge_add(s, bridge);
    close(s);
    return -rc;
}

static te_errno
onewifi_radio_give(const char *phy, int pid, const char *ifname,
                   const char *bridge)
{
    struct genlmsghdr g = { .cmd = NL80211_CMD_SET_WIPHY_NETNS };
    uint32_t          index;
    uint32_t          upid = pid;
    char              oldname[IFNAMSIZ] = "";
    nl_req            r;
    pid_t             child;
    int               status;
    int               s;
    int               fam;
    int               rc;

    if (pid <= 0 || ifname[0] == '\0' || strlen(ifname) >= IFNAMSIZ ||
        strlen(bridge) >= IFNAMSIZ)
        return TE_RC(TE_RPC, TE_EINVAL);
    rc = phy_lookup(phy, &index, oldname, sizeof(oldname));
    if (rc < 0)
        return TE_OS_RC(TE_RPC, -rc);

    s = nl_open(NETLINK_GENERIC);
    if (s < 0)
        return TE_OS_RC(TE_RPC, errno);
    fam = genl_family(s, NL80211_GENL_NAME);
    if (fam < 0)
    {
        close(s);
        return TE_OS_RC(TE_RPC, -fam);
    }
    nl_init(&r, fam, 0);
    nl_put(&r, &g, sizeof(g));
    nl_attr(&r, NL80211_ATTR_WIPHY, &index, sizeof(index));
    nl_attr(&r, NL80211_ATTR_PID, &upid, sizeof(upid));
    rc = nl_talk(s, &r, NULL, NULL);
    close(s);
    if (rc < 0)
        return TE_OS_RC(TE_RPC, -rc);

    child = fork();
    if (child < 0)
        return TE_OS_RC(TE_RPC, errno);
    if (child == 0)
        _exit(give_in_ns(pid, oldname, ifname, bridge));
    if (waitpid(child, &status, 0) != child)
        return TE_OS_RC(TE_RPC, errno);
    if (!WIFEXITED(status))
        return TE_RC(TE_RPC, TE_ECHILD);
    return WEXITSTATUS(status) == 0 ? 0 :
           TE_OS_RC(TE_RPC, WEXITSTATUS(status));
}

TARPC_FUNC_STATIC(onewifi_radio_give, {},
{
    MAKE_CALL(out->retval = func(in->phy, in->pid, in->ifname, in->bridge));
    out->common.errno_changed = false;
})

/*
 * One request on the control interface of wpa_supplicant: a datagram to
 * its socket from a socket of our own in the same directory, so that the
 * address of the reply means the same path in the mount namespace of the
 * container (the directory is mounted at the same path there).
 */
static te_errno
onewifi_wpa_request(const char *ctrl, const char *cmd, int timeout_ms,
                    tarpc_onewifi_wpa_request_out *out)
{
    static unsigned int counter;
    struct sockaddr_un  local = { .sun_family = AF_UNIX };
    struct sockaddr_un  dest = { .sun_family = AF_UNIX };
    struct pollfd       pfd;
    const char         *slash = strrchr(ctrl, '/');
    char               *reply = NULL;
    te_errno            rc = 0;
    int                 s;

    if (slash == NULL || strlen(ctrl) >= sizeof(dest.sun_path) ||
        (size_t)(slash - ctrl) + 32 >= sizeof(local.sun_path))
        return TE_RC(TE_RPC, TE_EINVAL);
    memcpy(dest.sun_path, ctrl, strlen(ctrl));
    snprintf(local.sun_path, sizeof(local.sun_path), "%.*s/owts-%d-%u",
             (int)(slash - ctrl), ctrl, (int)getpid(), ++counter);

    s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return TE_OS_RC(TE_RPC, errno);
    unlink(local.sun_path);
    if (bind(s, (struct sockaddr *)&local, sizeof(local)) != 0 ||
        connect(s, (struct sockaddr *)&dest, sizeof(dest)) != 0 ||
        send(s, cmd, strlen(cmd), 0) < 0)
    {
        rc = TE_OS_RC(TE_RPC, errno);
        goto out;
    }
    reply = malloc(WPA_REPLY_MAX + 1);
    if (reply == NULL)
    {
        rc = TE_RC(TE_RPC, TE_ENOMEM);
        goto out;
    }
    for (;;)
    {
        ssize_t n;

        pfd.fd = s;
        pfd.events = POLLIN;
        n = poll(&pfd, 1, timeout_ms);
        if (n == 0)
        {
            rc = TE_RC(TE_RPC, TE_ETIMEDOUT);
            break;
        }
        if (n < 0)
        {
            rc = TE_OS_RC(TE_RPC, errno);
            break;
        }
        n = recv(s, reply, WPA_REPLY_MAX, 0);
        if (n < 0)
        {
            rc = TE_OS_RC(TE_RPC, errno);
            break;
        }
        /* an event message, though this socket is not attached */
        if (n > 0 && reply[0] == '<')
            continue;
        reply[n] = '\0';
        out->reply = reply;
        reply = NULL;
        break;
    }
out:
    free(reply);
    close(s);
    unlink(local.sun_path);
    return rc;
}

TARPC_FUNC_STATIC(onewifi_wpa_request, {},
{
    MAKE_CALL(out->retval = func(in->ctrl, in->cmd, in->timeout_ms, out));
    if (out->reply == NULL)
        out->reply = strdup("");
    out->common.errno_changed = false;
})

/*
 * The part of a bus send that runs in a child: enter the mount namespace
 * of the process, drop to the user, connect to the socket and send the
 * whole message. Returns an errno.
 */
static int
bus_send_in_ns(int pid, const char *path, unsigned int uid,
               const uint8_t *data, size_t len)
{
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    char               ns[64];
    size_t             off = 0;
    ssize_t            n;
    int                fd;
    int                s;

    snprintf(ns, sizeof(ns), "/proc/%d/ns/mnt", pid);
    fd = open(ns, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno;
    if (setns(fd, CLONE_NEWNS) != 0)
        return errno;
    close(fd);
    /* any local user: the socket is the subject, not the privileges */
    if (setgroups(0, NULL) != 0 || setgid(uid) != 0 || setuid(uid) != 0)
        return errno;

    if (strlen(path) >= sizeof(sa.sun_path))
        return ENAMETOOLONG;
    strcpy(sa.sun_path, path);
    s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return errno;
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0)
        return errno;
    while (off < len)
    {
        n = send(s, data + off, len - off, MSG_NOSIGNAL);
        if (n < 0)
            return errno;
        off += n;
    }
    shutdown(s, SHUT_WR);
    close(s);
    return 0;
}

static te_errno
onewifi_bus_send(int pid, const char *path, unsigned int uid,
                 const uint8_t *data, size_t len)
{
    pid_t child;
    int   status;

    if (pid <= 0 || path[0] != '/')
        return TE_RC(TE_RPC, TE_EINVAL);
    child = fork();
    if (child < 0)
        return TE_OS_RC(TE_RPC, errno);
    if (child == 0)
        _exit(bus_send_in_ns(pid, path, uid, data, len));
    if (waitpid(child, &status, 0) != child)
        return TE_OS_RC(TE_RPC, errno);
    if (!WIFEXITED(status))
        return TE_RC(TE_RPC, TE_ECHILD);
    return WEXITSTATUS(status) == 0 ? 0 :
           TE_OS_RC(TE_RPC, WEXITSTATUS(status));
}

TARPC_FUNC_STATIC(onewifi_bus_send, {},
{
    MAKE_CALL(out->retval = func(in->pid, in->path, in->uid,
                                 in->data.data_val, in->data.data_len));
    out->common.errno_changed = false;
})

/* Read the Name: and Uid: lines of /proc/<pid>/status. */
static bool
read_status(const char *pid_dir, tarpc_onewifi_proc_entry *e)
{
    char  path[288];
    char  line[256];
    FILE *f;
    bool  have_uid = false;

    snprintf(path, sizeof(path), "/proc/%s/status", pid_dir);
    f = fopen(path, "r");
    if (f == NULL)
        return false;
    while (fgets(line, sizeof(line), f) != NULL)
    {
        if (strncmp(line, "Name:", 5) == 0)
        {
            char *s = line + 5;
            char *end;

            while (*s == ' ' || *s == '\t')
                s++;
            end = s + strcspn(s, "\n");
            *end = '\0';
            free(e->name);
            e->name = strdup(s);
        }
        else if (strncmp(line, "Uid:", 4) == 0)
        {
            unsigned int r, eu, s, fs;

            if (sscanf(line + 4, "%u %u %u %u", &r, &eu, &s, &fs) == 4)
            {
                e->ruid = r;
                e->euid = eu;
                e->suid = s;
                e->fsuid = fs;
                have_uid = true;
            }
        }
    }
    fclose(f);
    return have_uid && e->name != NULL;
}

static te_errno
onewifi_proc_owners(tarpc_onewifi_proc_owners_out *out)
{
    tarpc_onewifi_proc_entry *procs = NULL;
    size_t                n = 0;
    size_t                cap = 0;
    struct dirent        *de;
    DIR                  *d;

    d = opendir("/proc");
    if (d == NULL)
    {
        out->no_proc = true;
        return 0;
    }
    while ((de = readdir(d)) != NULL)
    {
        tarpc_onewifi_proc_entry e;
        const char          *c;

        for (c = de->d_name; *c != '\0' && isdigit((unsigned char)*c); c++)
            ;
        if (*c != '\0' || de->d_name[0] == '\0')
            continue;

        memset(&e, 0, sizeof(e));
        e.pid = atoi(de->d_name);
        /* a process that exits during the walk is not an error */
        if (!read_status(de->d_name, &e))
        {
            free(e.name);
            continue;
        }
        if (n == cap)
        {
            size_t                ncap = cap == 0 ? 256 : cap * 2;
            tarpc_onewifi_proc_entry *np = realloc(procs, ncap * sizeof(*np));

            if (np == NULL)
            {
                free(e.name);
                closedir(d);
                out->procs.procs_val = procs;
                out->procs.procs_len = n;
                return TE_RC(TE_RPC, TE_ENOMEM);
            }
            procs = np;
            cap = ncap;
        }
        procs[n++] = e;
    }
    closedir(d);
    out->procs.procs_val = procs;
    out->procs.procs_len = n;
    return 0;
}

TARPC_FUNC_STATIC(onewifi_proc_owners, {},
{
    UNUSED(in);
    MAKE_CALL(out->retval = func(out));
    out->common.errno_changed = false;
})
