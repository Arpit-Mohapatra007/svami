/* Freestanding ARM desock shim (LD_PRELOAD): routes a network daemon's socket
   input to stdin and keeps it in the foreground, so AFL++ QEMU can drive the
   parser past the socket. Built -nostdlib so it depends on no libc and can
   interpose into the uClibc target. Not part of SVAMI's pipeline; baseline
   infrastructure only.

   Build (both flags are load-bearing, not cosmetic):
     arm-linux-gnueabi-gcc -shared -fPIC -nostdlib -ffreestanding -Os \
       -fno-stack-protector -Wl,--hash-style=sysv -o desock_arm.so desock.c

   Run: LD_PRELOAD must be a GUEST-only env var (QEMU_SET_ENV=LD_PRELOAD=...),
   never exported into the invoking host shell -- the host's own dynamically
   linked afl-qemu-trace/afl-fuzz would otherwise try to preload the 32-bit
   .so into itself and fail with "wrong ELF class".

   Status: empirically re-verified against miniupnpd under afl-qemu-trace.
   The old "uClibc loader did not honor LD_PRELOAD" diagnosis was wrong --
   two real, fixable bugs were masking it:
     1. --hash-style=gnu (modern binutils default) produces a GNU_HASH-only
        .dynsym that uClibc's loader cannot resolve symbols from; it loads
        the .so's segments but silently never interposes. Fixed by the
        --hash-style=sysv flag above.
     2. The daemonizing service calls the real close(0)/close(1)/close(2)
        after our stubbed fork()/setsid()/daemon() detach it from its
        controlling terminal, which actually closes the stdin fd AFL piped
        the input into -- so the first recv() hit a genuine EBADF on its
        own read(2), not a stale errno. Fixed by guarding close() below.
   With both fixed, socket/bind/listen/accept/recv/recvfrom are confirmed
   firing and stdin data reaches recv(). Set SVAMI_DESOCK_DEBUG=1 to see it. */

typedef unsigned int u32;

/* Raw read(2)/write(2) via the ARM EABI syscall, since we link no libc. */
static long sys_read(int fd, void *buf, unsigned long n) {
    register long r0 __asm__("r0") = fd;
    register long r1 __asm__("r1") = (long)buf;
    register long r2 __asm__("r2") = (long)n;
    register long r7 __asm__("r7") = 3; /* __NR_read */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}
static long sys_write(int fd, const void *buf, unsigned long n) {
    register long r0 __asm__("r0") = fd;
    register long r1 __asm__("r1") = (long)buf;
    register long r2 __asm__("r2") = (long)n;
    register long r7 __asm__("r7") = 4; /* __NR_write */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}
static long sys_close(int fd) {
    register long r0 __asm__("r0") = fd;
    register long r7 __asm__("r7") = 6; /* __NR_close */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7) : "memory");
    return r0;
}
static long sys_dup2(int oldfd, int newfd) {
    register long r0 __asm__("r0") = oldfd;
    register long r1 __asm__("r1") = newfd;
    register long r7 __asm__("r7") = 63; /* __NR_dup2 */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r7) : "memory");
    return r0;
}
static long sys_dup(int oldfd) {
    register long r0 __asm__("r0") = oldfd;
    register long r7 __asm__("r7") = 41; /* __NR_dup */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7) : "memory");
    return r0;
}
static void sys_exit_group(int code) {
    register long r0 __asm__("r0") = code;
    register long r7 __asm__("r7") = 248; /* __NR_exit_group */
    __asm__ volatile("svc #0" : : "r"(r0), "r"(r7) : "memory");
    __builtin_unreachable();
}
/* ARM EABI kernel_sigaction: on EABI (unlike OABI) the kernel supplies the
   sigreturn trampoline itself when SA_RESTORER is unset, so this freestanding
   shim -- with no libc signal machinery -- can still install a handler. The
   legacy signal(2) syscall (__NR_signal=48) is not implemented by this
   QEMU-user build (confirmed ENOSYS); rt_sigaction always is. */
struct kernel_sigaction {
    void (*sa_handler)(int);
    unsigned long sa_flags;
    void (*sa_restorer)(void);
    unsigned long sa_mask[2];
};
static long sys_rt_sigaction(int signum, const struct kernel_sigaction *act) {
    register long r0 __asm__("r0") = signum;
    register long r1 __asm__("r1") = (long)act;
    register long r2 __asm__("r2") = 0;
    register long r3 __asm__("r3") = 8; /* sizeof(sigset_t) */
    register long r7 __asm__("r7") = 174; /* __NR_rt_sigaction */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r7) : "memory");
    return r0;
}
static long sys_ioctl3(int fd, unsigned long req, void *arg) {
    register long r0 __asm__("r0") = fd;
    register long r1 __asm__("r1") = (long)req;
    register long r2 __asm__("r2") = (long)arg;
    register long r7 __asm__("r7") = 54; /* __NR_ioctl */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}
static long sys_alarm(unsigned int seconds) {
    register long r0 __asm__("r0") = seconds;
    register long r7 __asm__("r7") = 27; /* __NR_alarm */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7) : "memory");
    return r0;
}
/* struct timespec is {long tv_sec; long tv_nsec;} on ARM EABI (both words). */
static long sys_nanosleep(long sec, long nsec) {
    long req[2] = {sec, nsec};
    register long r0 __asm__("r0") = (long)req;
    register long r1 __asm__("r1") = 0;
    register long r7 __asm__("r7") = 162; /* __NR_nanosleep */
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r7) : "memory");
    return r0;
}
/* Some daemons never return from the socket-accept/read loop after handling
   one input -- e.g. l2tpd blocks forever on an internal self-pipe wait that,
   under a real init system, a signal would eventually break; under cold
   single-shot QEMU fuzzing nothing ever writes to that pipe. A short SIGALRM
   watchdog, armed once real input has been delivered, forces a clean exit
   well under AFL's own exec timeout so the execution ends on real observed
   coverage instead of being killed as an opaque hang. */
static void dbg_num(const char *prefix, long v);
static void alarm_handler(int sig) { (void)sig; sys_exit_group(0); }
static int watchdog_armed = 0;
static void arm_watchdog(void) {
    if (watchdog_armed) return;
    watchdog_armed = 1;
    struct kernel_sigaction act = {0};
    act.sa_handler = alarm_handler;
    long r = sys_rt_sigaction(14 /* SIGALRM */, &act);
    dbg_num("[desock] sigaction.ret", r);
    sys_alarm(1);
}
/* DEBUG-ONLY: confirms on stderr whether interposition actually fires.
   Gated so a normal build stays silent; set SVAMI_DESOCK_DEBUG=1 to enable. */
static int debug_on = -1;
static void dbg(const char *msg) {
    if (debug_on < 0) {
        extern char **environ;
        debug_on = 0;
        for (char **e = environ; e && *e; e++) {
            const char *p = *e;
            const char *want = "SVAMI_DESOCK_DEBUG=";
            int i = 0;
            while (want[i] && p[i] && p[i] == want[i]) i++;
            if (!want[i]) { debug_on = 1; break; }
        }
    }
    if (debug_on) {
        unsigned long len = 0;
        while (msg[len]) len++;
        sys_write(2, msg, len);
    }
}
/* DEBUG-ONLY: print "<prefix>=<decimal, possibly negative>\n" to stderr. */
static void dbg_num(const char *prefix, long v) {
    if (debug_on < 0) dbg(""); /* force the env check to run once */
    if (!debug_on) return;
    char buf[32];
    int i = 0;
    unsigned long p = 0;
    while (prefix[p]) { buf[i++] = prefix[p++]; }
    buf[i++] = '=';
    unsigned long uv;
    if (v < 0) { buf[i++] = '-'; uv = (unsigned long)(-v); } else { uv = (unsigned long)v; }
    char digits[20];
    int nd = 0;
    if (uv == 0) { digits[nd++] = '0'; }
    while (uv) { digits[nd++] = (char)('0' + (uv % 10)); uv /= 10; }
    while (nd) { buf[i++] = digits[--nd]; }
    buf[i++] = '\n';
    sys_write(2, buf, (unsigned long)i);
}

/* Per-fd, not global: a daemon with more than one listening socket (e.g. an
   HTTP port plus a separate internal control/admin socket) round-robins
   accept() across whichever fd select() reports ready. A single global
   "first accept call wins" counter can permanently spend its one success on
   the wrong socket, so every select/accept cycle after that returns -1 and
   content-handling code (and recv()) is never reached at all -- confirmed
   against httpd: endless select/accept pairs, zero recv() calls. Keyed by
   fd (small, dup()-assigned numbers in this harness) so each distinct
   listening socket gets its own one-time success independently. */
static int accept_done[64];

/* socket() used to always return fd 0, collapsing every socket the target
   opens onto the same descriptor. A daemon that dispatches by which fd a
   message arrived on (its TCP control socket vs. its UDP datagram socket,
   say) then never reaches content-dependent code at all -- confirmed via
   afl-showmap: a bare GET and a well-formed SSDP M-SEARCH produced the
   identical coverage hash, proving no input content was ever examined.
   Each socket() now gets its own real fd via dup(0): a distinct number for
   dispatch logic to key on, while still reading the same stdin stream. */
int socket(int d, int t, int p) {
    (void)d;(void)t;(void)p; dbg("[desock] socket\n");
    long fd = sys_dup(0);
    return fd >= 0 ? (int)fd : 0;
}
int bind(int s, const void *a, u32 l) { (void)s;(void)a;(void)l; dbg("[desock] bind\n"); return 0; }
int listen(int s, int b) { (void)s;(void)b; dbg("[desock] listen\n"); return 0; }
int connect(int s, const void *a, u32 l) { (void)s;(void)a;(void)l; dbg("[desock] connect\n"); return 0; }
int setsockopt(int s,int lv,int o,const void *v,u32 l){(void)s;(void)lv;(void)o;(void)v;(void)l;return 0;}
int getsockopt(int s,int lv,int o,void *v,u32 *l){(void)s;(void)lv;(void)o;(void)v; if(l)*l=0; return 0;}
int getsockname(int s, void *a, u32 *l) { (void)s; dbg("[desock] getsockname\n"); if (a && l && *l >= 2) { unsigned char *b = (unsigned char *)a; b[0]=2; b[1]=0; } return 0; }
int getpeername(int s, void *a, u32 *l) { (void)s; dbg("[desock] getpeername\n"); if (a && l && *l >= 2) { unsigned char *b = (unsigned char *)a; b[0]=2; b[1]=0; } return 0; }

long recv(int s, void *buf, unsigned long n, int f) {
    (void)f; dbg("[desock] recv\n");
    arm_watchdog();
    long r = sys_read(s, buf, n);
    dbg_num("[desock] recv.ret", r);
    return r;
}
long recvfrom(int s, void *buf, unsigned long n, int f, void *sa, u32 *sl) {
    (void)f;(void)sa; if (sl) *sl = 0; dbg("[desock] recvfrom\n");
    arm_watchdog();
    return sys_read(s, buf, n);
}

int accept(int s, void *a, u32 *l) {
    (void)a; if (l) *l = 0;
    dbg("[desock] accept\n");
    int slot = s & 63;
    if (!accept_done[slot]) {
        accept_done[slot] = 1;
        long fd = sys_dup(s);             /* the one client connection, its own fd */
        return fd >= 0 ? (int)fd : s;
    }
    return -1;                            /* then let the accept loop finish */
}
int accept4(int s, void *a, u32 *l, int fl) { (void)fl; return accept(s, a, l); }

/* Mark descriptors ready so a select/poll loop proceeds straight to recv. A
   brief real sleep before returning gives a connection-handling worker
   thread (httpd links libpthread.so.0; a per-connection worker is a
   plausible dispatch shape this shim did not otherwise account for) an
   actual scheduling window to run and call recv() before the main thread's
   own loop spins back around and re-marks every fd ready again. */
int select(int n, void *rd, void *wr, void *ex, void *tv) {
    (void)wr;(void)ex;(void)tv; dbg("[desock] select\n");
    if (rd) { unsigned long *b = (unsigned long *)rd; for (int i=0;i<32;i++) b[i] = ~0UL; }
    sys_nanosleep(0, 50000000L); /* 50ms */
    return n > 0 ? n : 1;
}
struct pollfd { int fd; short events; short revents; };
int poll(struct pollfd *fds, unsigned long n, int t) {
    (void)t; dbg("[desock] poll\n");
    for (unsigned long i=0;i<n;i++) fds[i].revents = fds[i].events; return (int)n;
}

/* Stay in the foreground so AFL keeps control of the process. */
int fork(void) { return 0; }
int setsid(void) { return 0; }
int daemon(int a, int b) { (void)a;(void)b; return 0; }

/* Daemonizing code closes 0/1/2 directly (not through fork()/setsid()/
   daemon(), which are already no-ops here) to detach from its controlling
   terminal. A real close(0) would sever the very fd recv()/recvfrom() read
   their input from, so stdin/stdout/stderr are kept open; anything else
   still closes for real to avoid leaking descriptors over a long run. */
/* httpd's startup spins socket();ioctl(SIOCGIFADDR);close(); forever,
   checking its own network interface is up before it will bind/listen --
   confirmed by SVAMI_DESOCK_DEBUG tracing: ioctl.req=35093 (0x8915,
   SIOCGIFADDR) always returns -25 (ENOTTY), since the fd here is a dup() of
   stdin, not a real socket the kernel can report an address for. Faking a
   plausible success for this one request lets startup past the gate; every
   other ioctl still passes through to the real syscall unmodified. struct
   ifreq is ifr_name[16] then a union starting with sockaddr ifr_addr at
   offset 16: 2-byte sa_family, 2-byte pad/port, 4-byte address. */
#define SIOCGIFADDR 0x8915
int ioctl(int fd, unsigned long req, void *arg) {
    if (req == SIOCGIFADDR && arg) {
        unsigned char *b = (unsigned char *)arg + 16;
        b[0] = 2; b[1] = 0;             /* AF_INET */
        b[2] = 0; b[3] = 0;             /* port (unused by SIOCGIFADDR) */
        b[4] = 192; b[5] = 168; b[6] = 1; b[7] = 1; /* fake interface IP */
        dbg("[desock] ioctl SIOCGIFADDR faked\n");
        return 0;
    }
    return (int)sys_ioctl3(fd, req, arg);
}

int close(int fd) {
    dbg("[desock] close\n");
    if (fd == 0 || fd == 1 || fd == 2) {
        return 0;
    }
    return (int)sys_close(fd);
}

/* Daemonizing code also redirects stdio to /dev/null via dup2(devnull, 0/1/2)
   right after the close() guard above -- strace confirmed this ("open
   /dev/null", then "dup2(6,0)", "dup2(6,1)"). That silently overwrites the
   fd recv()/recvfrom() read AFL's mutated bytes from with /dev/null, so
   every post-daemonize execution reads EOF instead of real input -- the
   root cause of AFL finding 0 new paths despite running cleanly. Guarded
   the same way as close(): a dup2 onto 0/1/2 is a no-op here. */
int dup2(int oldfd, int newfd) {
    dbg("[desock] dup2\n");
    if (newfd == 0 || newfd == 1 || newfd == 2) {
        return newfd;
    }
    return (int)sys_dup2(oldfd, newfd);
}
