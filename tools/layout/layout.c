// Prints all public macOS SDK struct sizes, field offsets, and constants
// hard-coded in crates/hadal-sandbox, crates/hadal-sandbox-js, and
// crates/hadal-sandbox-py. Run after any macOS SDK or OS update.
//
// Private constants not in SDK headers (PROC_PIDEXITREASONBASICINFO=25,
// CS_OPS_STATUS=0, CS_HARD=0x100, CS_KILL=0x200, CS_RUNTIME=0x10000,
// sandbox_check number filter types 14 and 16) are verified functionally by
// `hadal-sandbox canary` and the workers' self-checks.
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <mach/host_info.h>
#include <mach/kern_return.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(void) {
  printf("statfs: size=%zu f_fsid=%zu\n", sizeof(struct statfs), offsetof(struct statfs, f_fsid));
  printf("siginfo_t: size=%zu si_code=%zu si_pid=%zu\n",
         sizeof(siginfo_t), offsetof(siginfo_t, si_code), offsetof(siginfo_t, si_pid));
  printf("rusage: size=%zu ru_utime=%zu ru_stime=%zu ru_maxrss=%zu timeval=%zu\n",
         sizeof(struct rusage), offsetof(struct rusage, ru_utime), offsetof(struct rusage, ru_stime),
         offsetof(struct rusage, ru_maxrss), sizeof(struct timeval));
  printf("rusage_info_v4: size=%zu ri_lifetime_max_phys_footprint=%zu\n",
         sizeof(struct rusage_info_v4), offsetof(struct rusage_info_v4, ri_lifetime_max_phys_footprint));
  printf("proc_taskinfo: size=%zu threadnum=%zu numrunning=%zu priority=%zu\n",
         sizeof(struct proc_taskinfo), offsetof(struct proc_taskinfo, pti_threadnum),
         offsetof(struct proc_taskinfo, pti_numrunning), offsetof(struct proc_taskinfo, pti_priority));
  printf("proc_exitreasonbasicinfo: size=%zu ns=%zu code=%zu flags=%zu buf_size=%zu\n",
         sizeof(struct proc_exitreasonbasicinfo),
         offsetof(struct proc_exitreasonbasicinfo, beri_namespace),
         offsetof(struct proc_exitreasonbasicinfo, beri_code),
         offsetof(struct proc_exitreasonbasicinfo, beri_flags),
         offsetof(struct proc_exitreasonbasicinfo, beri_reason_buf_size));
  printf("sigaction: size=%zu sa_mask=%zu sa_flags=%zu\n",
         sizeof(struct sigaction), offsetof(struct sigaction, sa_mask), offsetof(struct sigaction, sa_flags));
  printf("kevent: size=%zu ident=%zu filter=%zu flags=%zu fflags=%zu data=%zu udata=%zu\n",
         sizeof(struct kevent), offsetof(struct kevent, ident), offsetof(struct kevent, filter),
         offsetof(struct kevent, flags), offsetof(struct kevent, fflags), offsetof(struct kevent, data),
         offsetof(struct kevent, udata));
  printf("pollfd: size=%zu fd=%zu events=%zu revents=%zu\n",
         sizeof(struct pollfd), offsetof(struct pollfd, fd), offsetof(struct pollfd, events),
         offsetof(struct pollfd, revents));
  printf("timespec: size=%zu tv_sec=%zu tv_nsec=%zu\n",
         sizeof(struct timespec), offsetof(struct timespec, tv_sec), offsetof(struct timespec, tv_nsec));
  printf("rlimit: size=%zu rlim_cur=%zu rlim_max=%zu\n",
         sizeof(struct rlimit), offsetof(struct rlimit, rlim_cur), offsetof(struct rlimit, rlim_max));
  printf("wait: P_PID=%d WEXITED=0x%x WNOWAIT=0x%x WNOHANG=0x%x CLD_EXITED=%d CLD_KILLED=%d CLD_DUMPED=%d CLD_STOPPED=%d\n",
         (int)P_PID, WEXITED, WNOWAIT, WNOHANG, CLD_EXITED, CLD_KILLED, CLD_DUMPED, CLD_STOPPED);
  printf("poll/clocks: POLLIN=0x%x POLLHUP=0x%x CLOCK_THREAD_CPUTIME_ID=%d CLOCK_UPTIME_RAW=%d _SC_PAGESIZE=%d\n",
         POLLIN, POLLHUP, (int)CLOCK_THREAD_CPUTIME_ID, (int)CLOCK_UPTIME_RAW, _SC_PAGESIZE);
  printf("rlimit_ids: CPU=%d FSIZE=%d STACK=%d CORE=%d NPROC=%d NOFILE=%d\n",
         RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_NPROC, RLIMIT_NOFILE);
  printf("kqueue: EVFILT_PROC=%d EV_ADD=0x%x EV_ERROR=0x%x NOTE_EXIT=0x%x\n",
         EVFILT_PROC, EV_ADD, EV_ERROR, NOTE_EXIT);
  printf("mach/proc: HOST_CPU_LOAD_INFO=%d RUSAGE_INFO_V4=%d PROC_PIDTASKINFO=%d KERN_DENIED=%d\n",
         HOST_CPU_LOAD_INFO, RUSAGE_INFO_V4, PROC_PIDTASKINFO, KERN_DENIED);
  printf("misc: AF_INET=%d SOCK_DGRAM=%d EPERM=%d EINTR=%d ETIMEDOUT=%d F_SETNOSIGPIPE=%d SIGKILL=%d SIGCHLD=%d SA_NOCLDWAIT=0x%x RTLD_NOW=0x%x RTLD_LOCAL=0x%x\n",
         AF_INET, SOCK_DGRAM, EPERM, EINTR, ETIMEDOUT, F_SETNOSIGPIPE, SIGKILL, SIGCHLD, SA_NOCLDWAIT, RTLD_NOW, RTLD_LOCAL);
  return 0;
}
