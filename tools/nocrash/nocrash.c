// nocrash: test launcher that swallows EXC_CRASH and EXC_CORPSE_NOTIFY for its
// descendants so deliberate worker traps/crashes during testing do not write
// ReportCrash .ips files. Not for production host use (setting task-level
// exception ports on a server would swallow the server's own crash reports).
//
// Usage: out/nocrash PROGRAM [ARGS...]
// Exit codes: 64 usage, 70 exception port/thread setup failed, 71 spawn failed;
// otherwise 128 + signal if signaled, else child exit status.
#include <errno.h>
#include <mach/mach.h>
#include <mach/ndr.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static mach_port_t exc_port;

static void *server(void *arg) {
  (void)arg;
  for (;;) {
    union {
      mach_msg_header_t hdr;
      char buf[8192];
    } req;
    memset(&req, 0, sizeof(req));
    kern_return_t kr = mach_msg(&req.hdr, MACH_RCV_MSG, 0, sizeof(req), exc_port, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (kr != KERN_SUCCESS) continue;
    struct {
      mach_msg_header_t Head;
      NDR_record_t NDR;
      kern_return_t RetCode;
    } reply;
    memset(&reply, 0, sizeof(reply));
    reply.Head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(req.hdr.msgh_bits), 0);
    reply.Head.msgh_size = sizeof(reply);
    reply.Head.msgh_remote_port = req.hdr.msgh_remote_port;
    reply.Head.msgh_local_port = MACH_PORT_NULL;
    reply.Head.msgh_id = req.hdr.msgh_id + 100;
    reply.NDR = NDR_record;
    reply.RetCode = KERN_SUCCESS;
    req.hdr.msgh_remote_port = MACH_PORT_NULL;
    mach_msg_destroy(&req.hdr);
    if (reply.Head.msgh_remote_port != MACH_PORT_NULL) {
      mach_msg(&reply.Head, MACH_SEND_MSG, sizeof(reply), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    }
  }
  return NULL;
}

int main(int argc, char **argv) {
  if (argc < 2) return 64;
  kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &exc_port);
  if (kr != KERN_SUCCESS) {
    fprintf(stderr, "nocrash: port alloc %d\n", kr);
    return 70;
  }
  kr = mach_port_insert_right(mach_task_self(), exc_port, exc_port, MACH_MSG_TYPE_MAKE_SEND);
  if (kr != KERN_SUCCESS) {
    fprintf(stderr, "nocrash: insert right %d\n", kr);
    return 70;
  }
  kr = task_set_exception_ports(mach_task_self(), EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY, exc_port,
                                EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
  if (kr != KERN_SUCCESS) {
    fprintf(stderr, "nocrash: task_set_exception_ports %d\n", kr);
    return 70;
  }
  pthread_t t;
  int prc = pthread_create(&t, NULL, server, NULL);
  if (prc != 0) {
    fprintf(stderr, "nocrash: pthread_create: %s\n", strerror(prc));
    return 70;
  }
  pid_t pid;
  int rc = posix_spawn(&pid, argv[1], NULL, NULL, argv + 1, environ);
  if (rc != 0) {
    fprintf(stderr, "nocrash: spawn: %s\n", strerror(rc));
    return 71;
  }
  int st = 0;
  while (waitpid(pid, &st, 0) < 0) {
    if (errno != EINTR) {
      fprintf(stderr, "nocrash: waitpid: %s\n", strerror(errno));
      return 70;
    }
  }
  usleep(20000);
  if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
  return WEXITSTATUS(st);
}
