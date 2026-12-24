// Copyright 2018 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/algorithm/container.h"
#include "absl/strings/str_format.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/proc_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

PosixErrorOr<ProcLimitsEntry> GetProcLimitEntryByType(LimitType limit_type) {
  ASSIGN_OR_RETURN_ERRNO(std::string proc_self_limits,
                         GetContents("/proc/self/limits"));
  ASSIGN_OR_RETURN_ERRNO(auto entries, ParseProcLimits(proc_self_limits));
  auto it = absl::c_find_if(entries, [limit_type](const ProcLimitsEntry& v) {
    return v.limit_type == limit_type;
  });
  if (it == entries.end()) {
    return PosixError(ENOENT, absl::StrFormat("limit type \"%s\" not found",
                                              LimitTypeToString(limit_type)));
  }
  return *it;
}

TEST(RlimitTest, SetRlimitHigher) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct rlimit rl = {};
  EXPECT_THAT(getrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());

  // Lower the rlimit first, as it may be equal to /proc/sys/fs/nr_open, in
  // which case even users with CAP_SYS_RESOURCE can't raise it.
  rl.rlim_cur--;
  rl.rlim_max--;
  ASSERT_THAT(setrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());

  // Now verify we can read the changed values via /proc/self/limits
  const ProcLimitsEntry limit_entry = ASSERT_NO_ERRNO_AND_VALUE(
      GetProcLimitEntryByType(LimitType::kNumberOfFiles));
  EXPECT_EQ(rl.rlim_cur, limit_entry.cur_limit);
  EXPECT_EQ(rl.rlim_max, limit_entry.max_limit);

  rl.rlim_max++;
  EXPECT_THAT(setrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());
}

TEST(RlimitTest, UnprivilegedSetRlimit) {
  // Drop privileges if necessary.
  AutoCapability cap(CAP_SYS_RESOURCE, false);

  // Lowering the hard limit is irreversible without CAP_SYS_RESOURCE, so use a
  // subprocess. Zero is valid regardless of the inherited limit and does not
  // affect already-open descriptors.
  EXPECT_THAT(InForkedProcess([] {
                struct rlimit rl = {};
                TEST_PCHECK(setrlimit(RLIMIT_NOFILE, &rl) == 0);

                struct rlimit rl2 = {};
                TEST_PCHECK(getrlimit(RLIMIT_NOFILE, &rl2) == 0);
                TEST_CHECK(rl2.rlim_cur == 0);
                TEST_CHECK(rl2.rlim_max == 0);

                rl.rlim_max = 1;
                TEST_CHECK_ERRNO(setrlimit(RLIMIT_NOFILE, &rl), EPERM);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(RlimitTest, SetSoftRlimitAboveHard) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct rlimit rl = {};
  EXPECT_THAT(getrlimit(RLIMIT_NOFILE, &rl), SyscallSucceeds());

  rl.rlim_cur = rl.rlim_max + 1;
  EXPECT_THAT(setrlimit(RLIMIT_NOFILE, &rl), SyscallFailsWithErrno(EINVAL));
}

TEST(RlimitTest, RlimitNProc) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));

  // The native test can be run in a user namespace without a mapping for
  // kNobody or there can be other processes that are running from the kNobody
  // user.
  SKIP_IF(GvisorPlatform() == Platform::kNative);

  // Run the test in a sub-thread to avoid changing UID of the current thread.
  ScopedThread([&] {
    constexpr int kNobody = 65534;
    EXPECT_THAT(syscall(SYS_setuid, kNobody), SyscallSucceeds());

    struct rlimit rl = {};
    EXPECT_THAT(getrlimit(RLIMIT_NPROC, &rl), SyscallSucceeds());

    constexpr int kNProc = 10;
    rl.rlim_cur = kNProc;
    EXPECT_THAT(setrlimit(RLIMIT_NPROC, &rl), SyscallSucceeds());

    constexpr int kIterations = 2;
    // Run test actions a few times to check that processes are not leaked.
    for (int iter = 0; iter < kIterations; iter++) {
      pid_t pids[kNProc];
      for (int i = 0; i < kNProc; i++) {
        pid_t pid = fork();
        if (pid == 0) {
          // Child process: Wait passively until the parent terminates us.
          while (true) {
            pause();
          }
        }
        // Parent process: Record the child's PID and continue the test.
        EXPECT_THAT(pid, SyscallSucceeds());
        pids[i] = pid;
      }
      auto cleanup = Cleanup([pids] {
        for (int i = 0; i < kNProc; i++) {
          if (pids[i] < 0) {
            continue;
          }
          EXPECT_THAT(kill(pids[i], SIGKILL), SyscallSucceeds());
          EXPECT_THAT(waitpid(pids[i], nullptr, 0), SyscallSucceeds());
        }
      });
      pid_t pid = fork();
      if (pid == 0) {
        _exit(1);
      }
      EXPECT_THAT(pid, SyscallFailsWithErrno(EAGAIN));
    }
  }).Join();
}

TEST(RlimitTest, SetRlimitRtPrio) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct rlimit old_rl = {};
  EXPECT_THAT(getrlimit(RLIMIT_RTPRIO, &old_rl), SyscallSucceeds());

  struct rlimit rl = {
      .rlim_cur = 5,
      .rlim_max = 10,
  };
  int const ret = setrlimit(RLIMIT_RTPRIO, &rl);
  if (ret == -1 && rl.rlim_max > old_rl.rlim_max) {
    // In a non-init user namespace, raising rlim_max above the current hard
    // limit fails with EPERM because CAP_SYS_RESOURCE is required in the
    // initial user namespace.
    EXPECT_EQ(errno, EPERM);
    return;
  }
  EXPECT_THAT(ret, SyscallSucceeds());

  EXPECT_THAT(getrlimit(RLIMIT_RTPRIO, &rl), SyscallSucceeds());
  EXPECT_EQ(rl.rlim_cur, 5);
  EXPECT_EQ(rl.rlim_max, 10);
}

TEST(RlimitTest, SetRlimitMsgqueue) {
  struct rlimit rl = {};
  ASSERT_THAT(getrlimit(RLIMIT_MSGQUEUE, &rl), SyscallSucceeds());
  EXPECT_THAT(setrlimit(RLIMIT_MSGQUEUE, &rl), SyscallSucceeds());

  if (rl.rlim_cur > 0) {
    rl.rlim_cur--;
  }
  EXPECT_THAT(setrlimit(RLIMIT_MSGQUEUE, &rl), SyscallSucceeds());

  struct rlimit got = {};
  EXPECT_THAT(getrlimit(RLIMIT_MSGQUEUE, &got), SyscallSucceeds());
  EXPECT_EQ(got.rlim_cur, rl.rlim_cur);
  EXPECT_EQ(got.rlim_max, rl.rlim_max);
}

TEST(RlimitTest, ParseProcPidLimits) {
  auto proc_self_limits =
      ASSERT_NO_ERRNO_AND_VALUE(GetContents("/proc/self/limits"));
  auto entries = ASSERT_NO_ERRNO_AND_VALUE(ParseProcLimits(proc_self_limits));
  EXPECT_EQ(entries.size(), LimitTypes.size());
}

void CloseFd(int fd) { TEST_PCHECK(close(fd) == 0 || errno == EINTR); }

void WritePipeByte(int fd, char value) {
  TEST_PCHECK(WriteFd(fd, &value, 1) == 1);
}

char ReadPipeByte(int fd) {
  char value = 0;
  TEST_PCHECK(ReadFd(fd, &value, 1) == 1);
  return value;
}

void WritePipePid(int fd, pid_t pid) {
  TEST_PCHECK(WriteFd(fd, &pid, sizeof(pid)) == sizeof(pid));
}

pid_t ReadPipePid(int fd) {
  pid_t pid = -1;
  TEST_PCHECK(ReadFd(fd, &pid, sizeof(pid)) == sizeof(pid));
  return pid;
}

void WaitForChildSuccess(pid_t pid) {
  int status = 0;
  TEST_PCHECK(RetryEINTR(waitpid)(pid, &status, 0) == pid);
  TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

TEST(RlimitTest, PrlimitPermitsOwnerOfTargetUserNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  const uid_t orig_euid = geteuid();
  const uid_t other_uid = (orig_euid == 65534) ? 65533 : 65534;
  SKIP_IF(
      !ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/uid_map", other_uid)));

  struct rlimit orig_rl = {};
  ASSERT_THAT(getrlimit(RLIMIT_NOFILE, &orig_rl), SyscallSucceeds());
  SKIP_IF(orig_rl.rlim_max < 2);

  EXPECT_THAT(
      InForkedProcess([&] {
        // Keep euid == orig_euid so the parent owns the child's userns, while
        // ruid != euid so the UID/GID match fails. Drop CAP_SYS_RESOURCE so
        // the parent lacks it in its own userns.
        TEST_PCHECK(syscall(SYS_setresuid, other_uid, orig_euid, orig_euid) ==
                    0);
        TEST_CHECK_NO_ERRNO(DropPermittedCapability(CAP_SYS_RESOURCE));

        int ready[2] = {-1, -1};
        int done[2] = {-1, -1};
        TEST_PCHECK(pipe2(ready, O_CLOEXEC) == 0);
        TEST_PCHECK(pipe2(done, O_CLOEXEC) == 0);

        pid_t child = fork();
        TEST_PCHECK(child >= 0);
        if (child == 0) {
          CloseFd(ready[0]);
          CloseFd(done[1]);
          TEST_PCHECK(unshare(CLONE_NEWUSER) == 0);
          WritePipeByte(ready[1], 'R');
          CloseFd(ready[1]);
          char b = 0;
          TEST_PCHECK(ReadFd(done[0], &b, 1) == 0);
          CloseFd(done[0]);
          _exit(0);
        }

        CloseFd(ready[1]);
        CloseFd(done[0]);
        TEST_CHECK(ReadPipeByte(ready[0]) == 'R');
        CloseFd(ready[0]);

        struct rlimit got = {};
        TEST_PCHECK(prlimit(child, RLIMIT_NOFILE, nullptr, &got) == 0);
        TEST_CHECK(got.rlim_max == orig_rl.rlim_max);

        struct rlimit lower = {std::min(got.rlim_cur, got.rlim_max - 1),
                               got.rlim_max - 1};
        TEST_PCHECK(prlimit(child, RLIMIT_NOFILE, &lower, nullptr) == 0);

        struct rlimit after = {};
        TEST_PCHECK(prlimit(child, RLIMIT_NOFILE, nullptr, &after) == 0);
        TEST_CHECK(after.rlim_max == got.rlim_max - 1);

        TEST_CHECK_ERRNO(prlimit(child, RLIMIT_NOFILE, &got, nullptr), EPERM);

        CloseFd(done[1]);
        WaitForChildSuccess(child);
      }),
      IsPosixErrorOkAndHolds(0));
}

TEST(RlimitTest, PrlimitAcrossUserNamespaces) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(CanCreateUserNamespace()));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETGID)));
  const uid_t target_uid = (getuid() == 65534) ? 65533 : 65534;
  const gid_t target_gid = (getgid() == 65534) ? 65533 : 65534;
  SKIP_IF(
      !ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/uid_map", target_uid)));
  SKIP_IF(
      !ASSERT_NO_ERRNO_AND_VALUE(IsIDMapped("/proc/self/gid_map", target_gid)));

  EXPECT_THAT(InForkedProcess([&] {
                int m_to_p[2] = {-1, -1};
                int t_to_c[2] = {-1, -1};
                int c_to_p[2] = {-1, -1};
                int t_done[2] = {-1, -1};
                int c_done[2] = {-1, -1};
                TEST_PCHECK(pipe2(m_to_p, O_CLOEXEC) == 0);
                TEST_PCHECK(pipe2(t_to_c, O_CLOEXEC) == 0);
                TEST_PCHECK(pipe2(c_to_p, O_CLOEXEC) == 0);
                TEST_PCHECK(pipe2(t_done, O_CLOEXEC) == 0);
                TEST_PCHECK(pipe2(c_done, O_CLOEXEC) == 0);

                pid_t m_pid = fork();
                TEST_PCHECK(m_pid >= 0);
                if (m_pid == 0) {
                  CloseFd(m_to_p[0]);
                  CloseFd(t_to_c[1]);
                  CloseFd(c_to_p[0]);
                  CloseFd(t_done[0]);
                  CloseFd(t_done[1]);
                  CloseFd(c_done[1]);

                  TEST_PCHECK(unshare(CLONE_NEWUSER | CLONE_NEWPID) == 0);

                  pid_t c_pid = fork();
                  TEST_PCHECK(c_pid >= 0);
                  if (c_pid == 0) {
                    CloseFd(m_to_p[1]);
                    pid_t t_vpid = ReadPipePid(t_to_c[0]);
                    CloseFd(t_to_c[0]);

                    struct rlimit rl = {};
                    TEST_CHECK_ERRNO(
                        prlimit(t_vpid, RLIMIT_NOFILE, nullptr, &rl), EPERM);
                    struct rlimit zero_rl = {0, 0};
                    TEST_CHECK_ERRNO(
                        prlimit(t_vpid, RLIMIT_CORE, &zero_rl, nullptr), EPERM);

                    WritePipeByte(c_to_p[1], 'D');
                    CloseFd(c_to_p[1]);
                    char b = 0;
                    TEST_PCHECK(ReadFd(c_done[0], &b, 1) == 0);
                    CloseFd(c_done[0]);
                    _exit(0);
                  }

                  CloseFd(t_to_c[0]);
                  CloseFd(c_to_p[1]);
                  CloseFd(c_done[0]);
                  WritePipePid(m_to_p[1], c_pid);
                  CloseFd(m_to_p[1]);
                  WaitForChildSuccess(c_pid);
                  _exit(0);
                }

                CloseFd(m_to_p[1]);
                CloseFd(t_to_c[0]);
                CloseFd(c_to_p[1]);
                CloseFd(c_done[0]);

                pid_t c_outer_pid = ReadPipePid(m_to_p[0]);
                CloseFd(m_to_p[0]);

                char ns_path[64];
                int len = snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/pid",
                                   c_outer_pid);
                TEST_CHECK(len > 0 && len < static_cast<int>(sizeof(ns_path)));
                int pidns_fd = RetryEINTR(open)(ns_path, O_RDONLY | O_CLOEXEC);
                TEST_PCHECK(pidns_fd >= 0);

                // Entering child pidns updates only childPIDNamespace for the
                // next fork.
                TEST_PCHECK(setns(pidns_fd, CLONE_NEWPID) == 0);
                CloseFd(pidns_fd);

                pid_t t_pid = fork();
                TEST_PCHECK(t_pid >= 0);
                if (t_pid == 0) {
                  CloseFd(c_to_p[0]);
                  CloseFd(c_done[1]);
                  CloseFd(t_done[1]);
                  TEST_PCHECK(syscall(SYS_setresgid, target_gid, target_gid,
                                      target_gid) == 0);
                  TEST_PCHECK(syscall(SYS_setresuid, target_uid, target_uid,
                                      target_uid) == 0);
                  WritePipePid(t_to_c[1], getpid());
                  CloseFd(t_to_c[1]);
                  char b = 0;
                  TEST_PCHECK(ReadFd(t_done[0], &b, 1) == 0);
                  CloseFd(t_done[0]);
                  _exit(0);
                }

                CloseFd(t_to_c[1]);
                CloseFd(t_done[0]);

                TEST_CHECK(ReadPipeByte(c_to_p[0]) == 'D');
                CloseFd(c_to_p[0]);

                // Release and reap T before PID 1 C exits, avoiding SIGKILL on
                // T.
                CloseFd(t_done[1]);
                WaitForChildSuccess(t_pid);
                CloseFd(c_done[1]);
                WaitForChildSuccess(m_pid);
              }),
              IsPosixErrorOkAndHolds(0));
}

TEST(RlimitTest, PrlimitUsesCallerCapToRaiseHardLimit) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(InInitialUserNamespace()));

  struct rlimit orig_rl = {};
  ASSERT_THAT(getrlimit(RLIMIT_NOFILE, &orig_rl), SyscallSucceeds());
  SKIP_IF(orig_rl.rlim_max < 2);
  const struct rlimit lower_rl = {
      std::min(orig_rl.rlim_cur, orig_rl.rlim_max - 1),
      orig_rl.rlim_max - 1,
  };

  // Subcase A: An unprivileged sibling thread can read limits via matching IDs
  // but cannot raise the shared hard limit through the privileged main TID.
  {
    ASSERT_THAT(setrlimit(RLIMIT_NOFILE, &lower_rl), SyscallSucceeds());
    auto restore = Cleanup([&] {
      EXPECT_THAT(setrlimit(RLIMIT_NOFILE, &orig_rl), SyscallSucceeds());
    });
    const pid_t main_tid = syscall(SYS_gettid);
    ScopedThread([&] {
      ASSERT_NO_ERRNO(DropPermittedCapability(CAP_SYS_RESOURCE));
      struct rlimit got = {};
      EXPECT_THAT(prlimit(main_tid, RLIMIT_NOFILE, nullptr, &got),
                  SyscallSucceeds());
      EXPECT_EQ(got.rlim_max, lower_rl.rlim_max);
      EXPECT_THAT(prlimit(main_tid, RLIMIT_NOFILE, &orig_rl, nullptr),
                  SyscallFailsWithErrno(EPERM));
    }).Join();
    struct rlimit got = {};
    EXPECT_THAT(getrlimit(RLIMIT_NOFILE, &got), SyscallSucceeds());
    EXPECT_EQ(got.rlim_max, lower_rl.rlim_max);
  }

  // Subcase B: A privileged caller in the initial user namespace can raise an
  // unprivileged target process's hard limit.
  EXPECT_THAT(
      InForkedProcess([&] {
        int ready[2] = {-1, -1};
        int done[2] = {-1, -1};
        TEST_PCHECK(pipe2(ready, O_CLOEXEC) == 0);
        TEST_PCHECK(pipe2(done, O_CLOEXEC) == 0);

        pid_t ot = fork();
        TEST_PCHECK(ot >= 0);
        if (ot == 0) {
          CloseFd(ready[0]);
          CloseFd(done[1]);
          TEST_CHECK_NO_ERRNO(DropPermittedCapability(CAP_SYS_RESOURCE));
          TEST_PCHECK(setrlimit(RLIMIT_NOFILE, &lower_rl) == 0);
          WritePipeByte(ready[1], 'R');
          CloseFd(ready[1]);
          char b = 0;
          TEST_PCHECK(ReadFd(done[0], &b, 1) == 0);
          CloseFd(done[0]);
          _exit(0);
        }

        CloseFd(ready[1]);
        CloseFd(done[0]);
        TEST_CHECK(ReadPipeByte(ready[0]) == 'R');
        CloseFd(ready[0]);

        struct rlimit old_rl = {};
        TEST_PCHECK(prlimit(ot, RLIMIT_NOFILE, &orig_rl, &old_rl) == 0);
        TEST_CHECK(old_rl.rlim_max == lower_rl.rlim_max);
        struct rlimit got = {};
        TEST_PCHECK(prlimit(ot, RLIMIT_NOFILE, nullptr, &got) == 0);
        TEST_CHECK(got.rlim_max == orig_rl.rlim_max);

        CloseFd(done[1]);
        WaitForChildSuccess(ot);
      }),
      IsPosixErrorOkAndHolds(0));
}

}  // namespace

}  // namespace testing
}  // namespace gvisor
