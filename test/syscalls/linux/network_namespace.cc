// Copyright 2020 The gVisor Authors.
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

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

// Linux headers must follow <net/if.h> and <netinet/in.h> to avoid conflicting
// definitions.
#include <linux/capability.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netlink.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/ip_socket_test_util.h"
#include "test/syscalls/linux/iptables.h"
#include "test/syscalls/linux/socket_netlink_route_util.h"
#include "test/syscalls/linux/socket_netlink_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/socket_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {
namespace {

TEST(NetworkNamespaceTest, LoopbackExists) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));

    // TODO(gvisor.dev/issue/1833): Update this to test that only "lo" exists.
    ASSERT_NE(ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()), 0);
  });
}

// Under hostinet the root namespace is the host's network stack, but a child
// namespace gets a private netstack. Its only interface must be loopback and it
// must have no route to the host network.
TEST(NetworkNamespaceTest, HostinetChildHasOnlyLoopback) {
  SKIP_IF(!IsRunningWithHostinet());
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));

    struct if_nameindex* ifs = if_nameindex();
    ASSERT_NE(ifs, nullptr);
    int count = 0;
    for (struct if_nameindex* i = ifs; i->if_index != 0; ++i) {
      EXPECT_STREQ(i->if_name, "lo") << "unexpected interface " << i->if_name;
      ++count;
    }
    if_freenameindex(ifs);
    EXPECT_EQ(count, 1);

    // TEST-NET-1 (RFC 5737): nothing in the child can route to it.
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(1);
    ASSERT_EQ(inet_pton(AF_INET, "192.0.2.1", &addr.sin_addr), 1);
    FileDescriptor s =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
    EXPECT_THAT(connect(s.get(), AsSockAddr(&addr), sizeof(addr)),
                SyscallFailsWithErrno(ENETUNREACH));
  });
}

// Like Linux, a newly created network namespace starts with its loopback
// interface administratively DOWN. The application is responsible for bringing
// it up, after which it reports IFF_UP.
TEST(NetworkNamespaceTest, LoopbackStartsDown) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Non-root network namespaces are recreated from scratch on restore, so
  // interface state does not survive save/restore.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds;

  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));

    Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    EXPECT_EQ(lo.flags & IFF_UP, 0u)
        << "loopback should start down in a new network namespace";

    // The application can bring it up, just like on Linux.
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    EXPECT_NE(lo.flags & IFF_UP, 0u)
        << "loopback should be up after bringing it up";
  });
}

// Like Linux, the loopback interface of a new network namespace starts with no
// addresses; the kernel assigns 127.0.0.1/8 and ::1/128 when it is brought up.
TEST(NetworkNamespaceTest, LoopbackAddressesAddedOnUp) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Non-root network namespaces are recreated from scratch on restore, so
  // interface state does not survive save/restore.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds;

  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));

    struct sockaddr_in addr4 = {};
    addr4.sin_family = AF_INET;
    addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    struct sockaddr_in6 addr6 = {};
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = in6addr_loopback;

    Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    {
      // Linux can bind an unassigned IPv4 address before loopback first comes
      // up. Check the addresses assigned to the interface directly.
      struct ifaddrs* addrs;
      ASSERT_THAT(getifaddrs(&addrs), SyscallSucceeds());
      for (const auto* addr = addrs; addr; addr = addr->ifa_next) {
        if (addr->ifa_addr && lo.name == addr->ifa_name) {
          EXPECT_NE(addr->ifa_addr->sa_family, AF_INET);
        }
      }
      freeifaddrs(addrs);

      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&addr6), sizeof(addr6)),
                  SyscallFailsWithErrno(EADDRNOTAVAIL));
    }

    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    // Bringing it up assigns the default loopback addresses, just like Linux,
    // so binding to them now succeeds.
    {
      FileDescriptor s4 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s4.get(), AsSockAddr(&addr4), sizeof(addr4)),
                  SyscallSucceeds());
      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&addr6), sizeof(addr6)),
                  SyscallSucceeds());
    }

    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, 0, IFF_UP));

    // Linux removes IPv6 local addresses when an interface goes down, so ::1 is
    // no longer bindable. IPv4 loopback addresses remain assigned.
    {
      FileDescriptor s4 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s4.get(), AsSockAddr(&addr4), sizeof(addr4)),
                  SyscallSucceeds());
      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&addr6), sizeof(addr6)),
                  SyscallFailsWithErrno(EADDRNOTAVAIL));
    }

    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    // Bringing loopback up again recreates ::1.
    {
      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&addr6), sizeof(addr6)),
                  SyscallSucceeds());
    }
  });
}

// Like Linux, bringing an interface down flushes its IPv6 addresses and
// routes. Bringing it back up restores neither; only loopback's ::1 is
// recreated.
TEST(NetworkNamespaceTest, IPv6FlushedOnDown) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Non-root network namespaces are recreated from scratch on restore, so
  // interface state does not survive save/restore.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds;

  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));

    FileDescriptor nlsk =
        ASSERT_NO_ERRNO_AND_VALUE(NetlinkBoundSocket(NETLINK_ROUTE));

    Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    // A global IPv6 address (2001:db8::1) assigned to loopback.
    struct in6_addr global = {};
    global.s6_addr[0] = 0x20;
    global.s6_addr[1] = 0x01;
    global.s6_addr[2] = 0x0d;
    global.s6_addr[3] = 0xb8;
    global.s6_addr[15] = 0x01;

    struct sockaddr_in6 addr6 = {};
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = global;

    // keep_addr_on_down defaults to off: bringing the interface down flushes
    // the global address, and bringing it back up does not restore it.
    ASSERT_NO_ERRNO(LinkAddLocalAddr(nlsk, lo.index, AF_INET6,
                                     /*prefixlen=*/128, &global,
                                     sizeof(global)));
    {
      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&addr6), sizeof(addr6)),
                  SyscallSucceeds());
    }

    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, 0, IFF_UP));
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    {
      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&addr6), sizeof(addr6)),
                  SyscallFailsWithErrno(EADDRNOTAVAIL));
    }

    struct sockaddr_in6 loaddr6 = {};
    loaddr6.sin6_family = AF_INET6;
    loaddr6.sin6_addr = in6addr_loopback;

    // An extra route (2001:db8:1::/64) via loopback. Like Linux, bringing the
    // interface down flushes every IPv6 route through it.
    struct in6_addr extra = global;
    extra.s6_addr[5] = 0x01;
    extra.s6_addr[15] = 0x00;
    ASSERT_NO_ERRNO(AddUnicastRoute(lo.index, AF_INET6, /*prefixlen=*/64,
                                    &extra, sizeof(extra)));

    // Bringing the interface down also removes ::1.
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, 0, IFF_UP));
    {
      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&loaddr6), sizeof(loaddr6)),
                  SyscallFailsWithErrno(EADDRNOTAVAIL));
    }

    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    // Bringing loopback back up recreates ::1.
    {
      FileDescriptor s6 =
          ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
      EXPECT_THAT(bind(s6.get(), AsSockAddr(&loaddr6), sizeof(loaddr6)),
                  SyscallSucceeds());
    }

    // The extra route stays flushed after the interface comes back up.
    EXPECT_THAT(DelUnicastRoute(lo.index, AF_INET6, /*prefixlen=*/64, &extra,
                                sizeof(extra)),
                PosixErrorIs(ESRCH, ::testing::_));
  });
}

// Like Linux, an RTM_NEWLINK request with ifi_change == 0 sets every interface
// flag to its value in ifi_flags, and the kernel ignores the flags that
// userspace cannot change, such as IFF_LOOPBACK and IFF_RUNNING.
TEST(NetworkNamespaceTest, LinkChangeFlagsLikeLinux) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  // Non-root network namespaces are recreated from scratch on restore, so
  // interface state does not survive save/restore.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds;

  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));

    Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    ASSERT_EQ(lo.flags & IFF_UP, 0u);

    // ifi_change == 0 selects every flag, so ifi_flags == IFF_UP brings the
    // interface up.
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, 0));
    lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    EXPECT_NE(lo.flags & IFF_UP, 0u);

    // A request with ifi_flags == 0 and ifi_change == 0 changes no flag.
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, 0, 0));
    lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    EXPECT_NE(lo.flags & IFF_UP, 0u);

    // Writing back the flags that were read, without IFF_UP, takes the
    // interface down.
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, lo.flags & ~IFF_UP, ~0u));
    lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    EXPECT_EQ(lo.flags & IFF_UP, 0u);

    // Writing back the flags that were read, with IFF_UP, brings it up again.
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, lo.flags | IFF_UP, ~0u));
    lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    EXPECT_NE(lo.flags & IFF_UP, 0u);
  });
}

// The loopback interface of a network namespace stays UP, with the default
// loopback addresses, across save/restore.
//
// TODO(gvisor.dev/issue/4595): Also check that an interface that is DOWN stays
// DOWN, once non-root network namespaces are restored from their saved state.
TEST(NetworkNamespaceTest, LoopbackUpAcrossSave) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));

  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));

    Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    MaybeSave();

    // A restored network namespace gets a new network stack, so sockets that
    // exist across a save do not work after the restore
    // (gvisor.dev/issue/4595). Disable saves so that the sockets below use
    // the network stack of the restored namespace.
    const DisableSave ds;

    lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    EXPECT_NE(lo.flags & IFF_UP, 0u);

    struct sockaddr_in addr4 = {};
    addr4.sin_family = AF_INET;
    addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    FileDescriptor s4 =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
    EXPECT_THAT(bind(s4.get(), AsSockAddr(&addr4), sizeof(addr4)),
                SyscallSucceeds());

    struct sockaddr_in6 addr6 = {};
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = in6addr_loopback;
    FileDescriptor s6 =
        ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_STREAM, 0));
    EXPECT_THAT(bind(s6.get(), AsSockAddr(&addr6), sizeof(addr6)),
                SyscallSucceeds());
  });
}

TEST(NetworkNamespaceTest, Setns) {
  // TODO(b/267210840): Fix this tests for hostinet.
  SKIP_IF(IsRunningWithHostinet());

  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  struct stat st;
  uint64_t netns1, netns2, netns3;
  const FileDescriptor nsfd =
      ASSERT_NO_ERRNO_AND_VALUE(Open("/proc/thread-self/ns/net", O_RDONLY));

  ASSERT_THAT(stat("/proc/thread-self/ns/net", &st), SyscallSucceeds());
  netns1 = st.st_ino;

  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));
  ASSERT_THAT(stat("/proc/thread-self/ns/net", &st), SyscallSucceeds());
  netns2 = st.st_ino;
  EXPECT_NE(netns1, netns2);

  ASSERT_THAT(setns(nsfd.get(), CLONE_NEWNET), SyscallSucceedsWithValue(0));
  ASSERT_THAT(stat("/proc/thread-self/ns/net", &st), SyscallSucceeds());
  netns3 = st.st_ino;
  EXPECT_EQ(netns1, netns3);

  ASSERT_NE(ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()), 0);
}

TEST(NetworkNamespaceTest, BindMount) {
  // TODO(b/267210840): Fix this tests for hostinet.
  SKIP_IF(IsRunningWithHostinet());

  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  auto file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  ASSERT_THAT(
      mount("/proc/self/ns/net", file.path().c_str(), NULL, MS_BIND, NULL),
      SyscallSucceedsWithValue(0));

  const FileDescriptor nsfd =
      ASSERT_NO_ERRNO_AND_VALUE(Open(file.path().c_str(), O_RDONLY));
  ASSERT_THAT(umount2(file.path().c_str(), MNT_DETACH),
              SyscallSucceedsWithValue(0));
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));
  ASSERT_THAT(setns(nsfd.get(), CLONE_NEWNET), SyscallSucceedsWithValue(0));

  ASSERT_NE(ASSERT_NO_ERRNO_AND_VALUE(GetLoopbackIndex()), 0);
}

// Bind mount of an nsfs file with MS_REC and MS_SHARED, which pins the
// namespace.
TEST(NetworkNamespaceTest, RecursiveBindMount) {
  // TODO(b/267210840): Fix this test for hostinet.
  SKIP_IF(IsRunningWithHostinet());

  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  struct stat init_st;
  ASSERT_THAT(stat("/proc/thread-self/ns/net", &init_st), SyscallSucceeds());

  auto file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  struct stat ns_st = {};
  bool mounted = false;
  auto cleanup_mount = Cleanup([&] {
    if (mounted) {
      EXPECT_THAT(umount2(file.path().c_str(), MNT_DETACH),
                  SyscallSucceedsWithValue(0));
    }
  });

  ScopedThread mount_thread([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));
    ASSERT_THAT(stat("/proc/thread-self/ns/net", &ns_st), SyscallSucceeds());
    EXPECT_NE(ns_st.st_ino, init_st.st_ino);
    ASSERT_THAT(mount("/proc/thread-self/ns/net", file.path().c_str(), nullptr,
                      MS_BIND | MS_REC | MS_SHARED, nullptr),
                SyscallSucceedsWithValue(0));
    mounted = true;
  });
  mount_thread.Join();
  ASSERT_TRUE(mounted);

  struct stat bind_st;
  ASSERT_THAT(stat(file.path().c_str(), &bind_st), SyscallSucceeds());
  EXPECT_EQ(bind_st.st_dev, ns_st.st_dev);
  EXPECT_EQ(bind_st.st_ino, ns_st.st_ino);

  const FileDescriptor nsfd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(file.path().c_str(), O_RDONLY | O_CLOEXEC));
  cleanup_mount.Release()();

  ScopedThread([&] {
    ASSERT_THAT(setns(nsfd.get(), CLONE_NEWNET), SyscallSucceedsWithValue(0));

    struct stat st;
    ASSERT_THAT(stat("/proc/thread-self/ns/net", &st), SyscallSucceeds());
    EXPECT_EQ(st.st_ino, ns_st.st_ino);
  });
}

TEST(NetworkNamespaceTest, CloneNewNetWithCloneNewUserDoesNotNeedCapSysAdmin) {
  AutoCapability cap(CAP_SYS_ADMIN, false);
  ASSERT_THAT(unshare(CLONE_NEWNET), SyscallFailsWithErrno(EPERM));

  // Fork to avoid changing the user namespace of the original test process.
  ASSERT_THAT(
      InForkedProcess([&] {
        // Fails with EPERM because we don't have CAP_SYS_ADMIN.
        TEST_CHECK_ERRNO(syscall(SYS_unshare, CLONE_NEWNET), EPERM);
        // Succeeds because we also requested a new user namespace.
        TEST_CHECK_SUCCESS(syscall(SYS_unshare, CLONE_NEWUSER | CLONE_NEWNET));
        _exit(0);
      }),
      IsPosixErrorOkAndHolds(0));
}

// Reads the nat table info of the socket fd with the IPT_SO_GET_INFO or
// IP6T_SO_GET_INFO option name at level. Returns 0 or -1 with errno set, like
// getsockopt.
int GetNatInfo(int fd, int level, int name, struct ipt_getinfo* info) {
  *info = {};
  snprintf(info->name, sizeof(info->name), "%s", "nat");
  socklen_t len = sizeof(*info);
  return getsockopt(fd, level, name, info, &len);
}

// Returns whether the nat table is available to the socket fd. Linux may lack
// legacy iptables support, but gVisor always has the table.
bool HaveNatTable(int fd, int level, int name) {
  struct ipt_getinfo info;
  if (GetNatInfo(fd, level, name, &info) == 0) {
    return true;
  }
  EXPECT_FALSE(IsRunningOnGvisor()) << "getsockopt failed: " << strerror(errno);
  return false;
}

// Prepends an ACCEPT rule to the PREROUTING chain of the nat table used by the
// IPv4 socket fd.
void PrependNatAcceptRule(int fd) {
  struct ipt_getinfo info;
  ASSERT_THAT(GetNatInfo(fd, SOL_IP, IPT_SO_GET_INFO, &info),
              SyscallSucceeds());

  socklen_t entries_len = sizeof(struct ipt_get_entries) + info.size;
  std::vector<char> entries_buf(entries_len);
  auto* entries = reinterpret_cast<struct ipt_get_entries*>(entries_buf.data());
  snprintf(entries->name, sizeof(entries->name), "%s", "nat");
  entries->size = info.size;
  ASSERT_THAT(getsockopt(fd, SOL_IP, IPT_SO_GET_ENTRIES, entries, &entries_len),
              SyscallSucceeds());

  constexpr size_t kRuleSize =
      sizeof(struct ipt_entry) + sizeof(struct ipt_standard_target);
  std::vector<char> replace_buf(sizeof(struct ipt_replace) + kRuleSize +
                                info.size);
  auto* replace = reinterpret_cast<struct ipt_replace*>(replace_buf.data());
  snprintf(replace->name, sizeof(replace->name), "%s", "nat");
  replace->valid_hooks = info.valid_hooks;
  replace->num_entries = info.num_entries + 1;
  replace->size = kRuleSize + info.size;
  for (int h = 0; h < NF_IP_NUMHOOKS; h++) {
    if (info.valid_hooks & (1 << h)) {
      replace->hook_entry[h] = info.hook_entry[h] + kRuleSize;
      replace->underflow[h] = info.underflow[h] + kRuleSize;
    }
  }
  // The new rule starts the PREROUTING chain.
  replace->hook_entry[NF_IP_PRE_ROUTING] = 0;
  std::vector<struct xt_counters> counters(info.num_entries);
  replace->num_counters = info.num_entries;
  replace->counters = counters.data();

  char* rules = reinterpret_cast<char*>(replace->entries);
  auto* rule = reinterpret_cast<struct ipt_entry*>(rules);
  rule->target_offset = sizeof(struct ipt_entry);
  rule->next_offset = kRuleSize;
  auto* target = reinterpret_cast<struct ipt_standard_target*>(rule->elems);
  target->target.u.user.target_size = sizeof(*target);
  target->verdict = -NF_ACCEPT - 1;
  memcpy(rules + kRuleSize, entries->entrytable, info.size);

  ASSERT_THAT(
      setsockopt(fd, SOL_IP, IPT_SO_SET_REPLACE, replace, replace_buf.size()),
      SyscallSucceeds());
}

// A socket belongs to the network namespace that created it, as do sockets
// accepted from it. Options that report per-namespace defaults read that
// namespace, not the namespace of the calling thread.
TEST(NetworkNamespaceTest, SocketOptionsUseSocketNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Non-root network namespaces are recreated from scratch on restore.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds;

  FileDescriptor udp4, udp6, listener, client;
  bool have_nat4 = false, have_nat6 = false;
  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));
    Link lo = ASSERT_NO_ERRNO_AND_VALUE(LoopbackLink());
    ASSERT_NO_ERRNO(LinkChangeFlags(lo.index, IFF_UP, IFF_UP));

    udp4 = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
    udp6 = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET6, SOCK_DGRAM, 0));

    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addrlen = sizeof(addr);
    listener = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
    ASSERT_THAT(bind(listener.get(), AsSockAddr(&addr), addrlen),
                SyscallSucceeds());
    ASSERT_THAT(listen(listener.get(), 1), SyscallSucceeds());
    ASSERT_THAT(getsockname(listener.get(), AsSockAddr(&addr), &addrlen),
                SyscallSucceeds());
    client = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_STREAM, 0));
    ASSERT_THAT(connect(client.get(), AsSockAddr(&addr), addrlen),
                SyscallSucceeds());

    have_nat4 = HaveNatTable(udp4.get(), SOL_IP, IPT_SO_GET_INFO);
    have_nat6 = HaveNatTable(udp6.get(), SOL_IPV6, IP6T_SO_GET_INFO);
  });
  t.Join();
  ASSERT_FALSE(HasFatalFailure());

  // This thread is still in the original network namespace.
  FileDescriptor accepted =
      ASSERT_NO_ERRNO_AND_VALUE(Accept(listener.get(), nullptr, nullptr));

  constexpr int kDefaultTTL = 64;
  struct {
    int fd;
    int level;
    int name;
  } const opts[] = {
      {udp4.get(), SOL_IP, IP_TTL},
      {accepted.get(), SOL_IP, IP_TTL},
      {udp6.get(), SOL_IPV6, IPV6_UNICAST_HOPS},
  };
  for (const auto& opt : opts) {
    int v = 0;
    socklen_t len = sizeof(v);
    EXPECT_THAT(getsockopt(opt.fd, opt.level, opt.name, &v, &len),
                SyscallSucceeds());
    EXPECT_EQ(len, sizeof(v));
    EXPECT_EQ(v, kDefaultTTL);
  }

  // iptables options read the tables of the socket's namespace.
  struct {
    bool available;
    int fd;
    int level;
    int name;
  } const ipt_opts[] = {
      {have_nat4, udp4.get(), SOL_IP, IPT_SO_GET_INFO},
      {have_nat6, udp6.get(), SOL_IPV6, IP6T_SO_GET_INFO},
  };
  for (const auto& opt : ipt_opts) {
    if (!opt.available) {
      continue;
    }
    struct ipt_getinfo info;
    EXPECT_THAT(GetNatInfo(opt.fd, opt.level, opt.name, &info),
                SyscallSucceeds());
  }
}

// Changes to iptables through a socket apply to the tables of the socket's
// namespace, not the namespace of the calling thread.
TEST(NetworkNamespaceTest, IPTablesReplaceUsesSocketNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_NET_ADMIN)));
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // Non-root network namespaces are recreated from scratch on restore.
  // TODO(gvisor.dev/issue/4595): enable cooperative save tests.
  const DisableSave ds;

  FileDescriptor child;
  bool have_nat = false;
  ScopedThread t([&] {
    ASSERT_THAT(unshare(CLONE_NEWNET), SyscallSucceedsWithValue(0));
    child = ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
    have_nat = HaveNatTable(child.get(), SOL_IP, IPT_SO_GET_INFO);
  });
  t.Join();
  ASSERT_FALSE(HasFatalFailure());
  SKIP_IF(!have_nat);

  // This thread is still in the original network namespace. hostinet may not
  // expose its tables.
  FileDescriptor root =
      ASSERT_NO_ERRNO_AND_VALUE(Socket(AF_INET, SOCK_DGRAM, 0));
  struct ipt_getinfo root_before = {};
  const bool have_root_nat =
      GetNatInfo(root.get(), SOL_IP, IPT_SO_GET_INFO, &root_before) == 0;

  struct ipt_getinfo child_before = {};
  ASSERT_THAT(GetNatInfo(child.get(), SOL_IP, IPT_SO_GET_INFO, &child_before),
              SyscallSucceeds());
  ASSERT_NO_FATAL_FAILURE(PrependNatAcceptRule(child.get()));

  struct ipt_getinfo child_after = {};
  ASSERT_THAT(GetNatInfo(child.get(), SOL_IP, IPT_SO_GET_INFO, &child_after),
              SyscallSucceeds());
  EXPECT_EQ(child_after.num_entries, child_before.num_entries + 1);
  if (have_root_nat) {
    struct ipt_getinfo root_after = {};
    ASSERT_THAT(GetNatInfo(root.get(), SOL_IP, IPT_SO_GET_INFO, &root_after),
                SyscallSucceeds());
    EXPECT_EQ(root_after.num_entries, root_before.num_entries);
  }
}

// Socket options check capabilities in the user namespace that owns the
// socket's network namespace, not the namespace of the calling process.
TEST(NetworkNamespaceTest, SocketOptionCapabilitiesUseSocketNamespace) {
  constexpr int kMarkAllowed = 2;
  // hostinet sockets do not support SO_MARK.
  const bool hostinet = IsRunningWithHostinet();
  const struct sockaddr_un addr =
      ASSERT_NO_ERRNO_AND_VALUE(UniqueUnixAddr(false, AF_UNIX));
  const Cleanup unlink_addr([&] { unlink(addr.sun_path); });
  // Fork to avoid changing the namespaces of the original test process.
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    const int udp = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK_SUCCESS(udp);
    const int uds = socket(AF_UNIX, SOCK_DGRAM, 0);
    TEST_CHECK_SUCCESS(uds);
    // Overwriting a device binding needs CAP_NET_RAW.
    constexpr char kLoopback[] = "lo";
    if (!hostinet) {
      TEST_CHECK_SUCCESS(setsockopt(udp, SOL_SOCKET, SO_BINDTODEVICE, kLoopback,
                                    sizeof(kLoopback)));
    }

    // Sockets accepted from listener belong to the namespace of the connecting
    // socket.
    const int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_CHECK_SUCCESS(listener);
    TEST_CHECK_SUCCESS(bind(listener, AsSockAddr(&addr), sizeof(addr)));
    TEST_CHECK_SUCCESS(listen(listener, 2));
    const int old_conn = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_CHECK_SUCCESS(old_conn);

    // The process gets capabilities only in the new user namespace, which owns
    // the new network namespace.
    TEST_CHECK_SUCCESS(unshare(CLONE_NEWUSER | CLONE_NEWNET));

    // old_conn still belongs to the original namespace.
    TEST_CHECK_SUCCESS(connect(old_conn, AsSockAddr(&addr), sizeof(addr)));
    const int old_accepted = accept(listener, nullptr, nullptr);
    TEST_CHECK_SUCCESS(old_accepted);

    const int mark = 1;
    for (int fd : {udp, uds, old_accepted}) {
      if (fd == udp && hostinet) {
        continue;
      }
      if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) == 0) {
        _exit(kMarkAllowed);
      }
      TEST_CHECK(errno == EPERM);
    }
    if (!hostinet) {
      TEST_CHECK(setsockopt(udp, SOL_SOCKET, SO_BINDTODEVICE, kLoopback,
                            sizeof(kLoopback)) == -1 &&
                 errno == EPERM);
    }

    const int child_udp = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK_SUCCESS(child_udp);
    for (int i = 0; i < 2; i++) {
      TEST_CHECK_SUCCESS(setsockopt(child_udp, SOL_SOCKET, SO_BINDTODEVICE,
                                    kLoopback, sizeof(kLoopback)));
    }
    const int new_conn = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_CHECK_SUCCESS(new_conn);
    TEST_CHECK_SUCCESS(connect(new_conn, AsSockAddr(&addr), sizeof(addr)));
    const int new_accepted = accept(listener, nullptr, nullptr);
    TEST_CHECK_SUCCESS(new_accepted);
    for (int fd : {child_udp, new_accepted}) {
      TEST_CHECK_SUCCESS(
          setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)));
    }
    _exit(0);
  }));
  if (status == W_EXITCODE(kMarkAllowed, 0) &&
      GvisorPlatform() == Platform::kNative) {
    // Some kernels or cgroup policies allow SO_MARK without these capabilities.
    GTEST_SKIP() << "SO_MARK was allowed without CAP_NET_ADMIN or CAP_NET_RAW";
  }
  EXPECT_EQ(status, 0);
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
