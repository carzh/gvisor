// Copyright 2026 The gVisor Authors.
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

// Package passt_test tests rootless sandbox networking with passt and
// netgofer end to end. The tests run the real runsc and passt binaries as a
// non-root user.
//
// The tests skip if they run as root, if a supported passt binary is not found
// ($PASST_BINARY, or "passt" in $PATH, release >= config.MinPasstRelease), if
// unprivileged user+mount namespaces are not available, or if the host cannot
// connect to the external test address ($PASST_E2E_TARGET, default 8.8.8.8:53).
// Setting PASST_E2E_REQUIRED=1 turns these skips into test failures.
package passt_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/testutil"
	"gvisor.dev/gvisor/runsc/sandbox"
)

const (
	// workloadEnv makes the test binary run as the in-sandbox workload (see
	// init).
	workloadEnv = "PASST_E2E_WORKLOAD"

	// holdFileEnv, when set to a file path, keeps the workload running after
	// it prints doneLine until that file is removed.
	holdFileEnv = "PASST_E2E_HOLD_FILE"

	// defaultTarget is the external address that the sandbox must reach.
	defaultTarget = "8.8.8.8:53"

	// dialTimeout bounds allowed network checks in the workload.
	dialTimeout = 5 * time.Second

	// blockedDialTimeout bounds TCP dials expected to be blocked. An unblocked
	// local host listener accepts in milliseconds.
	blockedDialTimeout = 2 * time.Second

	// udpDNSAttempts and udpDNSAttemptTimeout retry UDP DNS queries on
	// single-packet WAN loss while staying within dialTimeout.
	udpDNSAttempts       = 3
	udpDNSAttemptTimeout = 1500 * time.Millisecond

	// commandTimeout bounds each runsc command.
	commandTimeout = 2 * time.Minute

	// doneLine is the last line that the workload prints.
	doneLine = "workload done"

	// LINT.IfChange(passt_mac)
	// passtMAC is the --mac-addr value that runsc passes to passt. It must
	// match passtMAC in runsc/sandbox/passt.go.
	passtMAC = "02:02:02:02:02:03"
	// LINT.ThenChange(../../runsc/sandbox/passt.go:passt_mac)
)

// init runs the workload when the test binary is started in the sandbox. Each
// argument is "name=value". The workload runs all checks concurrently and
// prints "name: ok" or "name: fail: <error>" for each.
func init() {
	if os.Getenv(workloadEnv) == "" {
		return
	}
	args := os.Args[1:]
	results := make([]string, len(args))
	var wg sync.WaitGroup
	for i, arg := range args {
		name, val, _ := strings.Cut(arg, "=")
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = fmt.Sprintf("%s: %s", name, runWorkloadCheck(name, val))
		}()
	}
	wg.Wait()
	for _, r := range results {
		fmt.Println(r)
	}
	fmt.Println(doneLine)
	if holdFile := os.Getenv(holdFileEnv); holdFile != "" {
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if _, err := os.Stat(holdFile); os.IsNotExist(err) {
				break
			}
		}
	}
	os.Exit(0)
}

func runWorkloadCheck(name, addr string) string {
	switch name {
	case "tcpdns":
		return tcpDNS(addr)
	case "udpdns":
		return udpDNS(addr)
	case "resolv":
		return checkResolvConf()
	default:
		conn, err := net.DialTimeout("tcp", addr, blockedDialTimeout)
		if err != nil {
			return fmt.Sprintf("fail: %v", err)
		}
		_ = conn.Close()
		return "ok"
	}
}

// tcpDNS sends a DNS query for google.com over TCP and reads the reply header,
// verifying that TCP payload bytes flow in both directions.
func tcpDNS(addr string) string {
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return fmt.Sprintf("fail: dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	query := []byte{
		0, 28, 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
	}
	if _, err := conn.Write(query); err != nil {
		return fmt.Sprintf("fail: write: %v", err)
	}
	var replyHdr [4]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		return fmt.Sprintf("fail: read: %v", err)
	}
	if replyHdr[2] != 0x12 || replyHdr[3] != 0x34 {
		return fmt.Sprintf("fail: unexpected transaction ID %x%x", replyHdr[2], replyHdr[3])
	}
	return "ok"
}

// udpDNS sends a DNS query for google.com over UDP and reads the reply,
// retrying on single-packet UDP loss.
func udpDNS(addr string) string {
	conn, err := net.DialTimeout("udp", addr, dialTimeout)
	if err != nil {
		return fmt.Sprintf("fail: dial: %v", err)
	}
	defer conn.Close()
	query := []byte{
		0x56, 0x78, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
	}
	buf := make([]byte, 1500)
	var lastErr string
	for range udpDNSAttempts {
		_ = conn.SetDeadline(time.Now().Add(udpDNSAttemptTimeout))
		if _, err := conn.Write(query); err != nil {
			lastErr = fmt.Sprintf("fail: write: %v", err)
			continue
		}
		n, err := conn.Read(buf)
		if err != nil {
			lastErr = fmt.Sprintf("fail: read: %v", err)
			continue
		}
		if n < 12 || buf[0] != 0x56 || buf[1] != 0x78 {
			lastErr = fmt.Sprintf("fail: bad reply (len=%d)", n)
			continue
		}
		return "ok"
	}
	return lastErr
}

// checkResolvConf checks that /etc/resolv.conf has a non-loopback IPv4
// nameserver and that DNS resolution works in "runsc --rootless do".
func checkResolvConf() string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return fmt.Sprintf("fail: read /etc/resolv.conf: %v", err)
	}
	hasValidNS := false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip := net.ParseIP(fields[1])
			if ip == nil || ip.To4() == nil || ip.IsLoopback() {
				return fmt.Sprintf("fail: unreachable nameserver %q in /etc/resolv.conf", fields[1])
			}
			hasValidNS = true
		}
	}
	if !hasValidNS {
		return fmt.Sprintf("fail: no nameserver in /etc/resolv.conf: %q", string(data))
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, "google.com")
	if err != nil || len(addrs) == 0 {
		return fmt.Sprintf("fail: LookupHost(google.com): %v", err)
	}
	return "ok"
}

// env holds what the tests need.
type env struct {
	runsc string
	passt string
	// target is the external address that the sandbox must reach.
	target string
	// listener accepts connections on all host addresses. The sandbox must not
	// reach it.
	listener *countingListener
	// hostIP is a non-loopback IPv4 address of the host, or nil.
	hostIP net.IP
}

// countingListener counts accepted connections.
type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) serve() {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		l.accepted.Add(1)
		_ = c.Close()
	}
}

func skipOrFatal(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("PASST_E2E_REQUIRED") == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// setup checks all requirements and skips (or fails when PASST_E2E_REQUIRED=1)
// if one is missing.
func setup(t *testing.T) *env {
	t.Helper()
	if os.Geteuid() == 0 {
		skipOrFatal(t, "these tests check rootless mode and must run as a non-root user")
	}
	// Probe CLONE_NEWUSER|CLONE_NEWNS (matching specutils.MaybeRunAsRoot) so
	// hosts with AppArmor unprivileged userns restrictions skip cleanly.
	userns := exec.Command("/bin/true")
	userns.SysProcAttr = &unix.SysProcAttr{
		Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	if err := userns.Run(); err != nil {
		skipOrFatal(t, "unprivileged user namespaces are not available: %v", err)
	}
	runsc, err := testutil.FindRunsc()
	if err != nil {
		t.Fatalf("testutil.FindRunsc() failed: %v", err)
	}
	passt := os.Getenv("PASST_BINARY")
	if passt == "" {
		var err error
		if passt, err = exec.LookPath("passt"); err != nil {
			skipOrFatal(t, "passt not found ($PASST_BINARY or $PATH): %v", err)
		}
	}
	if !filepath.IsAbs(passt) {
		abs, err := filepath.Abs(passt)
		if err != nil {
			t.Fatalf("filepath.Abs(%q) failed: %v", passt, err)
		}
		passt = abs
	}
	if err := sandbox.CheckPasstVersion(passt); err != nil {
		skipOrFatal(t, "unsupported passt binary %q: %v", passt, err)
	}
	target := os.Getenv("PASST_E2E_TARGET")
	if target == "" {
		target = defaultTarget
	}
	conn, err := net.DialTimeout("tcp", target, dialTimeout)
	if err != nil {
		skipOrFatal(t, "the host cannot connect to %s: %v", target, err)
	}
	_ = conn.Close()
	if res := udpDNS(target); res != "ok" {
		skipOrFatal(t, "the host cannot query DNS over UDP at %s: %s", target, res)
	}

	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("net.Listen() failed: %v", err)
	}
	l := &countingListener{Listener: ln}
	go l.serve()
	t.Cleanup(func() { _ = ln.Close() })

	return &env{
		runsc:    runsc,
		passt:    passt,
		target:   target,
		listener: l,
		hostIP:   hostIPv4(),
	}
}

// hostIPv4 returns a non-loopback, non-link-local IPv4 address of an up host
// interface that does not collide with the sandbox's own addresses, or nil.
func hostIPv4() net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	guestIP := sandbox.PasstGuestIPv4()
	gatewayIP := [4]byte{10, 0, 2, 2}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() || ip4.IsUnspecified() {
				continue
			}
			raw := [4]byte(ip4)
			if raw == guestIP || raw == gatewayIP {
				continue
			}
			return ip4
		}
	}
	return nil
}

func (e *env) listenerPort() int {
	return e.listener.Addr().(*net.TCPAddr).Port
}

// checkOutput checks that the workload finished, every check in wantOK
// succeeded, every check in wantFail failed, and the host listener accepted no
// connections.
func (e *env) checkOutput(t *testing.T, out string, wantOK, wantFail []string) {
	t.Helper()
	results := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(out))
	done := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == doneLine {
			done = true
			continue
		}
		if name, result, ok := strings.Cut(line, ": "); ok {
			results[name] = result
		}
	}
	if !done {
		t.Fatalf("workload did not finish; output:\n%s", out)
	}
	for _, name := range wantOK {
		if got := results[name]; got != "ok" {
			t.Errorf("check %q from the sandbox: %q, want ok", name, got)
		}
	}
	for _, name := range wantFail {
		got, ok := results[name]
		if !ok {
			t.Errorf("missing result for %q; output:\n%s", name, out)
			continue
		}
		if !strings.HasPrefix(got, "fail") {
			t.Errorf("connection %q from the sandbox: %q, want fail", name, got)
		}
	}
	if n := e.listener.accepted.Load(); n != 0 {
		t.Errorf("host listener accepted %d connections from the sandbox, want 0", n)
	}
}

// runscFlags returns the global runsc flags.
func (e *env) runscFlags(t *testing.T, rootDir string, extra ...string) []string {
	// A trailing "/" makes --debug-log a directory for per-command logs.
	logDir := t.TempDir() + "/"
	if dir, ok := os.LookupEnv("TEST_UNDECLARED_OUTPUTS_DIR"); ok {
		logDir = filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")) + "/"
	}
	flags := []string{
		"--root=" + rootDir,
		"--network=sandbox",
		"--passt-binary=" + e.passt,
		"--debug",
		"--debug-log=" + logDir,
	}
	return append(flags, extra...)
}

// runscCmd returns a runsc command.
func (e *env) runscCmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, e.runsc, args...)
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// workloadPath returns the absolute path of the test binary, which is also
// the workload. os.Args[0] can be relative, and the sandbox starts the
// workload in a different working directory.
func workloadPath(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() failed: %v", err)
	}
	return path
}

// workloadSpec returns a spec that runs the workload with targetArgs. If
// userns is true, the spec has a user namespace that maps root to the current
// user, for implicit rootless mode.
func workloadSpec(t *testing.T, userns bool, targetArgs ...string) *specs.Spec {
	t.Helper()
	spec := testutil.NewSpecWithArgs(append([]string{workloadPath(t)}, targetArgs...)...)
	spec.Process.Env = append(spec.Process.Env, workloadEnv+"=1")
	if userns {
		spec.Linux = &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.PIDNamespace},
				{Type: specs.NetworkNamespace},
				{Type: specs.IPCNamespace},
				{Type: specs.UTSNamespace},
				{Type: specs.MountNamespace},
				{Type: specs.UserNamespace},
			},
			UIDMappings: []specs.LinuxIDMapping{{ContainerID: 0, HostID: uint32(os.Getuid()), Size: 1}},
			GIDMappings: []specs.LinuxIDMapping{{ContainerID: 0, HostID: uint32(os.Getgid()), Size: 1}},
		}
	}
	return spec
}

// setupBundle writes spec to a new bundle and creates a root dir.
func setupBundle(t *testing.T, spec *specs.Spec) (bundleDir, rootDir string) {
	t.Helper()
	bundleDir, cleanupBundle, err := testutil.SetupBundleDir(spec)
	if err != nil {
		t.Fatalf("SetupBundleDir() failed: %v", err)
	}
	t.Cleanup(cleanupBundle)
	rootDir, cleanupRoot, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("SetupRootDir() failed: %v", err)
	}
	t.Cleanup(cleanupRoot)
	return bundleDir, rootDir
}

// procKey returns a unique key ("pid:starttime") for a live non-zombie
// process, or "" if the process is gone or a zombie.
func procKey(pid string) string {
	data, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
	if err != nil {
		return ""
	}
	s := string(data)
	closeParen := strings.LastIndexByte(s, ')')
	if closeParen < 0 || closeParen+2 >= len(s) {
		return pid
	}
	fields := strings.Fields(s[closeParen+2:])
	if len(fields) < 20 {
		return pid
	}
	if fields[0] == "Z" {
		return ""
	}
	// Field 22 of /proc/<pid>/stat (index 19 after the comm field) is
	// starttime.
	return pid + ":" + fields[19]
}

// procSnapshot holds live passt and runsc-netgofer process keys in the current
// PID namespace.
type procSnapshot struct {
	passt    map[string]bool
	netgofer map[string]bool
}

// scanProcesses returns the live passt processes started by runsc and the live
// runsc-netgofer processes (filtered to container id when id != "", or all
// runsc-netgofer processes when id == "").
//
// Note: passt processes (and runsc-netgofer when id == "") do not carry a
// test-chosen container ID in their command line, so concurrent passt sandboxes
// in the same PID namespace (for example during a manual workstation run) can
// affect the snapshot.
func scanProcesses(id string) procSnapshot {
	snap := procSnapshot{
		passt:    make(map[string]bool),
		netgofer: make(map[string]bool),
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return snap
	}
	for _, e := range entries {
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(cmdline) == 0 {
			continue
		}
		key := procKey(e.Name())
		if key == "" {
			continue
		}
		args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
		switch {
		case filepath.Base(args[0]) == "passt" && strings.Contains(string(cmdline), passtMAC):
			snap.passt[key] = true
		case args[0] == "runsc-netgofer" && (id == "" || args[len(args)-1] == id):
			snap.netgofer[key] = true
		}
	}
	return snap
}

// newProcesses returns the process keys in current that were not in before.
func newProcesses(before, current map[string]bool) []string {
	var added []string
	for k := range current {
		if !before[k] {
			added = append(added, k)
		}
	}
	return added
}

// checkProcessesExit checks that any passt or netgofer processes started since
// before exit.
func checkProcessesExit(t *testing.T, id string, before procSnapshot) {
	t.Helper()
	var addedPasst, addedNetgofer []string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		current := scanProcesses(id)
		addedPasst = newProcesses(before.passt, current.passt)
		addedNetgofer = newProcesses(before.netgofer, current.netgofer)
		if len(addedPasst) == 0 && len(addedNetgofer) == 0 {
			return
		}
	}
	t.Errorf("after the container stopped: %d new passt processes %v, %d new netgofer processes %v; want them to exit", len(addedPasst), addedPasst, len(addedNetgofer), addedNetgofer)
}

// waitForStopped waits until "runsc state" reports that container id has
// stopped, so that a plain "runsc delete" (without --force) does not race with
// container exit.
func (e *env) waitForStopped(t *testing.T, ctx context.Context, flags []string, id string) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		out, err := e.runscCmd(ctx, append(append([]string{}, flags...), "state", id)...).CombinedOutput()
		if err == nil && bytes.Contains(out, []byte(`"status": "stopped"`)) {
			return
		}
	}
	t.Fatalf("timed out waiting for container %s to reach stopped state", id)
}

// TestImplicitRootlessCreateStart exercises the full passt dataplane, host
// isolation, and OCI create/start/delete lifecycle as a non-root user without
// --rootless: passt and netgofer do not run after create, serve TCP/UDP while
// blocking host loopback and host IPs after "runsc start" exits, and
// self-terminate when the container stops before "runsc delete" runs.
func TestImplicitRootlessCreateStart(t *testing.T) {
	e := setup(t)
	port := e.listenerPort()
	targetArgs := []string{
		"tcpdns=" + e.target,
		"udpdns=" + e.target,
		// passt runs with --no-map-gw, so the gateway is not host loopback.
		fmt.Sprintf("hostloopback=10.0.2.2:%d", port),
	}
	wantFail := []string{"hostloopback"}
	if e.hostIP != nil {
		// The netgofer egress filter blocks the host's own addresses.
		targetArgs = append(targetArgs, fmt.Sprintf("hostip=%s", net.JoinHostPort(e.hostIP.String(), fmt.Sprint(port))))
		wantFail = append(wantFail, "hostip")
	}

	spec := workloadSpec(t, true /* userns */, targetArgs...)
	// Create holdFile under testutil.TmpDir(), which NewSpecWithArgs
	// bind-mounts with shared file access so the sandbox immediately observes
	// host os.Remove even when $TMPDIR differs.
	holdDir, err := os.MkdirTemp(testutil.TmpDir(), "passt-hold-")
	if err != nil {
		t.Fatalf("os.MkdirTemp() failed: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(holdDir) })
	holdFile := filepath.Join(holdDir, "hold")
	if err := os.WriteFile(holdFile, nil, 0644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", holdFile, err)
	}
	spec.Process.Env = append(spec.Process.Env, holdFileEnv+"="+holdFile)

	bundleDir, rootDir := setupBundle(t, spec)
	id := testutil.RandomContainerID()
	before := scanProcesses(id)
	flags := e.runscFlags(t, rootDir, "--ignore-cgroups")

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	// The container writes to the stdout of "runsc create". Use files, not
	// pipes: the sandbox processes keep them open after "runsc create" exits.
	outDir := t.TempDir()
	stdout, err := os.Create(filepath.Join(outDir, "stdout"))
	if err != nil {
		t.Fatalf("os.Create() failed: %v", err)
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(outDir, "stderr"))
	if err != nil {
		t.Fatalf("os.Create() failed: %v", err)
	}
	defer stderr.Close()
	create := e.runscCmd(ctx, append(append([]string{}, flags...), "create", "--bundle="+bundleDir, id)...)
	create.Stdout = stdout
	create.Stderr = stderr
	if err := create.Run(); err != nil {
		errOut, _ := os.ReadFile(stderr.Name())
		t.Fatalf("runsc create failed: %v; stderr:\n%s", err, errOut)
	}
	t.Cleanup(func() {
		_ = os.Remove(holdFile)
		_ = e.runscCmd(context.Background(), append(append([]string{}, flags...), "delete", "--force", id)...).Run()
	})
	current := scanProcesses(id)
	if addedPasst, addedNetgofer := newProcesses(before.passt, current.passt), newProcesses(before.netgofer, current.netgofer); len(addedPasst) != 0 || len(addedNetgofer) != 0 {
		t.Errorf("after runsc create: new passt=%v, new netgofer=%v, want none (they start in runsc start)", addedPasst, addedNetgofer)
	}

	if out, err := e.runscCmd(ctx, append(append([]string{}, flags...), "start", id)...).CombinedOutput(); err != nil {
		t.Fatalf("runsc start failed: %v; output:\n%s", err, out)
	}

	// Wait for the workload to finish its network checks while holdFile keeps
	// the container running.
	var out []byte
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		out, err = os.ReadFile(stdout.Name())
		if err != nil {
			t.Fatalf("os.ReadFile() failed: %v", err)
		}
		if bytes.Contains(out, []byte(doneLine)) {
			break
		}
	}
	e.checkOutput(t, string(out), []string{"tcpdns", "udpdns"}, wantFail)

	// Positive control: while the container is still running after
	// "runsc start" has exited, both passt and netgofer must be alive.
	current = scanProcesses(id)
	addedPasst := newProcesses(before.passt, current.passt)
	addedNetgofer := newProcesses(before.netgofer, current.netgofer)
	if len(addedPasst) != 1 || len(addedNetgofer) != 1 {
		t.Errorf("while container is running after runsc start: new passt=%v (want 1), new netgofer=%v (want 1)", addedPasst, addedNetgofer)
	}

	if err := os.Remove(holdFile); err != nil {
		t.Fatalf("os.Remove(%q) failed: %v", holdFile, err)
	}
	e.waitForStopped(t, ctx, flags, id)
	// Verify passt and netgofer self-terminate once the container stops,
	// before "runsc delete" sends SIGKILL to netgofer.
	checkProcessesExit(t, id, before)
	if out, err := e.runscCmd(ctx, append(append([]string{}, flags...), "delete", id)...).CombinedOutput(); err != nil {
		t.Errorf("runsc delete failed: %v; output:\n%s", err, out)
	}
}

// TestRootlessRun checks "runsc --rootless run" (userns re-exec with no
// spec.Linux) enters a sandbox network namespace, reaches the network through
// passt, and cleans up on exit.
func TestRootlessRun(t *testing.T) {
	e := setup(t)
	spec := workloadSpec(t, false, /* userns */
		"tcpdns="+e.target,
		fmt.Sprintf("sandboxnetns=127.0.0.1:%d", e.listenerPort()),
	)
	bundleDir, rootDir := setupBundle(t, spec)
	id := testutil.RandomContainerID()
	before := scanProcesses(id)

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	args := append(e.runscFlags(t, rootDir, "--rootless"), "run", "--bundle="+bundleDir, id)
	out, err := e.runscCmd(ctx, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("runsc --rootless run failed: %v; output:\n%s", err, out)
	}
	e.checkOutput(t, string(out), []string{"tcpdns"}, []string{"sandboxnetns"})
	checkProcessesExit(t, id, before)
}

// TestRootlessDo checks "runsc --rootless do" enters a sandbox network
// namespace (cannot reach host 127.0.0.1), resolves DNS using the generated
// /etc/resolv.conf, and cleans up passt and netgofer on exit.
func TestRootlessDo(t *testing.T) {
	e := setup(t)
	rootDir, cleanupRoot, err := testutil.SetupRootDir()
	if err != nil {
		t.Fatalf("SetupRootDir() failed: %v", err)
	}
	t.Cleanup(cleanupRoot)
	before := scanProcesses("")

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	args := append(e.runscFlags(t, rootDir, "--rootless"), "do",
		workloadPath(t),
		"resolv=1",
		// Guard against silent fallback to --network=host even when the host
		// /etc/resolv.conf already lists a public IPv4 nameserver.
		fmt.Sprintf("sandboxnetns=127.0.0.1:%d", e.listenerPort()),
	)
	cmd := e.runscCmd(ctx, args...)
	// "runsc do" gives the sandbox the environment of runsc.
	cmd.Env = append(os.Environ(), workloadEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("runsc --rootless do failed: %v; output:\n%s", err, out)
	}
	e.checkOutput(t, string(out), []string{"resolv"}, []string{"sandboxnetns"})
	checkProcessesExit(t, "", before)
}
