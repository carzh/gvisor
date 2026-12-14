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

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/console"
	"gvisor.dev/gvisor/runsc/container"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/gofer/net/egressfilter"
	"gvisor.dev/gvisor/runsc/sandbox"
	"gvisor.dev/gvisor/runsc/specutils"
)

var errNoDefaultInterface = errors.New("no default interface found")

// Do implements subcommands.Command for the "do" command. It sets up a simple
// sandbox and executes the command inside it. See Usage() for more details.
type Do struct {
	root    string
	cwd     string
	erofs   string
	ip      string
	quiet   bool
	overlay bool
	uidMap  idMapSlice
	gidMap  idMapSlice
	volumes volumes
	errOut  io.Writer

	// cached values for FetchSpec().
	spec *specs.Spec
	cid  string
}

// Name implements subcommands.Command.Name.
func (*Do) Name() string {
	return "do"
}

// Synopsis implements subcommands.Command.Synopsis.
func (*Do) Synopsis() string {
	return "Simplistic way to execute a command inside the sandbox. It's to be used for testing only."
}

// Usage implements subcommands.Command.Usage.
func (*Do) Usage() string {
	return `do [flags] <cmd> - runs a command.

This command starts a sandbox with host filesystem mounted inside as readonly,
with a writable tmpfs overlay on top of it. The given command is executed inside
the sandbox. It's to be used to quickly test applications without having to
install or run docker. It doesn't give nearly as many options and it's to be
used for testing only.
`
}

type idMapSlice []specs.LinuxIDMapping

// String implements flag.Value.String.
func (is *idMapSlice) String() string {
	idMappings := make([]string, 0, len(*is))
	for _, m := range *is {
		idMappings = append(idMappings, fmt.Sprintf("%d %d %d", m.ContainerID, m.HostID, m.Size))
	}
	return strings.Join(idMappings, ",")
}

// Get implements flag.Value.Get.
func (is *idMapSlice) Get() any {
	return is
}

// Set implements flag.Value.Set. Set(String()) should be idempotent.
func (is *idMapSlice) Set(s string) error {
	for _, idMap := range strings.Split(s, ",") {
		fs := strings.Fields(idMap)
		if len(fs) != 3 {
			return fmt.Errorf("invalid mapping: %s", idMap)
		}
		cid, err := strconv.ParseUint(fs[0], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid container ID in mapping %q: %w", idMap, err)
		}
		hid, err := strconv.ParseUint(fs[1], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid host ID in mapping %q: %w", idMap, err)
		}
		size, err := strconv.ParseUint(fs[2], 10, 32)
		if err != nil {
			return fmt.Errorf("invalid size in mapping %q: %w", idMap, err)
		}
		m := specs.LinuxIDMapping{
			ContainerID: uint32(cid),
			HostID:      uint32(hid),
			Size:        uint32(size),
		}
		*is = append(*is, m)
	}
	return nil
}

type volumes []string

// Set implements flag.Value.Get.
func (v *volumes) Set(value string) error {
	*v = append(*v, value)
	return nil
}

// Get implements flag.Value.Get.
func (v *volumes) Get() any {
	return v
}

// String implements flag.Value.String.
func (v *volumes) String() string {
	return strings.Join(*v, ",")
}

// SetFlags implements subcommands.Command.SetFlags.
func (c *Do) SetFlags(f *flag.FlagSet) {
	f.StringVar(&c.root, "root", "/", `path to the root directory, defaults to "/"`)
	f.StringVar(&c.cwd, "cwd", ".", "path to the current directory, defaults to the current directory")
	f.StringVar(&c.erofs, "erofs", "", "path to the erofs root image")
	f.StringVar(&c.ip, "ip", "192.168.10.2", "IPv4 address for the sandbox")
	f.BoolVar(&c.quiet, "quiet", false, "suppress runsc messages. Application output is still sent to stdout and stderr")
	f.BoolVar(&c.overlay, "force-overlay", true, "use an overlay. WARNING: disabling gives the command write access to the host")
	f.Var(&c.uidMap, "uid-map", "Add a user id mapping [ContainerID, HostID, Size]")
	f.Var(&c.gidMap, "gid-map", "Add a group id mapping [ContainerID, HostID, Size]")
	f.Var(&c.volumes, "volume", "Add a volume path SRC[:DST]. This option can be used multiple times to add several volumes.")
}

// FetchSpec implements util.SubCommand.FetchSpec.
func (c *Do) FetchSpec(conf *config.Config, f *flag.FlagSet) (string, *specs.Spec, error) {
	if c.spec != nil {
		return c.cid, c.spec, nil
	}

	hostname, err := os.Hostname()
	if err != nil {
		return "", nil, fmt.Errorf("error to retrieve hostname: %v", err)
	}

	// If c.overlay is set, then enable overlay.
	conf.Overlay = false // conf.Overlay is deprecated.
	if c.overlay {
		conf.Overlay2.Set("all:memory")
	} else {
		conf.Overlay2.Set("none")
	}
	absRoot, err := resolvePath(c.root)
	if err != nil {
		return "", nil, fmt.Errorf("error resolving root: %v", err)
	}
	absCwd, err := resolvePath(c.cwd)
	if err != nil {
		return "", nil, fmt.Errorf("error resolving current directory: %v", err)
	}

	c.cid = fmt.Sprintf("runsc-%06d", rand.Int31n(1000000))
	c.spec = &specs.Spec{
		Root: &specs.Root{
			Path: absRoot,
		},
		Process: &specs.Process{
			Cwd:          absCwd,
			Args:         f.Args(),
			Env:          os.Environ(),
			Capabilities: specutils.AllCapabilities(),
			Terminal:     console.StdioIsPty(),
		},
		Hostname: hostname,
	}
	if c.erofs != "" {
		c.spec.Annotations = map[string]string{
			"dev.gvisor.spec.rootfs.source":  c.erofs,
			"dev.gvisor.spec.rootfs.type":    "erofs",
			"dev.gvisor.spec.rootfs.overlay": "memory",
		}
	}
	for _, v := range c.volumes {
		parts := strings.SplitN(v, ":", 2)
		var src, dst string
		if len(parts) == 2 {
			src, dst = parts[0], parts[1]
		} else {
			src, dst = v, v
		}
		c.spec.Mounts = append(c.spec.Mounts, specs.Mount{
			Type:        "bind",
			Source:      src,
			Destination: dst,
		})
	}
	if c.uidMap != nil || c.gidMap != nil {
		addNamespace(c.spec, specs.LinuxNamespace{Type: specs.UserNamespace})
		c.spec.Linux.UIDMappings = c.uidMap
		c.spec.Linux.GIDMappings = c.gidMap
	}

	return c.cid, c.spec, nil
}

// Execute implements subcommands.Command.Execute.
func (c *Do) Execute(_ context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	if len(f.Args()) == 0 {
		f.Usage()
		return subcommands.ExitUsageError
	}

	conf := args[0].(*config.Config)
	waitStatus := args[1].(*unix.WaitStatus)

	if conf.Rootless {
		if err := specutils.MaybeRunAsRoot(); err != nil {
			return util.Errorf("Error executing inside namespace: %v", err)
		}
		// Execution will continue here if no more capabilities are needed...
	}

	cid, spec, err := c.FetchSpec(conf, f)
	if err != nil {
		return util.Errorf("FetchSpec failed: %v", err)
	}

	if conf.Network == config.NetworkNone {
		addNamespace(spec, specs.LinuxNamespace{Type: specs.NetworkNamespace})
	} else if conf.Rootless {
		clean, err := c.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary)
		if err != nil {
			return util.Errorf("Error setting up rootless network: %v", err)
		}
		defer clean()
	} else {
		switch clean, err := c.setupNet(cid, spec); err {
		case errNoDefaultInterface:
			log.Warningf("Network interface not found, using internal network")
			addNamespace(spec, specs.LinuxNamespace{Type: specs.NetworkNamespace})
			conf.Network = config.NetworkHost

		case nil:
			// Setup successful.
			defer clean()

		default:
			return util.Errorf("Error setting up network: %v", err)
		}
	}

	return startContainerAndWait(spec, conf, cid, waitStatus)
}

func addNamespace(spec *specs.Spec, ns specs.LinuxNamespace) {
	if spec.Linux == nil {
		spec.Linux = &specs.Linux{}
	}
	spec.Linux.Namespaces = append(spec.Linux.Namespaces, ns)
}

const maxResolvConfBytes = 64 << 10

// readResolvConf returns the contents of the regular file at path. If the file
// is longer than maxResolvConfBytes, it keeps only the complete lines within
// the limit, so that a cut directive (for example, a nameserver address
// missing its last digits) is not used.
func readResolvConf(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%q is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxResolvConfBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxResolvConfBytes {
		// The last line within the limit is complete only if the next
		// byte ends it.
		lastLineComplete := b[maxResolvConfBytes] == '\n'
		b = b[:maxResolvConfBytes]
		if !lastLineComplete {
			b = b[:bytes.LastIndexByte(b, '\n')+1]
		}
	}
	return string(b), nil
}

// mountCovers reports whether a mount at dst replaces target or an ancestor of
// target.
func mountCovers(dst, target string) bool {
	if dst == "" || target == "" {
		return false
	}
	dst = filepath.Clean(dst)
	target = filepath.Clean(target)
	return dst == "/" || dst == target || strings.HasPrefix(target, dst+"/")
}

// mountOverlaps reports whether a mount at dst covers, equals, or lies beneath
// target.
func mountOverlaps(dst, target string) bool {
	return mountCovers(dst, target) || mountCovers(target, dst)
}

func containerRelPath(cleanRoot, path string) (string, bool) {
	rel, err := filepath.Rel(cleanRoot, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return filepath.Join("/", rel), true
}

// mountsOverlapResolvConf reports whether any mount in mounts overlaps
// /etc/resolv.conf, finalTarget, or covers any intermediate symlink hop. It
// also reports true when an earlier mount covers the destination of a later
// mount, or a symlink on the way to it: the gofer installs mounts in order, so
// it resolves the later destination inside the earlier mount's source, where
// symlinks can redirect it to /etc. When root is non-empty, user mount
// destinations are checked both lexically and after symlink resolution inside
// root (treating resolution errors as overlapping).
func mountsOverlapResolvConf(mounts []specs.Mount, root string, symlinkHops []string, finalTarget string) bool {
	checkDst := func(dst string) bool {
		if mountOverlaps(dst, "/etc/resolv.conf") {
			return true
		}
		if finalTarget != "" && mountOverlaps(dst, finalTarget) {
			return true
		}
		for _, hop := range symlinkHops {
			if mountCovers(dst, hop) {
				return true
			}
		}
		return false
	}
	cleanRoot := ""
	if root != "" {
		cleanRoot = filepath.Clean(root)
	}
	// Lexical and resolved destinations of the mounts seen so far.
	var earlier []string
	for _, m := range mounts {
		if m.Destination == "" {
			continue
		}
		dsts := []string{m.Destination}
		var hops []string
		if cleanRoot != "" {
			resolved, symlinks, err := sandboxsetup.ResolveSymlinksWithHops(cleanRoot, m.Destination)
			if err != nil {
				return true
			}
			resolvedDst, ok := containerRelPath(cleanRoot, resolved)
			if !ok {
				return true
			}
			dsts = append(dsts, resolvedDst)
			hops = symlinks
		}
		for _, dst := range append(dsts, hops...) {
			for _, e := range earlier {
				if mountCovers(e, dst) {
					return true
				}
			}
		}
		for _, dst := range dsts {
			if checkDst(dst) {
				return true
			}
		}
		earlier = append(earlier, dsts...)
	}
	return false
}

// canFallbackToHost reports whether runsc --rootless do may switch
// conf.Network from NetworkSandbox to NetworkHost when default passt discovery
// or version checking fails. Explicit --network=sandbox, passt, or
// sandbox-only network flags must fail rather than downgrade or leave conf
// invalid.
func canFallbackToHost(conf *config.Config) bool {
	return !conf.IsFlagExplicitlySet("network") &&
		conf.PasstBinary == "" &&
		!conf.UseNetworkProxy() &&
		conf.XDP.Mode == config.XDPModeOff &&
		!conf.PauseExternalNetworking &&
		conf.QDisc != config.QDiscTBF &&
		conf.PCAP == "" &&
		!conf.LogPackets
}

func (c *Do) fallbackToHost(conf *config.Config, err error) (func(), error) {
	if !canFallbackToHost(conf) {
		return nil, err
	}
	c.notifySecurityWarning("*** Warning: %v; switching to host ***", err)
	conf.Network = config.NetworkHost
	return func() {}, nil
}

// setupRootlessNet configures rootless sandbox networking on conf and spec. It
// returns a cleanup function that removes any temporary files mounted into
// spec.
func (c *Do) setupRootlessNet(conf *config.Config, spec *specs.Spec, resolvePasst func(*config.Config) (string, error)) (func(), error) {
	if conf.Network != config.NetworkSandbox {
		return func() {}, nil
	}
	passtBin, err := resolvePasst(conf)
	if err != nil {
		return c.fallbackToHost(conf, err)
	}
	if err := sandbox.CheckPasstVersion(passtBin); err != nil {
		return c.fallbackToHost(conf, err)
	}
	c.notifyInfo("*** Using passt (%s) for rootless sandbox networking ***", passtBin)
	// passt and netgofer give the sandbox its network. The sandbox gets a new,
	// empty network namespace.
	addNamespace(spec, specs.LinuxNamespace{Type: specs.NetworkNamespace})
	if c.erofs != "" {
		// The image cannot get a new mount point if its /etc/resolv.conf
		// is a dangling symlink, so keep the image file.
		log.Infof("Skipping /etc/resolv.conf mount in passt mode: --erofs images keep their own /etc/resolv.conf")
		return func() {}, nil
	}
	if spec.Root == nil || !isHostRoot(spec.Root.Path) {
		// A root from --root keeps its own resolver configuration, which may
		// be meant for the sandbox (for example, a resolver started inside
		// it).
		log.Infof("Skipping /etc/resolv.conf mount in passt mode: the selected root keeps its own /etc/resolv.conf")
		return func() {}, nil
	}
	return mountPasstResolvConf(spec, "/")
}

// isHostRoot reports whether path is the host root directory.
func isHostRoot(path string) bool {
	p, err := filepath.EvalSymlinks(path)
	return err == nil && p == "/"
}

// mountPasstResolvConf adds a read-only mount of a filtered copy of root's
// /etc/resolv.conf (see passtResolvConf) to spec, unless user mounts could
// redirect the new mount or root has no regular file there.
func mountPasstResolvConf(spec *specs.Spec, root string) (func(), error) {
	resolved, symlinks, err := sandboxsetup.ResolveSymlinksWithHops(root, "/etc/resolv.conf")
	if err != nil {
		log.Warningf("Skipping /etc/resolv.conf mount in passt mode: resolving /etc/resolv.conf in %q: %v", root, err)
		return func() {}, nil
	}
	resolvedTarget, ok := containerRelPath(filepath.Clean(root), resolved)
	if !ok {
		log.Warningf("Skipping /etc/resolv.conf mount in passt mode: %q escapes root %q", resolved, root)
		return func() {}, nil
	}
	if mountsOverlapResolvConf(spec.Mounts, root, symlinks, resolvedTarget) {
		log.Infof("Skipping /etc/resolv.conf mount in passt mode: user mounts overlap %q or each other", resolvedTarget)
		return func() {}, nil
	}
	contents, err := readResolvConf(resolved)
	if err != nil {
		log.Warningf("Skipping /etc/resolv.conf mount in passt mode: %v", err)
		return func() {}, nil
	}
	return mountPrivateReadonlyFile("/etc/resolv.conf", passtResolvConf(contents, passtEgressFilter()), spec)
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return true
		}
	}
	return false
}

// passtEgressFilter returns the egress filter that netgofer uses in passt
// mode, or nil if the host interface addresses cannot be read. A nil filter
// allows no address.
func passtEgressFilter() *egressfilter.Filter {
	f, err := egressfilter.New(egressfilter.Options{})
	if err != nil {
		log.Warningf("Failed to read host interface addresses for resolv.conf filtering: %v", err)
		return nil
	}
	return f
}

// passtResolvConf builds /etc/resolv.conf contents for passt mode from
// hostResolvConf. It keeps IPv4 nameservers that are reachable from the
// sandbox (excluding the sandbox eth0 IP and addresses that filter rejects)
// along with search, domain, and options lines. When no nameserver remains, it
// falls back to plain "nameserver 8.8.8.8" without host search, domain, or
// options lines (for example, host options such as trust-ad assume a local
// trusted resolver).
func passtResolvConf(hostResolvConf string, filter *egressfilter.Filter) string {
	var nameservers []string
	var searchLines []string
	var optionLines []string
	for line := range strings.SplitSeq(hostResolvConf, "\n") {
		line = strings.TrimRight(line, "\r")
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		if hasControlChars(line) {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		sep := strings.IndexAny(trimmed, " \t")
		if sep < 0 {
			continue
		}
		directive := trimmed[:sep]
		rest := strings.TrimSpace(trimmed[sep+1:])
		if rest == "" {
			continue
		}
		switch directive {
		case "nameserver":
			token := rest
			if end := strings.IndexAny(rest, " \t"); end >= 0 {
				token = rest[:end]
			}
			addr, err := netip.ParseAddr(token)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || addr.As4() == sandbox.PasstGuestIPv4() || !filter.AllowsAddr(addr) {
				continue
			}
			nameservers = append(nameservers, "nameserver "+addr.String())
		case "search", "domain":
			searchLines = append(searchLines, directive+" "+strings.Join(strings.Fields(rest), " "))
		case "options":
			optionLines = append(optionLines, "options "+strings.Join(strings.Fields(rest), " "))
		}
	}
	if len(nameservers) == 0 {
		return "nameserver 8.8.8.8\n"
	}
	var b strings.Builder
	for _, ns := range nameservers {
		b.WriteString(ns)
		b.WriteByte('\n')
	}
	for _, s := range searchLines {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	for _, opt := range optionLines {
		b.WriteString(opt)
		b.WriteByte('\n')
	}
	return b.String()
}

func (c *Do) writeErr(format string, v ...any) {
	if c.quiet {
		return
	}
	w := c.errOut
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, format+"\n", v...)
}

func (c *Do) notifyInfo(format string, v ...any) {
	c.writeErr(format, v...)
	log.Infof(format, v...)
}

func (c *Do) notifySecurityWarning(format string, v ...any) {
	c.writeErr(format, v...)
	log.Warningf("SECURITY: "+format, v...)
}

func resolvePath(path string) (string, error) {
	var err error
	path, err = filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolving %q: %v", path, err)
	}
	path = filepath.Clean(path)
	if err := unix.Access(path, 0); err != nil {
		return "", fmt.Errorf("unable to access %q: %v", path, err)
	}
	return path, nil
}

// setupNet setups up the sandbox network, including the creation of a network
// namespace, and iptable rules to redirect the traffic. Returns a cleanup
// function to tear down the network. Returns errNoDefaultInterface when there
// is no network interface available to setup the network.
func (c *Do) setupNet(cid string, spec *specs.Spec) (func(), error) {
	dev, err := defaultDevice()
	if err != nil {
		return nil, errNoDefaultInterface
	}
	mtu, err := deviceMTU(dev)
	if err != nil {
		return nil, err
	}
	peerIP, err := calculatePeerIP(c.ip)
	if err != nil {
		return nil, err
	}
	veth, peer := deviceNames(cid)

	cmds := []string{
		fmt.Sprintf("ip link add %s mtu %v type veth peer name %s", veth, mtu, peer),

		// Setup device outside the namespace.
		fmt.Sprintf("ip addr add %s/24 dev %s", peerIP, peer),
		fmt.Sprintf("ip link set %s up", peer),

		// Setup device inside the namespace.
		fmt.Sprintf("ip netns add %s", cid),
		fmt.Sprintf("ip link set %s netns %s", veth, cid),
		fmt.Sprintf("ip netns exec %s ip addr add %s/24 dev %s", cid, c.ip, veth),
		fmt.Sprintf("ip netns exec %s ip link set %s up", cid, veth),
		fmt.Sprintf("ip netns exec %s ip link set lo up", cid),
		fmt.Sprintf("ip netns exec %s ip route add default via %s", cid, peerIP),

		// Enable network access.
		"sysctl -w net.ipv4.ip_forward=1",
		fmt.Sprintf("iptables -t nat -A POSTROUTING -s %s -o %s -m comment --comment runsc-%s -j MASQUERADE", c.ip, dev, peer),
		fmt.Sprintf("iptables -A FORWARD -i %s -o %s -j ACCEPT", dev, peer),
		fmt.Sprintf("iptables -A FORWARD -o %s -i %s -j ACCEPT", dev, peer),
	}

	for _, cmd := range cmds {
		log.Debugf("Run %q", cmd)
		args := strings.Split(cmd, " ")
		cmd := exec.Command(args[0], args[1:]...)
		if err := cmd.Run(); err != nil {
			c.cleanupNet(cid, dev, "")
			return nil, fmt.Errorf("failed to run %q: %v", cmd, err)
		}
	}

	tmpDir, err := os.MkdirTemp("", "runsc-do-net-")
	if err != nil {
		c.cleanupNet(cid, dev, "")
		return nil, err
	}
	hosts := fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s\n", c.ip, cid)
	for _, f := range []struct{ dest, content string }{
		{"/etc/resolv.conf", "nameserver 8.8.8.8\n"},
		{"/etc/hostname", cid + "\n"},
		{"/etc/hosts", hosts},
	} {
		if err := addPrivateReadonlyFile(tmpDir, f.dest, f.content, spec); err != nil {
			c.cleanupNet(cid, dev, tmpDir)
			return nil, err
		}
	}

	netns := specs.LinuxNamespace{
		Type: specs.NetworkNamespace,
		Path: filepath.Join("/var/run/netns", cid),
	}
	addNamespace(spec, netns)

	return func() { c.cleanupNet(cid, dev, tmpDir) }, nil
}

// cleanupNet tries to cleanup the network setup in setupNet.
//
// It may be called when setupNet is only partially complete, in which case it
// will cleanup as much as possible, logging warnings for the rest.
//
// Unfortunately none of this can be automatically cleaned up on process exit,
// we must do so explicitly.
func (c *Do) cleanupNet(cid, dev, tmpDir string) {
	_, peer := deviceNames(cid)

	cmds := []string{
		fmt.Sprintf("ip link delete %s", peer),
		fmt.Sprintf("ip netns delete %s", cid),
		fmt.Sprintf("iptables -t nat -D POSTROUTING -s %s -o %s -m comment --comment runsc-%s -j MASQUERADE", c.ip, dev, peer),
		fmt.Sprintf("iptables -D FORWARD -i %s -o %s -j ACCEPT", dev, peer),
		fmt.Sprintf("iptables -D FORWARD -o %s -i %s -j ACCEPT", dev, peer),
	}

	for _, cmd := range cmds {
		log.Debugf("Run %q", cmd)
		args := strings.Split(cmd, " ")
		c := exec.Command(args[0], args[1:]...)
		if err := c.Run(); err != nil {
			log.Warningf("Failed to run %q: %v", cmd, err)
		}
	}

	if tmpDir != "" {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Warningf("Failed to remove %q: %v", tmpDir, err)
		}
	}
}

func deviceNames(cid string) (string, string) {
	// Device name is limited to 15 letters.
	return "ve-" + cid, "vp-" + cid

}

func defaultDevice() (string, error) {
	out, err := exec.Command("ip", "route", "list", "default").CombinedOutput()
	if err != nil {
		return "", err
	}
	parts := strings.Split(string(out), " ")
	if len(parts) < 5 {
		return "", fmt.Errorf("malformed %q output: %q", "ip route list default", string(out))
	}
	return parts[4], nil
}

func deviceMTU(dev string) (int, error) {
	intf, err := net.InterfaceByName(dev)
	if err != nil {
		return 0, err
	}
	return intf.MTU, nil
}

func addPrivateReadonlyFile(tmpDir, dest, content string, spec *specs.Spec) error {
	src := filepath.Join(tmpDir, filepath.Base(dest))
	f, err := os.OpenFile(src, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	if err := f.Chmod(0644); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Source:      src,
		Destination: dest,
		Type:        "bind",
		Options:     []string{"ro", "nosuid", "nodev", "noexec"},
	})
	return nil
}

func mountPrivateReadonlyFile(dest, content string, spec *specs.Spec) (func(), error) {
	tmpDir, err := os.MkdirTemp("", "runsc-do-net-")
	if err != nil {
		return nil, err
	}
	clean := func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			log.Warningf("Failed to remove %q: %v", tmpDir, err)
		}
	}
	if err := addPrivateReadonlyFile(tmpDir, dest, content, spec); err != nil {
		clean()
		return nil, err
	}
	return clean, nil
}

func calculatePeerIP(ip string) (string, error) {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return "", fmt.Errorf("invalid IP format %q", ip)
	}
	n, err := strconv.Atoi(parts[3])
	if err != nil {
		return "", fmt.Errorf("invalid IP format %q: %v", ip, err)
	}
	n++
	if n > 255 {
		n = 1
	}
	return fmt.Sprintf("%s.%s.%s.%d", parts[0], parts[1], parts[2], n), nil
}

func startContainerAndWait(spec *specs.Spec, conf *config.Config, cid string, waitStatus *unix.WaitStatus) subcommands.ExitStatus {
	specutils.LogSpecDebug(spec, conf.OCISeccomp)

	out, err := json.Marshal(spec)
	if err != nil {
		return util.Errorf("Error to marshal spec: %v", err)
	}
	tmpDir, err := os.MkdirTemp("", "runsc-do")
	if err != nil {
		return util.Errorf("Error to create tmp dir: %v", err)
	}
	defer func() {
		specutils.UnmountNullNetNS(tmpDir)
		os.RemoveAll(tmpDir)
	}()

	log.Infof("Changing configuration RootDir to %q", tmpDir)
	conf.RootDir = tmpDir

	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgPath, out, 0755); err != nil {
		return util.Errorf("Error write spec: %v", err)
	}

	containerArgs := container.Args{
		ID:        cid,
		Spec:      spec,
		BundleDir: tmpDir,
		Attached:  true,
	}

	ct, err := container.New(conf, containerArgs)
	if err != nil {
		return util.Errorf("creating container: %v", err)
	}
	defer ct.Destroy()

	if err := ct.Start(conf); err != nil {
		return util.Errorf("starting container: %v", err)
	}

	// Forward signals to init in the container. Thus if we get SIGINT from
	// ^C, the container gracefully exit, and we can clean up.
	//
	// N.B. There is a still a window before this where a signal may kill
	// this process, skipping cleanup.
	stopForwarding := ct.ForwardSignals(0 /* pid */, spec.Process.Terminal /* fgProcess */)
	defer stopForwarding()

	ws, err := ct.Wait()
	if err != nil {
		return util.Errorf("waiting for container: %v", err)
	}

	*waitStatus = ws
	return subcommands.ExitSuccess
}
