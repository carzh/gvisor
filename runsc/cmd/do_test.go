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

package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/gofer/net/egressfilter"
	"gvisor.dev/gvisor/runsc/sandbox"
)

func TestIDMapSlice(t *testing.T) {
	for _, tc := range []struct {
		input   string
		want    idMapSlice
		wantErr error
	}{
		{input: "0 1000 1", want: idMapSlice{{ContainerID: 0, HostID: 1000, Size: 1}}},
		{input: "2147483648 4294967294 1", want: idMapSlice{{ContainerID: 2147483648, HostID: 4294967294, Size: 1}}},
		{input: "0 0 4294967295", want: idMapSlice{{ContainerID: 0, HostID: 0, Size: 4294967295}}},
		{input: "0 1000 1,100 2000 10", want: idMapSlice{{ContainerID: 0, HostID: 1000, Size: 1}, {ContainerID: 100, HostID: 2000, Size: 10}}},
		{input: "foo 1000 1", wantErr: strconv.ErrSyntax},
		{input: "0 foo 1", wantErr: strconv.ErrSyntax},
		{input: "0 1000 foo", wantErr: strconv.ErrSyntax},
		{input: "-1 1000 1", wantErr: strconv.ErrSyntax},
		{input: "0 -1 1", wantErr: strconv.ErrSyntax},
		{input: "0 1000 -1", wantErr: strconv.ErrSyntax},
		{input: "4294967296 1000 1", wantErr: strconv.ErrRange},
		{input: "0 4294967296 1", wantErr: strconv.ErrRange},
		{input: "0 1000 4294967297", wantErr: strconv.ErrRange},
	} {
		t.Run(tc.input, func(t *testing.T) {
			var got idMapSlice
			if err := got.Set(tc.input); !errors.Is(err, tc.wantErr) {
				t.Errorf("Set(%q): got error %v, want %v", tc.input, err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Set(%q): unexpected mappings (-want +got):\n%s", tc.input, diff)
			}
		})
	}
}

func TestPasstResolvConf(t *testing.T) {
	hostAddrs := func() map[[4]byte]struct{} {
		return map[[4]byte]struct{}{{192, 168, 122, 1}: {}}
	}

	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{
			name: "loopback only falls back to 8.8.8.8 and drops search domain and options",
			in:   "# Dynamic resolv.conf\nnameserver 127.0.0.53\nnameserver 127.0.0.1\nsearch corp.example.com\ndomain corp.example.com\noptions edns0 trust-ad\n",
			want: "nameserver 8.8.8.8\n",
		},
		{
			name: "non-loopback ipv4 kept and ipv6 link-local host-ip and guest-ip skipped",
			in:   "nameserver ::1\nnameserver 169.254.169.254\nnameserver 192.168.122.1\nnameserver 10.0.2.15\nnameserver 1.1.1.1\nnameserver 8.8.4.4\n",
			want: "nameserver 1.1.1.1\nnameserver 8.8.4.4\n",
		},
		{
			name: "unspecified current-network multicast broadcast malformed and global ipv6 skipped",
			in:   "; comment\nnameserver\nnameserver not-an-ip\nnameserver 0.0.0.0\nnameserver 0.1.2.3\nnameserver 224.0.0.1\nnameserver 255.255.255.255\nnameserver 2001:4860:4860::8888\nnameserver ::ffff:127.0.0.1\n",
			want: "nameserver 8.8.8.8\n",
		},
		{
			name: "ipv4-mapped ipv6 tabs comments preserved and control chars dropped",
			in:   "  search a.example   b.example # comment\r\ndomain sub.example ; semi\nnameserver\t::ffff:1.1.1.1 # quad1\noptions ndots:2 # opt\nsearch bad\x00.example\noptions edns0\x7f\nnameserver 9.9.9.9\x01\nsortlist 130.155.160.0\n",
			want: "nameserver 1.1.1.1\nsearch a.example b.example\ndomain sub.example\noptions ndots:2\n",
		},
		{
			name: "empty input falls back to 8.8.8.8",
			in:   "",
			want: "nameserver 8.8.8.8\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := passtResolvConf(tc.in, hostAddrs); got != tc.want {
				t.Errorf("passtResolvConf() = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("host addresses read once and only for a candidate nameserver", func(t *testing.T) {
		calls := 0
		countingAddrs := func() map[[4]byte]struct{} {
			calls++
			return hostAddrs()
		}
		if got, want := passtResolvConf("nameserver 127.0.0.53\nnameserver 169.254.169.254\n", countingAddrs), "nameserver 8.8.8.8\n"; got != want {
			t.Errorf("passtResolvConf() = %q, want %q", got, want)
		}
		if calls != 0 {
			t.Errorf("readHostAddrs called %d times for non-candidate nameservers, want 0", calls)
		}
		if got, want := passtResolvConf("nameserver 192.168.122.1\nnameserver 1.1.1.1\nnameserver 8.8.4.4\n", countingAddrs), "nameserver 1.1.1.1\nnameserver 8.8.4.4\n"; got != want {
			t.Errorf("passtResolvConf() = %q, want %q", got, want)
		}
		if calls != 1 {
			t.Errorf("readHostAddrs called %d times, want 1", calls)
		}
	})

	t.Run("nil host address reader keeps static checks", func(t *testing.T) {
		if got, want := passtResolvConf("nameserver 127.0.0.1\nnameserver 192.168.122.1\n", nil), "nameserver 192.168.122.1\n"; got != want {
			t.Errorf("passtResolvConf() = %q, want %q", got, want)
		}
	})
}

// TestPasstNameserverMatchesEgressFilter checks that passtResolvConf keeps a
// nameserver if and only if it is not the sandbox's own eth0 IP and the
// netgofer egress filter allows DNS traffic to it.
func TestPasstNameserverMatchesEgressFilter(t *testing.T) {
	hostIP := [4]byte{192, 168, 122, 1}
	filter, err := egressfilter.New(egressfilter.Options{LocalAddrs: []net.IP{net.IP(hostIP[:])}})
	if err != nil {
		t.Fatalf("egressfilter.New() failed: %v", err)
	}
	hostAddrs := func() map[[4]byte]struct{} {
		return map[[4]byte]struct{}{hostIP: {}}
	}
	for _, ip4 := range [][4]byte{
		{0, 0, 0, 0}, {0, 1, 2, 3}, {1, 1, 1, 1}, {8, 8, 8, 8}, {10, 0, 2, 2},
		sandbox.PasstGuestIPv4(), {10, 1, 2, 3}, {127, 0, 0, 1}, {127, 0, 0, 53},
		{169, 254, 169, 254}, {172, 16, 0, 1}, {192, 168, 122, 1}, {224, 0, 0, 1},
		{239, 255, 255, 250}, {255, 255, 255, 255},
	} {
		// Include a distinct sentinel nameserver (9.9.9.9) so fallback to
		// 8.8.8.8 cannot mask whether 8.8.8.8 itself was accepted.
		ipStr := net.IP(ip4[:]).String()
		out := passtResolvConf(fmt.Sprintf("nameserver %s\nnameserver 9.9.9.9\n", ipStr), hostAddrs)
		got := strings.Contains(out, "nameserver "+ipStr+"\n")
		want := ip4 != sandbox.PasstGuestIPv4() && filter.Allows(tcpip.AddrFrom4(ip4), 53)
		if got != want {
			t.Errorf("nameserver %s: kept = %t, want %t (output %q)", ipStr, got, want, out)
		}
	}
}

func TestMountOverlaps(t *testing.T) {
	for _, tc := range []struct {
		dst    string
		target string
		want   bool
	}{
		{dst: "/", target: "/etc/resolv.conf", want: true},
		{dst: "/etc", target: "/etc/resolv.conf", want: true},
		{dst: "/etc/", target: "/etc/resolv.conf", want: true},
		{dst: "/etc/resolv.conf", target: "/etc/resolv.conf", want: true},
		{dst: "/etc//resolv.conf", target: "/etc/resolv.conf", want: true},
		{dst: "/etc/resolv.conf/sub", target: "/etc/resolv.conf", want: true},
		{dst: "/etc/resolv.conf.bak", target: "/etc/resolv.conf", want: false},
		{dst: "/etc/hosts", target: "/etc/resolv.conf", want: false},
		{dst: "/etcetera", target: "/etc/resolv.conf", want: false},
		{dst: "", target: "/etc/resolv.conf", want: false},
		{dst: "/run", target: "/run/systemd/resolve/stub-resolv.conf", want: true},
		{dst: "/run/systemd/resolve/stub-resolv.conf", target: "/run/systemd/resolve/stub-resolv.conf", want: true},
		{dst: "/run2", target: "/run/systemd/resolve/stub-resolv.conf", want: false},
	} {
		if got := mountOverlaps(tc.dst, tc.target); got != tc.want {
			t.Errorf("mountOverlaps(%q, %q) = %t, want %t", tc.dst, tc.target, got, tc.want)
		}
	}
}

func writeFakePasstScript(t *testing.T, name, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"passt %s\"\n  exit 0\nfi\nexit 1\n", version)
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", path, err)
	}
	return path
}

func TestSetupRootlessNet(t *testing.T) {
	passtBin := writeFakePasstScript(t, "passt", "2026_01_01.abcdef0")
	oldPasstBin := writeFakePasstScript(t, "old-passt", "2024_02_20.1e6f92b")

	rootWithResolv := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootWithResolv, "etc"), 0755); err != nil {
		t.Fatalf("os.MkdirAll() failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rootWithResolv, "etc", "resolv.conf"), []byte("nameserver 127.0.0.1\n"), 0644); err != nil {
		t.Fatalf("os.WriteFile() failed: %v", err)
	}

	t.Run("passt enabled adds netns writes stderr and cleans up 0644 resolv.conf", func(t *testing.T) {
		var stderr bytes.Buffer
		doCmd := &Do{errOut: &stderr}
		conf := &config.Config{
			Rootless:           true,
			Network:            config.NetworkSandbox,
			PasstBinary:        passtBin,
			NumNetworkChannels: 1,
		}
		spec := &specs.Spec{Root: &specs.Root{Path: rootWithResolv}}
		readCalled := false
		clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string {
			readCalled = true
			return "nameserver 127.0.0.1\n"
		})
		if err != nil {
			t.Fatalf("setupRootlessNet() failed: %v", err)
		}
		t.Cleanup(clean)
		if !readCalled {
			t.Error("readResolvConf was not called in passt mode")
		}
		if !strings.Contains(stderr.String(), "Using passt") {
			t.Errorf("stderr = %q, want passt notice", stderr.String())
		}
		if conf.Network != config.NetworkSandbox {
			t.Errorf("conf.Network = %v, want %v", conf.Network, config.NetworkSandbox)
		}
		if spec.Linux == nil || len(spec.Linux.Namespaces) != 1 || spec.Linux.Namespaces[0].Type != specs.NetworkNamespace || spec.Linux.Namespaces[0].Path != "" {
			t.Errorf("spec.Linux.Namespaces = %+v, want [{Type: NetworkNamespace, Path: \"\"}]", spec.Linux)
		}
		if len(spec.Mounts) != 1 || spec.Mounts[0].Destination != "/etc/resolv.conf" {
			t.Fatalf("spec.Mounts = %+v, want 1 mount for /etc/resolv.conf", spec.Mounts)
		}
		src := spec.Mounts[0].Source
		if !slices.Contains(spec.Mounts[0].Options, "ro") || !slices.Contains(spec.Mounts[0].Options, "nosuid") {
			t.Errorf("mount options = %v, want ro and nosuid", spec.Mounts[0].Options)
		}
		fi, err := os.Stat(src)
		if err != nil {
			t.Fatalf("os.Stat(%q) failed: %v", src, err)
		}
		if fi.Mode().Perm() != 0644 {
			t.Errorf("resolv.conf mode = %o, want 0644", fi.Mode().Perm())
		}
		parentInfo, err := os.Stat(filepath.Dir(src))
		if err != nil {
			t.Fatalf("os.Stat(parent) failed: %v", err)
		}
		if parentInfo.Mode().Perm() != 0700 {
			t.Errorf("temp dir mode = %o, want 0700", parentInfo.Mode().Perm())
		}
		gotResolv, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("os.ReadFile(%q) failed: %v", src, err)
		}
		if string(gotResolv) != "nameserver 8.8.8.8\n" {
			t.Errorf("resolv.conf = %q, want %q", gotResolv, "nameserver 8.8.8.8\n")
		}

		clean()
		if _, err := os.Stat(filepath.Dir(src)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("after clean(), temp dir stat err = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("quiet suppresses passt notice and host fallback warning", func(t *testing.T) {
		var stderr bytes.Buffer
		doCmd := &Do{quiet: true, errOut: &stderr}
		conf := &config.Config{
			Rootless:    true,
			Network:     config.NetworkSandbox,
			PasstBinary: passtBin,
		}
		clean, err := doCmd.setupRootlessNet(conf, &specs.Spec{Root: &specs.Root{Path: rootWithResolv}}, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string { return "" })
		if err != nil {
			t.Fatalf("setupRootlessNet(passt) failed: %v", err)
		}
		clean()
		if stderr.Len() != 0 {
			t.Errorf("stderr on passt startup with --quiet = %q, want empty", stderr.String())
		}

		fallbackConf := &config.Config{Rootless: true, Network: config.NetworkSandbox}
		missingDefault := func(*config.Config) (string, error) { return "", errors.New("passt missing") }
		clean, err = doCmd.setupRootlessNet(fallbackConf, &specs.Spec{}, missingDefault, sandbox.CheckPasstVersion, nil)
		if err != nil {
			t.Fatalf("setupRootlessNet(fallback) failed: %v", err)
		}
		clean()
		if stderr.Len() != 0 {
			t.Errorf("stderr on host fallback with --quiet = %q, want empty", stderr.String())
		}
	})

	t.Run("valid symlink resolv.conf is mounted unless volume overlaps target or symlink hops", func(t *testing.T) {
		symlinkRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(symlinkRoot, "etc"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(symlinkRoot, "var"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		stubDir := filepath.Join(symlinkRoot, "run", "systemd", "resolve")
		if err := os.MkdirAll(stubDir, 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(stubDir, "stub-resolv.conf"), []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}
		if err := os.Symlink("../run", filepath.Join(symlinkRoot, "var", "run")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(symlinkRoot, "etc", "resolv.conf")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}

		// Without conflicting user mounts (or with a non-overlapping sibling
		// mount), the generated resolv.conf is mounted.
		doCmd := &Do{quiet: true}
		conf := &config.Config{Rootless: true, Network: config.NetworkSandbox, PasstBinary: passtBin}
		for _, mounts := range [][]specs.Mount{
			nil,
			{{Source: "/host/other", Destination: "/run/other", Type: "bind"}},
		} {
			spec := &specs.Spec{Root: &specs.Root{Path: symlinkRoot}, Mounts: append([]specs.Mount{}, mounts...)}
			clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string { return "nameserver 127.0.0.53\n" })
			if err != nil {
				t.Fatalf("setupRootlessNet() failed: %v", err)
			}
			clean()
			if len(spec.Mounts) != len(mounts)+1 || spec.Mounts[len(spec.Mounts)-1].Destination != "/etc/resolv.conf" {
				t.Fatalf("spec.Mounts = %+v, want generated /etc/resolv.conf mount added", spec.Mounts)
			}
		}

		// User volumes covering /, /run, /var/run (symlink alias for /run), or
		// the resolved symlink target skip the mount.
		for _, dst := range []string{"/", "/run", "/var/run", "/var/run/systemd/resolve/stub-resolv.conf", "/run/systemd/resolve/stub-resolv.conf"} {
			t.Run("volume_"+dst, func(t *testing.T) {
				spec := &specs.Spec{
					Root:   &specs.Root{Path: symlinkRoot},
					Mounts: []specs.Mount{{Source: "/host/vol", Destination: dst, Type: "bind"}},
				}
				readCalled := false
				clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string {
					readCalled = true
					return "nameserver 1.1.1.1\n"
				})
				if err != nil {
					t.Fatalf("setupRootlessNet() failed: %v", err)
				}
				defer clean()
				if readCalled || len(spec.Mounts) != 1 {
					t.Errorf("dst=%q: readCalled=%t spec.Mounts=%+v, want user mount alone without reading resolv.conf", dst, readCalled, spec.Mounts)
				}
			})
		}

		// Multi-hop symlink (/etc/resolv.conf -> /var/run/nm.conf -> /run/nm.conf)
		// with user volume covering an intermediate hop (/var).
		multiHopRoot := t.TempDir()
		for _, dir := range []string{"etc", "var", "run"} {
			if err := os.MkdirAll(filepath.Join(multiHopRoot, dir), 0755); err != nil {
				t.Fatalf("os.MkdirAll(%q) failed: %v", dir, err)
			}
		}
		if err := os.WriteFile(filepath.Join(multiHopRoot, "run", "nm.conf"), []byte("nameserver 127.0.0.53\n"), 0644); err != nil {
			t.Fatalf("os.WriteFile() failed: %v", err)
		}
		if err := os.Symlink("/run", filepath.Join(multiHopRoot, "var", "run")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		if err := os.Symlink("/var/run/nm.conf", filepath.Join(multiHopRoot, "etc", "resolv.conf")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		spec := &specs.Spec{
			Root:   &specs.Root{Path: multiHopRoot},
			Mounts: []specs.Mount{{Source: "/host/var", Destination: "/var", Type: "bind"}},
		}
		readCalled := false
		clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string {
			readCalled = true
			return "nameserver 1.1.1.1\n"
		})
		if err != nil {
			t.Fatalf("setupRootlessNet(multi-hop) failed: %v", err)
		}
		defer clean()
		if readCalled || len(spec.Mounts) != 1 {
			t.Errorf("multi-hop /var mount: readCalled=%t spec.Mounts=%+v, want user mount alone", readCalled, spec.Mounts)
		}
	})

	t.Run("existing user resolv.conf mount is not shadowed", func(t *testing.T) {
		doCmd := &Do{quiet: true}
		conf := &config.Config{
			Rootless:    true,
			Network:     config.NetworkSandbox,
			PasstBinary: passtBin,
		}
		spec := &specs.Spec{
			Root:   &specs.Root{Path: rootWithResolv},
			Mounts: []specs.Mount{{Source: "/custom/resolv.conf", Destination: "/etc/resolv.conf", Type: "bind"}},
		}
		readCalled := false
		clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string {
			readCalled = true
			return "nameserver 1.1.1.1\n"
		})
		if err != nil {
			t.Fatalf("setupRootlessNet() failed: %v", err)
		}
		defer clean()
		if readCalled {
			t.Error("readResolvConf called despite user /etc/resolv.conf mount")
		}
		if len(spec.Mounts) != 1 || spec.Mounts[0].Source != "/custom/resolv.conf" {
			t.Errorf("spec.Mounts = %+v, want user mount preserved alone", spec.Mounts)
		}
	})

	t.Run("missing resolv.conf in rootfs skips bind mount without mutating rootfs", func(t *testing.T) {
		emptyRoot := t.TempDir()
		doCmd := &Do{quiet: true}
		conf := &config.Config{
			Rootless:    true,
			Network:     config.NetworkSandbox,
			PasstBinary: passtBin,
		}
		spec := &specs.Spec{Root: &specs.Root{Path: emptyRoot}}
		clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string { return "nameserver 1.1.1.1\n" })
		if err != nil {
			t.Fatalf("setupRootlessNet() failed: %v", err)
		}
		defer clean()
		if len(spec.Mounts) != 0 {
			t.Errorf("spec.Mounts = %+v, want empty when /etc/resolv.conf is absent in rootfs", spec.Mounts)
		}
		if _, err := os.Stat(filepath.Join(emptyRoot, "etc")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("emptyRoot/etc stat err = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("non-regular or dangling symlink resolv.conf in rootfs skips bind mount", func(t *testing.T) {
		dirRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dirRoot, "etc", "resolv.conf"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		danglingRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(danglingRoot, "etc"), 0755); err != nil {
			t.Fatalf("os.MkdirAll() failed: %v", err)
		}
		if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(danglingRoot, "etc", "resolv.conf")); err != nil {
			t.Fatalf("os.Symlink() failed: %v", err)
		}
		for _, root := range []string{dirRoot, danglingRoot} {
			doCmd := &Do{quiet: true}
			conf := &config.Config{
				Rootless:    true,
				Network:     config.NetworkSandbox,
				PasstBinary: passtBin,
			}
			spec := &specs.Spec{Root: &specs.Root{Path: root}}
			clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string { return "nameserver 1.1.1.1\n" })
			if err != nil {
				t.Fatalf("setupRootlessNet(%q) failed: %v", root, err)
			}
			clean()
			if len(spec.Mounts) != 0 {
				t.Errorf("root %q: spec.Mounts = %+v, want empty", root, spec.Mounts)
			}
		}
	})

	t.Run("erofs root keeps its own resolv.conf", func(t *testing.T) {
		doCmd := &Do{quiet: true, erofs: "/images/root.erofs"}
		conf := &config.Config{
			Rootless:    true,
			Network:     config.NetworkSandbox,
			PasstBinary: passtBin,
		}
		spec := &specs.Spec{}
		readCalled := false
		clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, func() string {
			readCalled = true
			return "nameserver 1.1.1.1\n"
		})
		if err != nil {
			t.Fatalf("setupRootlessNet() failed: %v", err)
		}
		defer clean()
		if readCalled || len(spec.Mounts) != 0 {
			t.Errorf("readCalled=%t spec.Mounts=%+v, want no host resolv.conf read and no mount", readCalled, spec.Mounts)
		}
		if spec.Linux == nil || len(spec.Linux.Namespaces) != 1 || spec.Linux.Namespaces[0].Type != specs.NetworkNamespace {
			t.Errorf("spec.Linux = %+v, want a new network namespace", spec.Linux)
		}
	})

	t.Run("missing or old default passt switches to valid host config with warning", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			resolve     func(*config.Config) (string, error)
			wantWarning string
		}{
			{
				name: "missing default passt",
				resolve: func(*config.Config) (string, error) {
					return "", errors.New("default passt not found")
				},
				wantWarning: "default passt not found",
			},
			{
				name: "old default passt",
				resolve: func(*config.Config) (string, error) {
					return oldPasstBin, nil
				},
				wantWarning: "2024_07_26 or newer",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				doCmd := &Do{errOut: &stderr}
				conf := &config.Config{
					Rootless:           true,
					Network:            config.NetworkSandbox,
					NumNetworkChannels: 1,
				}
				spec := &specs.Spec{Root: &specs.Root{Path: rootWithResolv}}
				readCalled := false
				clean, err := doCmd.setupRootlessNet(conf, spec, tc.resolve, sandbox.CheckPasstVersion, func() string {
					readCalled = true
					return "nameserver 1.1.1.1\n"
				})
				if err != nil {
					t.Fatalf("setupRootlessNet() failed: %v", err)
				}
				defer clean()
				if readCalled || len(spec.Mounts) != 0 || spec.Linux != nil {
					t.Errorf("readCalled=%t mounts=%+v linux=%+v, want no passt setup", readCalled, spec.Mounts, spec.Linux)
				}
				if conf.Network != config.NetworkHost {
					t.Errorf("conf.Network = %v, want %v", conf.Network, config.NetworkHost)
				}
				if err := conf.Validate(); err != nil {
					t.Errorf("conf.Validate() failed after fallback: %v", err)
				}
				if !strings.Contains(stderr.String(), tc.wantWarning) || !strings.Contains(stderr.String(), "switching to host") {
					t.Errorf("stderr = %q, want warning with %q and \"switching to host\"", stderr.String(), tc.wantWarning)
				}
				if strings.Contains(stderr.String(), "Using passt") {
					t.Errorf("stderr = %q, must not print \"Using passt\" on fallback", stderr.String())
				}
			})
		}
	})

	t.Run("explicit passt-binary error returns error instead of switching to host", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			bin     string
			wantErr string
		}{
			{name: "missing explicit binary", bin: filepath.Join(t.TempDir(), "missing-passt"), wantErr: "not an executable file"},
			{name: "old explicit binary", bin: oldPasstBin, wantErr: "2024_07_26 or newer"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				doCmd := &Do{errOut: &stderr}
				conf := &config.Config{
					Rootless:           true,
					Network:            config.NetworkSandbox,
					PasstBinary:        tc.bin,
					NumNetworkChannels: 1,
				}
				_, err := doCmd.setupRootlessNet(conf, &specs.Spec{}, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, nil)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("setupRootlessNet() = %v, want error containing %q", err, tc.wantErr)
				}
				if conf.Network != config.NetworkSandbox {
					t.Errorf("conf.Network = %v, want %v (must not switch to host)", conf.Network, config.NetworkSandbox)
				}
				if stderr.Len() != 0 {
					t.Errorf("stderr = %q, want empty on error", stderr.String())
				}
			})
		}
	})

	t.Run("conflicting or sandbox-only network flags return error instead of switching to host", func(t *testing.T) {
		missingDefault := func(*config.Config) (string, error) {
			return "", errors.New("default passt not found")
		}
		newFlagConf := func(t *testing.T, args ...string) *config.Config {
			t.Helper()
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			config.RegisterFlags(fs)
			if err := fs.Parse(args); err != nil {
				t.Fatalf("fs.Parse(%v) failed: %v", args, err)
			}
			conf, err := config.NewFromFlags(fs)
			if err != nil {
				t.Fatalf("config.NewFromFlags(%v) failed: %v", args, err)
			}
			return conf
		}
		for _, tc := range []struct {
			name    string
			conf    *config.Config
			resolve func(*config.Config) (string, error)
			wantErr string
		}{
			{
				name:    "explicit network=sandbox",
				conf:    newFlagConf(t, "--rootless", "--network=sandbox"),
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "netgofer",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, Netgofer: config.NetgoferModeProxy},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "cannot be combined with",
			},
			{
				name:    "proxy-path",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, NetworkProxyPath: "/run/p.sock"},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "cannot be combined with",
			},
			{
				name:    "xdp",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, XDP: config.XDP{Mode: config.XDPModeNS}},
				resolve: sandbox.ResolvePasstBinary,
				wantErr: "cannot be combined with",
			},
			{
				name:    "pause-external-networking",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, PauseExternalNetworking: true},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "qdisc=tbf",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, QDisc: config.QDiscTBF},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "pcap-log",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, PCAP: "/tmp/out.pcap"},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
			{
				name:    "log-packets",
				conf:    &config.Config{Rootless: true, Network: config.NetworkSandbox, LogPackets: true},
				resolve: missingDefault,
				wantErr: "default passt not found",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				doCmd := &Do{errOut: &stderr}
				_, err := doCmd.setupRootlessNet(tc.conf, &specs.Spec{}, tc.resolve, sandbox.CheckPasstVersion, nil)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("setupRootlessNet() = %v, want error containing %q", err, tc.wantErr)
				}
				if tc.conf.Network != config.NetworkSandbox {
					t.Errorf("conf.Network = %v, want %v (must not switch to host)", tc.conf.Network, config.NetworkSandbox)
				}
				if stderr.Len() != 0 {
					t.Errorf("stderr = %q, want empty on error", stderr.String())
				}
			})
		}
	})

	t.Run("network host is a no-op", func(t *testing.T) {
		var stderr bytes.Buffer
		doCmd := &Do{errOut: &stderr}
		conf := &config.Config{
			Rootless: true,
			Network:  config.NetworkHost,
		}
		spec := &specs.Spec{}
		clean, err := doCmd.setupRootlessNet(conf, spec, sandbox.ResolvePasstBinary, sandbox.CheckPasstVersion, nil)
		if err != nil {
			t.Fatalf("setupRootlessNet() failed: %v", err)
		}
		defer clean()
		if conf.Network != config.NetworkHost || stderr.Len() != 0 {
			t.Errorf("Network=%v stderr=%q, want NetworkHost and no output", conf.Network, stderr.String())
		}
	})
}
