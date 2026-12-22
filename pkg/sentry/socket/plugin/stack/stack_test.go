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

package stack

import (
	"reflect"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

// TestConfigurationErrors checks that the methods that read or change the
// configuration of the stack fail with EACCES.
func TestConfigurationErrors(t *testing.T) {
	ctx := context.Background()
	var s inet.Stack = &Stack{}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"RemoveInterface", func() error { return s.RemoveInterface(ctx, 1) }},
		{"AddInterfaceAddr", func() error { return s.AddInterfaceAddr(ctx, 1, inet.InterfaceAddr{}) }},
		{"SetInterface", func() error { return s.SetInterface(ctx, nil).ToError() }},
		{"RemoveInterfaceAddr", func() error { return s.RemoveInterfaceAddr(ctx, 1, inet.InterfaceAddr{}) }},
		{"SetIPv6KeepAddrOnDown", func() error { return s.SetIPv6KeepAddrOnDown(true) }},
		{"TCPReceiveBufferSize", func() error {
			_, err := s.TCPReceiveBufferSize()
			return err
		}},
		{"SetTCPReceiveBufferSize", func() error { return s.SetTCPReceiveBufferSize(inet.TCPBufferSize{}) }},
		{"TCPSendBufferSize", func() error {
			_, err := s.TCPSendBufferSize()
			return err
		}},
		{"SetTCPSendBufferSize", func() error { return s.SetTCPSendBufferSize(inet.TCPBufferSize{}) }},
		{"TCPSACKEnabled", func() error {
			_, err := s.TCPSACKEnabled()
			return err
		}},
		{"SetTCPSACKEnabled", func() error { return s.SetTCPSACKEnabled(true) }},
		{"TCPRecovery", func() error {
			_, err := s.TCPRecovery()
			return err
		}},
		{"SetTCPRecovery", func() error { return s.SetTCPRecovery(inet.TCP_RACK_LOSS_DETECTION) }},
		{"RemoveRoute", func() error { return s.RemoveRoute(ctx, nil).ToError() }},
		{"NewRoute", func() error { return s.NewRoute(ctx, nil).ToError() }},
		{"SetForwardingIPv4", func() error { return s.SetForwarding(ipv4.ProtocolNumber, true) }},
		{"SetForwardingIPv6", func() error { return s.SetForwarding(ipv6.ProtocolNumber, true) }},
		{"GetAllowExternalLoopbackTraffic", func() error {
			_, err := s.GetAllowExternalLoopbackTraffic(ipv4.ProtocolNumber)
			return err
		}},
		{"SetAllowExternalLoopbackTraffic", func() error { return s.SetAllowExternalLoopbackTraffic(ipv4.ProtocolNumber, true) }},
		{"PortRange", func() error {
			_, _, err := s.PortRange()
			return err
		}},
		{"SetPortRange", func() error { return s.SetPortRange(40000, 50000) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !linuxerr.Equals(linuxerr.EACCES, err) {
				t.Errorf("got error %v, want %v", err, linuxerr.EACCES)
			}
		})
	}
}

// TestStatistics checks that the stack does not report statistics.
func TestStatistics(t *testing.T) {
	var s inet.Stack = &Stack{}
	for _, tc := range []struct {
		stat any
		arg  string
	}{
		{&inet.StatDev{}, "eth0"},
		{&inet.StatSNMPIP{}, "Ip"},
		{&inet.StatSNMPICMP{}, "Icmp"},
		{&inet.StatSNMPTCP{}, "Tcp"},
		{&inet.StatSNMPUDP{}, "Udp"},
		{&inet.StatSNMPUDPLite{}, "UdpLite"},
	} {
		if err := s.Statistics(tc.stat, tc.arg); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			t.Errorf("Statistics(%T, %q) got error %v, want %v", tc.stat, tc.arg, err, linuxerr.EOPNOTSUPP)
		}
		if !reflect.ValueOf(tc.stat).Elem().IsZero() {
			t.Errorf("Statistics(%T, %q) changed the statistics to %v", tc.stat, tc.arg, tc.stat)
		}
	}
}

// TestEmptyState checks the methods that cannot return an error.
func TestEmptyState(t *testing.T) {
	var s inet.Stack = &Stack{}
	s.SetRemoveConf(true)
	s.Pause()
	s.Resume()
	s.ResetConfig()
	s.Restore()
	s.RestoreCleanupEndpoints(nil)

	for _, protocol := range []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber} {
		if s.Forwarding(protocol) {
			t.Errorf("Forwarding(%d) = true, want false", protocol)
		}
	}
	for _, family := range []int{linux.AF_INET, linux.AF_INET6} {
		if got := s.MulticastGroups(family); len(got) != 0 {
			t.Errorf("MulticastGroups(%d) = %v, want no groups", family, got)
		}
	}
	if s.IPv6KeepAddrOnDown() {
		t.Errorf("IPv6KeepAddrOnDown() = true, want false")
	}
	if got := s.RouteTable(); len(got) != 0 {
		t.Errorf("RouteTable() = %v, want no routes", got)
	}
	if got := s.RegisteredEndpoints(); len(got) != 0 {
		t.Errorf("RegisteredEndpoints() = %v, want no endpoints", got)
	}
	if got := s.CleanupEndpoints(); len(got) != 0 {
		t.Errorf("CleanupEndpoints() = %v, want no endpoints", got)
	}
	if s.GetRemoveConf() {
		t.Errorf("GetRemoveConf() = true, want false")
	}
	if got := s.Stats().DroppedPackets.Value(); got != 0 {
		t.Errorf("Stats().DroppedPackets = %d, want 0", got)
	}
}
