// Copyright 2023 The gVisor Authors.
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

// Package stack provides an implementation of plugin.PluginStack
// interface and an implementation of socket.Socket interface.
//
// It glues sentry interfaces with plugin netstack interfaces defined in cgo.
package stack

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/sentry/socket/plugin"
	"gvisor.dev/gvisor/pkg/sentry/socket/plugin/cgo"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	tcpipstack "gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Stack is a struct that interacts with third-party network stack.
// It implements inet.Stack and plugin.PluginStack.
//
// The Sentry does not read or change the configuration of the third-party
// stack. Methods that would do so fail with EACCES if they can return an error,
// and return zero values if they cannot. The stack reports no statistics.
type Stack struct {
	notifier *Notifier
}

// Socket creation, event registration/removal, and socket release must not
// run while stack.notifier.mu is held. checklocks cannot express these
// exclusions through a pointer-valued global.
var stack *Stack

// Init implements plugin.PluginStack.Init.
func (s *Stack) Init(args *plugin.InitStackArgs) error {
	if err := cgo.InitStack(args.InitStr, args.FDs); err != nil {
		return err
	}
	s.notifier = NewNotifier()
	stack = s
	return nil
}

// Interfaces implements inet.Stack.Interfaces.
func (s *Stack) Interfaces() map[int32]inet.Interface {
	// TODO: support Interfaces
	return make(map[int32]inet.Interface)
}

// InterfaceAddrs implements inet.Stack.InterfaceAddrs.
func (s *Stack) InterfaceAddrs() map[int32][]inet.InterfaceAddr {
	// TODO: support InterfaceAddrs
	return make(map[int32][]inet.InterfaceAddr)
}

// InterfaceIDs implements inet.Stack.InterfaceIDs.
func (s *Stack) InterfaceIDs() []int32 {
	// TODO: support InterfaceIDs
	return nil
}

// AddInterfaceAddr implements inet.Stack.AddInterfaceAddr.
func (s *Stack) AddInterfaceAddr(ctx context.Context, idx int32, addr inet.InterfaceAddr) error {
	return linuxerr.EACCES
}

// RemoveInterfaceAddr implements inet.Stack.RemoveInterfaceAddr.
func (s *Stack) RemoveInterfaceAddr(context.Context, int32, inet.InterfaceAddr) error {
	return linuxerr.EACCES
}

// RemoveInterface implements inet.Stack.RemoveInterface.
func (*Stack) RemoveInterface(context.Context, int32) error {
	return linuxerr.EACCES
}

// SetInterface implements inet.Stack.SetInterface.
func (*Stack) SetInterface(context.Context, *nlmsg.Message) *syserr.Error {
	return syserr.ErrPermissionDenied
}

// SupportsIPv6 implements Stack.SupportsIPv6.
func (s *Stack) SupportsIPv6() bool {
	return true
}

// MulticastGroups implements inet.Stack.MulticastGroups.
func (*Stack) MulticastGroups(int) map[int32][]inet.MulticastGroup {
	return nil
}

// IPv6KeepAddrOnDown implements inet.Stack.IPv6KeepAddrOnDown.
func (*Stack) IPv6KeepAddrOnDown() bool {
	return false
}

// SetIPv6KeepAddrOnDown implements inet.Stack.SetIPv6KeepAddrOnDown.
func (*Stack) SetIPv6KeepAddrOnDown(bool) error {
	return linuxerr.EACCES
}

// TCPReceiveBufferSize implements inet.Stack.TCPReceiveBufferSize.
//
// A write of tcp_rmem reads the sizes before it changes them.
func (*Stack) TCPReceiveBufferSize() (inet.TCPBufferSize, error) {
	return inet.TCPBufferSize{}, linuxerr.EACCES
}

// SetTCPReceiveBufferSize implements inet.Stack.SetTCPReceiveBufferSize.
func (*Stack) SetTCPReceiveBufferSize(inet.TCPBufferSize) error {
	return linuxerr.EACCES
}

// TCPSendBufferSize implements inet.Stack.TCPSendBufferSize.
//
// A write of tcp_wmem reads the sizes before it changes them.
func (*Stack) TCPSendBufferSize() (inet.TCPBufferSize, error) {
	return inet.TCPBufferSize{}, linuxerr.EACCES
}

// SetTCPSendBufferSize implements inet.Stack.SetTCPSendBufferSize.
func (*Stack) SetTCPSendBufferSize(inet.TCPBufferSize) error {
	return linuxerr.EACCES
}

// TCPSACKEnabled implements inet.Stack.TCPSACKEnabled.
func (*Stack) TCPSACKEnabled() (bool, error) {
	return false, linuxerr.EACCES
}

// SetTCPSACKEnabled implements inet.Stack.SetTCPSACKEnabled.
func (*Stack) SetTCPSACKEnabled(bool) error {
	return linuxerr.EACCES
}

// TCPRecovery implements inet.Stack.TCPRecovery.
func (*Stack) TCPRecovery() (inet.TCPLossRecovery, error) {
	return 0, linuxerr.EACCES
}

// SetTCPRecovery implements inet.Stack.SetTCPRecovery.
func (*Stack) SetTCPRecovery(inet.TCPLossRecovery) error {
	return linuxerr.EACCES
}

// Statistics implements inet.Stack.Statistics.
//
// The third-party stack does not report statistics.
func (*Stack) Statistics(any, string) error {
	return linuxerr.EOPNOTSUPP
}

// RouteTable implements inet.Stack.RouteTable.
func (*Stack) RouteTable() []inet.Route {
	return nil
}

// RemoveRoute implements inet.Stack.RemoveRoute.
func (*Stack) RemoveRoute(context.Context, *nlmsg.Message) *syserr.Error {
	return syserr.ErrPermissionDenied
}

// NewRoute implements inet.Stack.NewRoute.
func (*Stack) NewRoute(context.Context, *nlmsg.Message) *syserr.Error {
	return syserr.ErrPermissionDenied
}

// Pause implements inet.Stack.Pause.
func (*Stack) Pause() {}

// Resume implements inet.Stack.Resume.
func (*Stack) Resume() {}

// Restore implements inet.Stack.Restore.
func (*Stack) Restore() {}

// ResetConfig implements inet.Stack.ResetConfig.
func (*Stack) ResetConfig() {}

// Destroy implements inet.Stack.Destroy.
func (*Stack) Destroy() {
}

// RegisteredEndpoints implements inet.Stack.RegisteredEndpoints.
func (*Stack) RegisteredEndpoints() []tcpipstack.TransportEndpoint {
	return nil
}

// CleanupEndpoints implements inet.Stack.CleanupEndpoints.
func (*Stack) CleanupEndpoints() []tcpipstack.TransportEndpoint {
	return nil
}

// RestoreCleanupEndpoints implements inet.Stack.RestoreCleanupEndpoints.
func (*Stack) RestoreCleanupEndpoints([]tcpipstack.TransportEndpoint) {}

// Forwarding implements inet.Stack.Forwarding.
func (*Stack) Forwarding(tcpip.NetworkProtocolNumber) bool {
	return false
}

// SetForwarding implements inet.Stack.SetForwarding.
func (*Stack) SetForwarding(tcpip.NetworkProtocolNumber, bool) error {
	return linuxerr.EACCES
}

// GetAllowExternalLoopbackTraffic implements
// inet.Stack.GetAllowExternalLoopbackTraffic.
func (*Stack) GetAllowExternalLoopbackTraffic(tcpip.NetworkProtocolNumber) (bool, error) {
	return false, linuxerr.EACCES
}

// SetAllowExternalLoopbackTraffic implements
// inet.Stack.SetAllowExternalLoopbackTraffic.
func (*Stack) SetAllowExternalLoopbackTraffic(tcpip.NetworkProtocolNumber, bool) error {
	return linuxerr.EACCES
}

// PortRange implements inet.Stack.PortRange.
func (*Stack) PortRange() (uint16, uint16, error) {
	return 0, 0, linuxerr.EACCES
}

// SetPortRange implements inet.Stack.SetPortRange.
func (*Stack) SetPortRange(uint16, uint16) error {
	return linuxerr.EACCES
}

// Stats implements inet.Stack.Stats.
func (*Stack) Stats() tcpip.Stats {
	return tcpip.Stats{}.FillIn()
}

// SetRemoveConf implements inet.Stack.SetRemoveConf.
func (*Stack) SetRemoveConf(bool) {}

// GetRemoveConf implements inet.Stack.GetRemoveConf.
func (*Stack) GetRemoveConf() bool {
	return false
}

func init() {
	plugin.RegisterPluginStack(&Stack{})
}
