package wg

import "fmt"

// ManagerIface defines the WireGuard operations used by the rest of the app.
// The real Manager implements this; tests can provide a mock.
type ManagerIface interface {
	AddPeer(iface string, pc PeerConfig) error
	RemovePeer(iface, pubKey string) error
	Stats(iface string) ([]PeerStats, error)
	DevicePublicKey(iface string) (string, error)
	SetServerKey(iface, privKey string) error
	Close() error
}

// NewDegradedManager returns a no-op manager for when wgctrl is unavailable.
func NewDegradedManager(reason string) ManagerIface { return &degradedManager{reason: reason} }

// degradedManager is used when wgctrl is unavailable (no CAP_NET_ADMIN or interface down).
// All operations return errors but the server keeps running in read-only mode.
type degradedManager struct{ reason string }

func (d *degradedManager) AddPeer(_ string, _ PeerConfig) error        { return fmt.Errorf("wgctrl unavailable: %s", d.reason) }
func (d *degradedManager) RemovePeer(_, _ string) error                { return fmt.Errorf("wgctrl unavailable: %s", d.reason) }
func (d *degradedManager) Stats(_ string) ([]PeerStats, error)         { return nil, nil }
func (d *degradedManager) DevicePublicKey(_ string) (string, error)    { return "", fmt.Errorf("wgctrl unavailable: %s", d.reason) }
func (d *degradedManager) SetServerKey(_, _ string) error              { return fmt.Errorf("wgctrl unavailable: %s", d.reason) }
func (d *degradedManager) Close() error                                { return nil }
