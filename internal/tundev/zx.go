package tundev

// ZX presents a Device to the zx2c4 wireguard-go fork the static driver runs
// on. The two forks' tun.Device interfaces have identical method sets; the only
// difference the type system sees is Events(), whose Event type is declared in
// each fork's own tun package. So ZX embeds the Device and replaces just that
// method (and Close, which must close the channel ZX hands out). Read, Write,
// MTU, Name, BatchSize, File and the dataplane side are the Device's.

import (
	"sync"

	zxtun "golang.zx2c4.com/wireguard/tun"
)

// ZX is a Device as the zx2c4 fork's tun.Device.
type ZX struct {
	*Device
	events chan zxtun.Event
	once   sync.Once
}

var _ zxtun.Device = (*ZX)(nil)

// NewZX wraps d. It reports EventUp at once, as New does for the other fork:
// the device is up for as long as the dataplane is.
func NewZX(d *Device) *ZX {
	z := &ZX{Device: d, events: make(chan zxtun.Event, 2)}
	z.events <- zxtun.EventUp
	return z
}

// Events implements the zx2c4 tun.Device.
func (z *ZX) Events() <-chan zxtun.Event { return z.events }

// Close closes the Device and the Events channel, as tun.Device requires.
func (z *ZX) Close() error {
	err := z.Device.Close()
	z.once.Do(func() { close(z.events) })
	return err
}
