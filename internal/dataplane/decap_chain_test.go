package dataplane

import "testing"

// A GSO super-frame never legitimately arrives as tunnel traffic: its ingress
// descriptor describes the OUTER packet, so decapsulating one would leave the
// graph carrying a chain whose GSO metadata points at the wrong bytes. All
// three decap classifiers refuse it and let it fall through to ordinary local
// delivery, which is chain-safe.
//
// The guard is three byte-identical copies (vxlan.go, gre.go, gre6.go) and had
// no test at any level. Each case first proves the packet WOULD be decapsulated
// without the descriptor, so a refusal for any other reason cannot make this
// pass vacuously.
func TestDecapRefusesSuperFrames(t *testing.T) {
	vxlanDP, _ := vxlanRig(t)
	greDP, _ := greRig(t)
	gre6DP, _ := gre6Rig(t)

	for _, tc := range []struct {
		name string
		is   func(*PacketBuffer, []byte) bool
		data []byte
	}{
		{
			"vxlan",
			vxlanDP.isVXLANArrival,
			vxlanArrival(vtepRemote, vtepLocal, testVNI,
				innerFrame([6]byte{2, 0xaa, 0, 0, 0, 1}, [6]byte{2, 0xbb, 0, 0, 0, 2}, 1)),
		},
		{
			"gre",
			greDP.isGREArrival,
			greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4),
		},
		{
			"gre6",
			gre6DP.isGRE6Arrival,
			gre6Arrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := &PacketBuffer{L3Off: EthHeaderLen, Length: uint16(len(tc.data))}
			if !tc.is(plain, tc.data) {
				t.Fatal("this arrival is not recognised as tunnel traffic at all; " +
					"the super-frame case below would prove nothing")
			}
			super := &PacketBuffer{L3Off: EthHeaderLen, Length: uint16(len(tc.data)), GSOType: 1}
			if tc.is(super, tc.data) {
				t.Error("super-frame accepted for decap: the graph would carry a chain " +
					"whose GSO descriptor describes the outer packet")
			}
		})
	}
}
