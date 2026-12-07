package config

// Every snippet published on the Mintlify interfaces page for `driver mlx5`
// and `driver dpdk` must parse and validate. These are the examples an
// operator copies before the hardware is in front of them, so a snippet that
// does not validate costs them a bring-up.

import "testing"

func TestPublishedDPDKExamplesParse(t *testing.T) {
	cases := map[string]string{
		"mlx5 queues and cores": `system { hostname r; }
interfaces {
    eno2 {
        driver mlx5;
        queues 16;
        cores [ 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 ];
        vlan 2043 { address 192.0.2.1/24; }
    }
}
routing { table main { } }`,

		"the three dpdk device forms": `system { hostname r; }
interfaces {
    eno2 { driver dpdk; queues 16; address 192.0.2.1/24; }

    wan0 { driver dpdk; queues 8; mac 02:00:00:00:00:01;
           dpdk { device 0000:01:00.0; devargs "rx_vec_en=0"; }
           address 198.51.100.1/24; }

    dv0  { driver dpdk;
           dpdk { device "net_af_packet0,iface=veth1"; }
           address 203.0.113.1/24; }
}
routing { table main { } }`,

		"the process-wide eal block": `system {
    hostname r;
    dpdk {
        hugepages off;
        memory 256;
        log-level "lib.eal:debug";
        eal-args [ "--socket-mem" "1024" ];
    }
}
interfaces {
    dv0 { driver dpdk; dpdk { device "net_af_packet0,iface=veth1"; } address 203.0.113.1/24; }
}
routing { table main { } }`,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse("docs.conf", text)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := Validate(c); err != nil {
				t.Fatalf("validate: %v", err)
			}
		})
	}
}
