// Command mkmmdb writes a small MMDB geo database from a text spec, so the
// end-to-end scenarios can exercise country and ASN policy against a real file
// without downloading a 130 MB monthly release.
//
//	mkmmdb -o country.mmdb -type Teraplane-Test-Country \
//	    203.0.113.0/24=RU 198.51.100.0/24=CA 2001:db8:2::/48=RU
//	mkmmdb -o asn.mmdb -type Teraplane-Test-ASN 203.0.113.0/24=AS64500
//
// A value starting with "AS" is an AS number; anything else is a two-letter
// country code. The database_type decides what the router thinks the file can
// answer, so it has to say "country" or "asn".
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/atoonk/teraplane/test/geoip/mmdbfix"
)

func main() {
	out := flag.String("o", "", "output file (required)")
	dbType := flag.String("type", "Teraplane-Test-Country", "database_type written into the file")
	epoch := flag.Int64("epoch", 1700000000, "build epoch the file reports")
	flag.Parse()
	if *out == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mkmmdb -o FILE [-type T] <prefix>=<RU|AS64500> ...")
		os.Exit(2)
	}

	var entries []mmdbfix.Entry
	for _, arg := range flag.Args() {
		pfx, val, ok := strings.Cut(arg, "=")
		if !ok {
			die("not a prefix=value pair: %s", arg)
		}
		p, err := netip.ParsePrefix(pfx)
		if err != nil {
			die("%s: %v", arg, err)
		}
		e := mmdbfix.Entry{Prefix: p}
		if strings.HasPrefix(strings.ToUpper(val), "AS") {
			n, err := strconv.ParseUint(val[2:], 10, 32)
			if err != nil {
				die("%s: not an AS number", arg)
			}
			e.ASN = uint32(n)
		} else {
			e.Country = strings.ToUpper(val)
		}
		entries = append(entries, e)
	}
	if err := mmdbfix.Write(*out, *dbType, *epoch, entries); err != nil {
		die("%v", err)
	}
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "mkmmdb: "+f+"\n", a...)
	os.Exit(1)
}
