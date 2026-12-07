package runner

import (
	"fmt"
	"os"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/geoip"
	"github.com/atoonk/teraplane/internal/secretfile"
)

// Geo-IP database loading (plan "Geo-IP matching"). The compiled table is a
// single immutable value SHARED by every worker through an atomic pointer, not
// per-worker state like the classifier: a country lookup has no per-worker
// mutable state, so one table serves all of them and a reload is one pointer
// swap fanned out with ExecEach.
//
// The reader (internal/geoip) is used only here, at load time. What the workers
// hold is the compiled dataplane.GeoTable.

// geoSet is the process-wide geo state: the current compiled table and the
// metadata `show geoip` reports.
type geoSet struct {
	table   *dataplane.GeoTable
	sources []geoip.Meta
	loadAt  time.Time
}

// buildGeo opens the configured databases and compiles the table. Returns nil
// when no geoip block is configured. Every failure is the operator's and names
// the file and the command that fetches it: a geo database is something they
// downloaded, and a router that was told to load one and cannot must say so at
// commit, not degrade silently.
func (r *Runner) buildGeo(cfg *config.Config) (*geoSet, error) {
	g := cfg.System.GeoIP
	if g == nil {
		return nil, nil
	}
	b := dataplane.NewGeoBuilder()
	add := func(kw, path string, want geoip.Kind) error {
		if path == "" {
			return nil
		}
		// Stat first for a clean "no such file", then open. The type check
		// matters as much as the existence one: geoip.Open on a FIFO would
		// block the commit that is loading it.
		fi, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("system geoip %s %s: %w "+
				"(run: teractl request geoip download)", kw, path, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("system geoip %s %s is a %s, not a regular file",
				kw, path, secretfile.Kind(fi.Mode()))
		}
		db, err := geoip.Open(path)
		if err != nil {
			return err
		}
		defer db.Close()
		// The keyword and the file's own database_type have to agree. The two
		// paths are easy to swap, and a swapped pair would otherwise be
		// silent: both files load, and every term then matches nothing.
		if k := db.Meta().Kind; !k.Answers(want) {
			if want == geoip.KindBoth {
				// Both keywords name this one file, but it only answers one
				// attribute. Blaming a swap here would send them the wrong way.
				return fmt.Errorf("system geoip names %s under both country-database and "+
					"asn-database, but it answers %s only (only an IPinfo database carries "+
					"both; otherwise drop the %s-database line or point it at its own file)",
					path, k, other(k))
			}
			return fmt.Errorf("system geoip %s %s answers %s, not %s "+
				"(the country-database and asn-database paths may be the wrong way round)",
				kw, path, k, want)
		}
		return b.AddDatabase(db, want)
	}
	// One file named under both keywords is the IPinfo posture: load it once
	// and take both attributes from it. Two different files each contribute
	// only what its own keyword asked for, so running DB-IP for countries and
	// IPinfo for AS numbers does not quietly blend two vendors' country data.
	if g.CountryDatabase != "" && g.CountryDatabase == g.ASNDatabase {
		if err := add("country-database/asn-database", g.CountryDatabase, geoip.KindBoth); err != nil {
			return nil, err
		}
	} else {
		if err := add("country-database", g.CountryDatabase, geoip.KindCountry); err != nil {
			return nil, err
		}
		if err := add("asn-database", g.ASNDatabase, geoip.KindASN); err != nil {
			return nil, err
		}
	}
	table := b.Build()
	return &geoSet{table: table, sources: table.Sources, loadAt: time.Now()}, nil
}

// other names the attribute a single-attribute file does NOT answer, for the
// "you named one file under both keywords" error.
func other(k geoip.Kind) string {
	if k == geoip.KindCountry {
		return "asn"
	}
	return "country"
}

// SetGeo recompiles the geo table from cfg and swaps it into every worker,
// live. A build failure leaves the running table in place and is returned, so
// a bad commit reverts cleanly. cfg with no geoip block clears the table.
func (r *Runner) SetGeo(cfg *config.Config) error {
	set, err := r.buildGeo(cfg)
	if err != nil {
		return err
	}
	var table *dataplane.GeoTable
	if set != nil {
		table = set.table
	}
	// Swap the workers onto the new table FIRST, then publish the metadata a
	// reader of Geo() sees. Published the other way round, `show geoip` could
	// report the new file's sources and counts for the instant before any
	// worker was actually forwarding against it.
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.SetGeoTable(table) })
	r.geo.Store(set)
	return nil
}

// Geo returns the process-wide geo state, nil when none is loaded.
func (r *Runner) Geo() *geoSet { return r.geo.Load() }

// Meta reports the loaded databases, for `show geoip`.
func (s *geoSet) Meta() []geoip.Meta {
	if s == nil {
		return nil
	}
	return s.sources
}

// Table is the compiled table, for the single-address `show geoip <ip>` path.
func (s *geoSet) Table() *dataplane.GeoTable {
	if s == nil {
		return nil
	}
	return s.table
}

// LoadedAt is when the table was compiled, so `show geoip` can report its age.
func (s *geoSet) LoadedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.loadAt
}

// Stats sums the geo counters across every worker.
func (r *Runner) GeoStats() dataplane.GeoStats {
	var total dataplane.GeoStats
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
		s := dp.GeoStats()
		total.Lookups += s.Lookups
		total.NoDB += s.NoDB
	})
	return total
}
