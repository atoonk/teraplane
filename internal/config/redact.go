package config

// Redacted is what an inline secret prints as after Redact: a value that
// still says the field is set, so the redacted text reads as a configuration
// and not as one with a key missing.
const Redacted = "<redacted>"

// Redact returns a deep copy with every inline secret replaced by Redacted,
// for a surface that shows configuration to a reader who may not hold the
// file: the status page. It covers exactly the fields BearsSecrets knows,
// and TestRedactCoversEveryInlineSecret walks the model so a secret added
// later cannot reach the page unredacted. *-file settings name a path and
// stay as they are.
func Redact(c *Config) *Config {
	if c == nil {
		return nil
	}
	out := c.Clone()
	for _, ifc := range out.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.Wireguard != nil && ifc.Wireguard.PrivateKey != "" {
			ifc.Wireguard.PrivateKey = Redacted
		}
		if ifc.Memif != nil && ifc.Memif.Secret != "" {
			ifc.Memif.Secret = Redacted
		}
	}
	for _, n := range out.Routing.BGP.neighborsAndGroups() {
		if n.MD5Key != "" {
			n.MD5Key = Redacted
		}
	}
	return out
}
