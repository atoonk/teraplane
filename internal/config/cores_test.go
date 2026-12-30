package config

import "testing"

func TestAnyCores(t *testing.T) {
	bond := func(member, list []int) *Config {
		return &Config{Interfaces: map[string]*Interface{
			"bond0": {Bond: &BondConfig{Members: []string{"eth0"}}, Cores: list},
			"eth0":  {Driver: "mlx5", Cores: member}, "eth1": {Driver: "mlx5"}}}
	}
	if AnyCores(&Config{}) || AnyCores(bond(nil, nil)) {
		t.Error("a list where there is none")
	}
	if AnyCores(bond(nil, []int{4})) {
		t.Error("the list of a bond counts, but it places no worker")
	}
	if !AnyCores(bond([]int{4}, nil)) {
		t.Error("the list of a port does not count")
	}
}
