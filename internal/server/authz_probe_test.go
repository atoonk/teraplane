//go:build linux

package server

import (
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

var errNoSetpriv = errors.New("setpriv unavailable")

// runAsUID curls the socket as uid, returning "<status> <body>".
func runAsUID(t *testing.T, uid int, sock string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("setpriv"); err != nil {
		return "", errNoSetpriv
	}
	if _, err := exec.LookPath("curl"); err != nil {
		return "", errNoSetpriv
	}
	cmd := exec.Command("setpriv", "--reuid="+strconv.Itoa(uid),
		"--regid="+strconv.Itoa(uid), "--clear-groups",
		"curl", "-s", "-w", " %{http_code}", "--unix-socket", sock,
		"http://localhost/v1/status")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
