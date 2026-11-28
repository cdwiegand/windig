//go:build !windows

package sysdns

import "os"

// Servers returns the nameservers listed in /etc/resolv.conf.
func Servers() ([]string, error) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseResolvConf(f), nil
}
