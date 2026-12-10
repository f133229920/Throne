//go:build !windows

package mqsteer

func Start([]byte, string) (func(), error) { return nil, nil }
