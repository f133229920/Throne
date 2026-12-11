//go:build !windows

package mqbrowser

func Start([]byte) (func(), error) { return nil, nil }
func Release() {}
func RestoreStale() {}
