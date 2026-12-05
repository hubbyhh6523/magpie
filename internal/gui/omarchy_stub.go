//go:build !nogui

package gui

var onBarIcon func(on bool)

func barIcon(w Windows) map[string]bool {
	return map[string]bool{"available": false, "on": false}
}
