package config

import (
	"reflect"
	"slices"
	"strings"
)

// reloadable are the settings applied by a reload (SIGHUP); every other one
// needs a restart.
var reloadable = []string{"dlp.actions", "dlp.exempt_senders", "dlp.exempt_recipient_domains",
	"dlp.dry_run", "dlp.scan_internal", "rewrite.blocked_extensions"}

// RestartNeeded returns the settings (names only: values may be secrets) that
// differ between the running configuration and next and take effect only with
// a restart.
func RestartNeeded(running, next *Config) []string {
	var out []string
	var walk func(path string, a, b reflect.Value)
	walk = func(path string, a, b reflect.Value) {
		if slices.Contains(reloadable, path) {
			return
		}
		if a.Kind() == reflect.Struct {
			for i := range a.NumField() {
				name, _, _ := strings.Cut(a.Type().Field(i).Tag.Get("yaml"), ",")
				if name == "" || name == "-" {
					continue
				}
				if path != "" {
					name = path + "." + name
				}
				walk(name, a.Field(i), b.Field(i))
			}
			return
		}
		empty := (a.Kind() == reflect.Slice || a.Kind() == reflect.Map) && a.Len() == 0 && b.Len() == 0
		if !empty && !reflect.DeepEqual(a.Interface(), b.Interface()) {
			out = append(out, path)
		}
	}
	walk("", reflect.ValueOf(*running), reflect.ValueOf(*next))
	slices.Sort(out)
	return out
}
