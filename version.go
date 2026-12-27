package rap

import (
	"runtime/debug"

	"github.com/0xcfff/rap/internal/document"
)

// FormatVersion is the apiVersion of the files this package reads and writes.
const FormatVersion = document.APIVersion

// version is set for releases with
// -ldflags "-X github.com/0xcfff/rap.version=v1.2.3".
var version string

// Version returns the version of the tool, or "devel" if it is unknown.
func Version() string {
	if version != "" {
		return version
	}
	const module = "github.com/0xcfff/rap"
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Path == module && info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version
		}
		for _, dep := range info.Deps {
			if dep.Path == module {
				return dep.Version
			}
		}
	}
	return "devel"
}
