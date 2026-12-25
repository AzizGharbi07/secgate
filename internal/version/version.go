package version

// Version, Commit, and Date are overridden at link time via -ldflags for release builds.
var (
	Version = "0.1.0"
	Commit  = "dev"
	Date    = "unknown"
)
