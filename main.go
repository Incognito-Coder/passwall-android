package main

import (
	"os"

	"passwall-droid/internal/app"
)

// Overridden at build time via -ldflags in build.sh.
var (
	AppVersion       = "v1.2.9"
	DefaultGeoSource = "chocolate4u"
)

func main() {
	app.AppVersion = AppVersion
	app.DefaultGeoSource = DefaultGeoSource
	app.Run(os.Args)
}
