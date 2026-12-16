package web

import _ "embed"

// DashboardHTML holds the embedded Passwall web dashboard markup.
//
//go:embed dashboard.html
var DashboardHTML string

// DashboardCSS holds the embedded stylesheet served at /static/styles.css.
//
//go:embed static/styles.css
var DashboardCSS string

// DashboardJS holds the embedded ES5 client script served at /static/app.js.
//
//go:embed static/app.js
var DashboardJS string

// ManifestJSON holds the embedded PWA web app manifest.
//
//go:embed static/manifest.webmanifest
var ManifestJSON []byte

// FaviconICO holds the multi-resolution (16x16 + 32x32) favicon.
//
//go:embed static/favicon.ico
var FaviconICO []byte

// FaviconSVG holds the vector browser favicon.
//
//go:embed static/favicon.svg
var FaviconSVG string

// Icon192PNG holds the 192x192 PWA app icon.
//
//go:embed static/icon-192.png
var Icon192PNG []byte

// Icon512PNG holds the 512x512 PWA app icon.
//
//go:embed static/icon-512.png
var Icon512PNG []byte

// IconMaskable512PNG holds the 512x512 full-bleed maskable PWA icon.
//
//go:embed static/icon-maskable-512.png
var IconMaskable512PNG []byte

// AppleTouchIconPNG holds the 180x180 Apple touch home screen icon.
//
//go:embed static/apple-touch-icon.png
var AppleTouchIconPNG []byte
