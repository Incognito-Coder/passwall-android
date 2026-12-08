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
