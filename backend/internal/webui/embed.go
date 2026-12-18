package webui

import "embed"

//go:embed all:dist/app
var appDistFS embed.FS

//go:embed all:dist/admin
var adminDistFS embed.FS
