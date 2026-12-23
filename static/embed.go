package static

import "embed"

//go:embed index.html xterm/*
var Files embed.FS
