package server

import (
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/modules/appusage"
)

// builtinModules returns compile-time GuardModules registered automatically at server boot.
func builtinModules() []modules.GuardModule {
	return []modules.GuardModule{
		appusage.New(),
	}
}
