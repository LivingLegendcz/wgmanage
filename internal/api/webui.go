package api

import (
	"net/http"

	"github.com/LivingLegendcz/wgmanage/internal/web"
)

func webUIHandler() http.Handler {
	return http.FileServer(web.FS())
}
