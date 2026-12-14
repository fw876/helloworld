local m, s
local uci = require("luci.model.uci").cursor()

m = SimpleForm(
	"component_update",
	translate("Component Update"),
	translate("Check installed component versions and upgrade them online from the upstream release page.")
)
m.reset = false
m.submit = false

s = m:section(SimpleSection)
s.component_mirror = uci:get_first("shadowsocksr", "global", "component_mirror") or "direct"
s.template = "shadowsocksr/component"

return m
