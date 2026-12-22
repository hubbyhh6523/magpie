package provider

// PLUGIN-SERVED (see AGENTS.md): Qoder ("qoder") and Qoder CN
// ("qoder-cn") are retired built-in subscriptions, served by their
// plugin alone, @magpie-community/opencode-qoder-auth
// (provider.BuiltinRetired). Their sign-ins, models, requests and usage
// are the plugin's. This fork removed the built-in Qoder code and its
// mover's account carrying with it, so the mover here only names the
// plugin: there are no built-in accounts left for it to carry, and a
// sign-in handed back stays with the plugin.

func init() {
	for _, id := range []string{"qoder", QoderCNID} {
		movers[id] = &mover{
			pkg:    "@magpie-community/opencode-qoder-auth",
			min:    "0.2.110", // 0.2.110: a renewal whose lock fails renews nothing instead of spending the refresh token again (plugins#2156)
			agents: []string{id},
			out: func() ([]Moving, error) {
				return nil, nil
			},
			back: func(ls []savedLogin, user string, auth map[string]any) ([]savedLogin, string, error) {
				return nil, "", errStays
			},
		}
	}
}
