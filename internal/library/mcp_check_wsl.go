package library

import "slices"

// A command that an agent in WSL starts runs in its distro: `node
// /home/me/tools/x.js` is a Linux program there, which on Windows is
// another node or none at all (loong on Discord: a server his agents in
// WSL start fine was checked on Windows, where it "exited (1)"). So the
// check starts a command where the agents given it start it: on this
// machine for its own agents, and in each distro whose agents have it.
// WSL is gone, so everything is checked here now.

// checkSides are where s's command is checked: "" for this machine. WSL is
// gone, so a distro's agents get no check of their own.
func checkSides(s *Server) []string {
	return []string{""}
}

// viaHub is whether the router gives s to agent id: the agent was given
// magpie's one entry in place of its servers (Applied, as sync wrote it),
// and s is among those behind it (inHub). The hub starts such a server
// on this machine (dialHub), wherever the agent runs, so a Windows command
// given to agents in WSL through the router (loong on Discord: `cmd /c
// D:\…`, `wsl -d ubuntu …`) is checked on Windows, not in their distro,
// where it was "not found". An agent the router can't be given, one with
// a `magpie` entry of its own, or magpie's own image server (given in its
// distro), still starts it itself. Read once a server has an agent in WSL;
// a library that can't be read is the agents' own sides, as before.
func viaHub(s *Server) func(id string) bool {
	no := func(string) bool { return false }
	if s.Hub == HubDirect {
		return no
	}
	l, err := readSaved()
	if err != nil || !l.MCPHub || l.server(HubEntry) != nil {
		return no
	}
	return func(id string) bool {
		a := l.Applied[id]
		return inHub(s, id) && a != nil && slices.Contains(a.MCP, HubEntry)
	}
}
