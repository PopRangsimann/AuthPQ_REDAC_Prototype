package rpc

import (
	"time"

	"authpq-redac/internal/payload"
	"authpq-redac/internal/roles"
	"authpq-redac/internal/transport"
)

// Loopback serves every member (with its payload store) and every other store on its own
// 127.0.0.1 port in this process, and hands out remote clients: every call the VPS and the
// coordinators make crosses TCP and CBOR, while tests can still reach the member objects.
// Its Network method is a cluster.Options.Network.
type Loopback struct {
	MaxFrame uint32
	Timeout  time.Duration

	servers []*transport.Server
	clients []*transport.Client
}

func (lb *Loopback) serve(register func(*transport.Server)) (*transport.Client, error) {
	s := transport.NewServer(lb.MaxFrame)
	register(s)
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	c := transport.NewClient(addr, lb.MaxFrame)
	lb.servers = append(lb.servers, s)
	lb.clients = append(lb.clients, c)
	return c, nil
}

// Network serves members[k-1] and its store (stores[k-1]) on one port each, and each remaining
// store (the ledger sidecars') on its own port.
func (lb *Loopback) Network(members []*roles.Member, stores []payload.Store) ([]roles.Peer, []payload.Store, func(), error) {
	var peers []roles.Peer
	var remote []payload.Store
	for i, st := range stores {
		var c *transport.Client
		var err error
		if i < len(members) {
			m := members[i]
			c, err = lb.serve(func(s *transport.Server) { ServeMember(s, m); ServeStore(s, st) })
			if err == nil {
				peers = append(peers, RemotePeer{C: c, Timeout: lb.Timeout})
			}
		} else {
			c, err = lb.serve(func(s *transport.Server) { ServeStore(s, st) })
		}
		if err != nil {
			lb.Close()
			return nil, nil, nil, err
		}
		remote = append(remote, &RemoteStore{C: c, Timeout: lb.Timeout})
	}
	return peers, remote, lb.Close, nil
}

// Stats sums the clients' per-method counts.
func (lb *Loopback) Stats() map[string]transport.Stats {
	out := map[string]transport.Stats{}
	for _, c := range lb.clients {
		for m, s := range c.Stats() {
			t := out[m]
			t.Calls += s.Calls
			t.BytesSent += s.BytesSent
			t.BytesRecv += s.BytesRecv
			out[m] = t
		}
	}
	return out
}

// Close stops every server and client.
func (lb *Loopback) Close() {
	for _, c := range lb.clients {
		c.Close()
	}
	for _, s := range lb.servers {
		s.Close()
	}
}
