package keymodel

import (
	"encoding/json"
	"errors"
)

// graphState is the stored form of a Graph: everything it was built from,
// so that loading re-checks nothing and recomputes the states.
type graphState struct {
	Root             RootPub          `json:"root,omitempty"`
	Rooted           bool             `json:"rooted"`
	Expires          bool             `json:"expires"`
	Threshold        int              `json:"threshold"`
	ThresholdSeq     uint64           `json:"threshold_seq,omitempty"`
	ThresholdChange  *ThresholdChange `json:"threshold_change,omitempty"`
	ThresholdPending bool             `json:"threshold_pending,omitempty"`
	Refusals         []Refusal        `json:"refusals,omitempty"`
	Nodes            []nodeState      `json:"nodes,omitempty"`
	Removals         []RemovalRequest `json:"removals,omitempty"`
	Withdrawals      []Withdrawal     `json:"withdrawals,omitempty"`
	SelfRevocations  []SelfRevocation `json:"self_revocations,omitempty"`
	Declarations     []Declaration    `json:"declarations,omitempty"`
	Confirmed        []KeyID          `json:"confirmed,omitempty"`
}

type nodeState struct {
	Cert     DeviceCert `json:"cert"`
	SignKey  HybridPub  `json:"sign_key"`
	Required int        `json:"required"`
	Expiry   int64      `json:"expiry,omitempty"`
	Renewal  *Renewal   `json:"renewal,omitempty"`
}

// MarshalJSON stores the graph.
func (g *Graph) MarshalJSON() ([]byte, error) {
	st := graphState{Rooted: g.rooted, Expires: g.expires, Threshold: g.threshold, ThresholdSeq: g.thresholdSeq, ThresholdChange: g.thresholdChange, ThresholdPending: g.thresholdPending}
	if g.rooted {
		st.Root = g.root
	}
	for _, id := range g.order {
		n := g.nodes[id]
		st.Nodes = append(st.Nodes, nodeState{Cert: n.cert, SignKey: n.signKey, Required: n.required, Expiry: n.expiry, Renewal: n.renewal})
	}
	for _, id := range g.order {
		for _, signer := range g.order {
			if r, ok := g.removals[id][signer]; ok {
				st.Removals = append(st.Removals, r)
			}
		}
		for _, signer := range g.order {
			if w, ok := g.withdrawals[id][signer]; ok {
				st.Withdrawals = append(st.Withdrawals, w)
			}
		}
		if r, ok := g.selfRevoked[id]; ok {
			st.SelfRevocations = append(st.SelfRevocations, r)
		}
		for _, signer := range g.order {
			if d, ok := g.declarations[id][signer]; ok {
				st.Declarations = append(st.Declarations, d)
			}
		}
		if g.confirmed[id] {
			st.Confirmed = append(st.Confirmed, id)
		}
		if r, ok := g.refusals[id]; ok {
			st.Refusals = append(st.Refusals, r)
		}
	}
	return json.Marshal(st)
}

// errBadGraph is returned for a stored graph that does not hold together.
var errBadGraph = errors.New("keymodel: malformed stored graph")

// UnmarshalJSON loads a graph stored by MarshalJSON.
func (g *Graph) UnmarshalJSON(b []byte) error {
	var st graphState
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	ng := newGraph(st.Threshold)
	ng.rooted, ng.expires, ng.thresholdSeq = st.Rooted, st.Expires, st.ThresholdSeq
	ng.thresholdChange, ng.thresholdPending = st.ThresholdChange, st.ThresholdPending
	if st.Rooted {
		ng.root = st.Root
	}
	for _, n := range st.Nodes {
		id := n.Cert.Device.ID()
		if _, dup := ng.nodes[id]; dup {
			return errBadGraph
		}
		ng.nodes[id] = &node{pub: n.Cert.Device, signKey: n.SignKey, cert: n.Cert, required: n.Required, expiry: n.Expiry, renewal: n.Renewal}
		ng.order = append(ng.order, id)
	}
	for _, id := range ng.order {
		for _, e := range ng.nodes[id].cert.Endorsements {
			if _, ok := ng.nodes[e.Signer]; !ok || e.Signer == id {
				return errBadGraph
			}
		}
	}
	for _, r := range st.Removals {
		if ng.removals[r.Target] == nil {
			ng.removals[r.Target] = map[KeyID]RemovalRequest{}
		}
		ng.removals[r.Target][r.Signer] = r
	}
	for _, w := range st.Withdrawals {
		if ng.withdrawals[w.Target] == nil {
			ng.withdrawals[w.Target] = map[KeyID]Withdrawal{}
		}
		ng.withdrawals[w.Target][w.Signer] = w
	}
	for _, r := range st.SelfRevocations {
		ng.selfRevoked[r.Device] = r
	}
	for _, d := range st.Declarations {
		if ng.declarations[d.Target] == nil {
			ng.declarations[d.Target] = map[KeyID]Declaration{}
		}
		ng.declarations[d.Target][d.Signer] = d
	}
	for _, id := range st.Confirmed {
		ng.confirmed[id] = true
	}
	for _, r := range st.Refusals {
		ng.refusals[r.Device] = r
	}
	*g = *ng
	return nil
}
