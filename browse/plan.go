package browse

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// maxParams is the most of a recipe's params a plan step shows.
const maxParams = 2 << 10

// PlanNode is one object of a build plan.
type PlanNode struct {
	ID       string  `json:"id"`
	Size     int64   `json:"size"`
	Source   string  `json:"source" enum:"blob,held,recipe,provisional" doc:"read as stored, or built by its recipe"`
	Op       string  `json:"op,omitempty"`
	Analyzer string  `json:"analyzer,omitempty"`
	Params   string  `json:"params,omitempty" doc:"the recipe's params, cut at 2 KiB"`
	Cost     float64 `json:"cost" doc:"estimated seconds to build, its inputs' included"`
	// Inputs are the recipe's, up to fanout; each expanded to depth.
	Inputs  []PlanInput `json:"inputs,omitempty"`
	Omitted int         `json:"omitted,omitempty" doc:"inputs past fanout"`
	// Again is set on a step the plan reached before, by another way: not expanded again.
	Again bool `json:"again,omitempty"`
}

// PlanInput is one input of a recipe: an object, or bytes inline.
type PlanInput struct {
	ID     string    `json:"id,omitempty"`
	Size   int64     `json:"size"`
	Inline bool      `json:"inline,omitempty"`
	Name   string    `json:"name,omitempty" doc:"its path in the container, if it is a member"`
	Step   *PlanNode `json:"step,omitempty" doc:"how it is built; none past depth"`
}

type planInput struct {
	ID     string `path:"id" doc:"the object's identity hash, hex"`
	Depth  int    `query:"depth" default:"4" minimum:"1" maximum:"64" doc:"levels of inputs expanded"`
	Fanout int    `query:"fanout" default:"50" minimum:"1" maximum:"10000" doc:"inputs listed per recipe"`
}

type planOutput struct{ Body PlanNode }

func registerPlan(api huma.API, s *server) {
	huma.Register(api, huma.Operation{OperationID: "plan", Method: http.MethodGet, Path: "/api/objects/{id}/plan",
		Summary: "How an object is built: the recipe chosen for it, and for each of its inputs"}, s.plan)
}

func (s *server) plan(_ context.Context, in *planInput) (*planOutput, error) {
	h, err := (&idInput{in.ID}).hash()
	if err != nil {
		return nil, err
	}
	p, err := s.a.Plan(h)
	if err != nil {
		return nil, notFound(err)
	}
	seen := map[*reassemble.PlanStep]bool{}
	return &planOutput{*stepOf(p, in.Depth, in.Fanout, seen)}, nil
}

func stepOf(p *reassemble.PlanStep, depth, fanout int, seen map[*reassemble.PlanStep]bool) *PlanNode {
	st := &PlanNode{ID: p.ID.String(), Size: p.Size, Source: p.Source, Cost: p.Cost}
	if r := p.Recipe; r != nil {
		st.Op = r.Op
		if r.Meta != nil {
			st.Analyzer = r.Meta.Analyzer
		}
		if b, err := json.Marshal(r.Params); err == nil && string(b) != "null" {
			st.Params = string(b)
			if len(st.Params) > maxParams {
				st.Params = st.Params[:maxParams] + "…"
			}
		}
	}
	if seen[p] {
		st.Again = true
		return st
	}
	seen[p] = true
	if p.Recipe == nil {
		return st
	}
	names := map[int]string{}
	if p.Recipe.Meta != nil {
		for _, e := range p.Recipe.Meta.Entries {
			if _, ok := names[e.Input]; !ok {
				names[e.Input] = e.Path
			}
		}
	}
	for i, in := range p.Recipe.Inputs {
		if i == fanout {
			st.Omitted = len(p.Recipe.Inputs) - fanout
			break
		}
		pi := PlanInput{Size: in.Size(), Name: names[i]}
		if in.Ref == nil {
			pi.Inline = true
		} else {
			pi.ID = in.Ref.ID.String()
			if depth > 1 && p.Inputs[i] != nil {
				pi.Step = stepOf(p.Inputs[i], depth-1, fanout, seen)
			}
		}
		st.Inputs = append(st.Inputs, pi)
	}
	return st
}
