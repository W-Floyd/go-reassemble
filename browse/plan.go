package browse

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// maxParams is the most of a recipe's params a plan step shows.
const maxParams = 2 << 10

// maxPaths is the most paths a plan step lists of where refs hold it.
const maxPaths = 3

// PlanNode is one object of a build plan.
type PlanNode struct {
	ID       string  `json:"id"`
	Size     int64   `json:"size"`
	Source   string  `json:"source" enum:"blob,copy,held,recipe,provisional" doc:"read as stored, or built by its recipe"`
	Op       string  `json:"op,omitempty"`
	Analyzer string  `json:"analyzer,omitempty"`
	Params   string  `json:"params,omitempty" doc:"the recipe's params, cut at 2 KiB"`
	Cost     float64 `json:"cost" doc:"estimated seconds to build, its inputs' included"`
	// Inputs are the recipe's, up to fanout; each expanded to depth.
	Inputs  []PlanInput `json:"inputs,omitempty"`
	Omitted int         `json:"omitted,omitempty" doc:"inputs past fanout"`
	// Paths are where refs hold it, from the store's member index (up to maxPaths of
	// PathCount, which counts to maxPathCount); none for
	// what is only an input (a patch, a container's residue).
	Paths     []string `json:"paths,omitempty"`
	PathCount int      `json:"pathCount,omitempty"`
	// Again is set on a step the plan reached before, by another way: not expanded again.
	Again bool `json:"again,omitempty"`
}

// PlanInput is one input of a recipe: an object, or bytes inline.
type PlanInput struct {
	ID     string `json:"id,omitempty"`
	Size   int64  `json:"size"`
	Inline bool   `json:"inline,omitempty"`
	Name   string `json:"name,omitempty" doc:"its path in the container, if it is a member"`
	Role   string `json:"role,omitempty" doc:"what it is to the recipe, where that is known: base, patch, chunk N"`
	// Paths are where refs hold it, as PlanNode's.
	Paths     []string  `json:"paths,omitempty"`
	PathCount int       `json:"pathCount,omitempty"`
	Step      *PlanNode `json:"step,omitempty" doc:"how it is built; none past depth"`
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
	return &planOutput{*s.stepOf(p, in.Depth, in.Fanout, seen)}, nil
}

// maxPathCount is the most paths of an object a plan counts.
const maxPathCount = 1000

// pathsOf is up to maxPaths of where refs hold h, and how many there are, up to
// maxPathCount.
func (s *server) pathsOf(h reassemble.Hash) ([]string, int) {
	w, err := newWalker(s.a.Registry(), s.a.Store())
	if err != nil {
		return nil, 0
	}
	var out []string
	n := 0
	w.up(h, nil, 0, map[reassemble.Hash]bool{}, func(t []Step) bool {
		if n++; len(out) < maxPaths {
			names := make([]string, len(t))
			for i, st := range t {
				names[i] = st.Name
			}
			out = append(out, strings.Join(names, "/"))
		}
		return n < maxPathCount
	})
	return out, n
}

// roles names what r's inputs are to it, where known: a delta op's base and patch, a
// chunked delta's chunks, a chunk window's base (pack's recipes, by their meta).
func (s *server) roles(r *reassemble.Recipe) func(i int) string {
	analyzer := ""
	if r.Meta != nil {
		analyzer = r.Meta.Analyzer
	}
	delta := false
	if id, err := r.OpID(); err == nil {
		if op, ok := s.a.Registry().Op(id); ok {
			_, delta = op.(reassemble.DeltaOp)
		}
	}
	return func(i int) string {
		switch {
		case delta && i == 0:
			return "base"
		case delta && i == 1:
			return "patch"
		case analyzer == "delta-chunks":
			return fmt.Sprintf("chunk %d", i+1)
		case analyzer == "delta-window" && i == 0:
			return "base"
		}
		return ""
	}
}

func (s *server) stepOf(p *reassemble.PlanStep, depth, fanout int, seen map[*reassemble.PlanStep]bool) *PlanNode {
	st := &PlanNode{ID: p.ID.String(), Size: p.Size, Source: p.Source, Cost: p.Cost}
	st.Paths, st.PathCount = s.pathsOf(p.ID)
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
	role := s.roles(p.Recipe)
	for i, in := range p.Recipe.Inputs {
		if i == fanout {
			st.Omitted = len(p.Recipe.Inputs) - fanout
			break
		}
		pi := PlanInput{Size: in.Size(), Name: names[i], Role: role(i)}
		if in.Ref == nil {
			pi.Inline = true
		} else {
			pi.ID = in.Ref.ID.String()
			pi.Paths, pi.PathCount = s.pathsOf(in.Ref.ID)
			if depth > 1 && p.Inputs[i] != nil {
				pi.Step = s.stepOf(p.Inputs[i], depth-1, fanout, seen)
			}
		}
		st.Inputs = append(st.Inputs, pi)
	}
	return st
}
