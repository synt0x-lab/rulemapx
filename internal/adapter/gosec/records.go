package gosec

import (
	"fmt"

	"github.com/synt0x-lab/rulemapx/internal/adapter"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// DefaultConfiguration is gosec without -include and -exclude.
const DefaultConfiguration = "default"

// Unreviewed returns the review a release still needs, or nil.
func Unreviewed(rel source.Release) *adapter.Review {
	if reviewed[rel.Version] {
		return nil
	}
	return &adapter.Review{
		What:   "gosec " + rel.Version,
		Reason: "The default rule selection of this gosec version was not reviewed.",
		Check: "that cmd/gosec/main.go still loads every rule when none is selected, " +
			"and that findings take their CWE from cwe/data.go",
		Then: "add the version to reviewed in internal/adapter/gosec/gosec.go",
	}
}

// Extract returns one record per rule. The records carry the anomalies found
// in gosec's own source.
func Extract(rel source.Release, dirs map[string]string) (*adapter.Result, error) {
	pin, err := rel.Pin("gosec")
	if err != nil {
		return nil, err
	}
	src, err := Read(dirs[pin.Name], rel.Version)
	if err != nil {
		return nil, err
	}
	out := &adapter.Result{Configurations: adapter.NoGaps(DefaultConfiguration), Warnings: src.Warnings, NoMaturity: "gosec has no such field"}
	for _, r := range src.Rules {
		e := adapter.NewRecord(rel, pin, Version, r.ID, r.Name, r.Path, r.Line)
		e.Languages = []string{"go"}
		c := dataset.Configuration{Name: DefaultConfiguration, Included: r.Default}
		if r.Default == nil {
			c.Reason = Unreviewed(rel).Reason
		}
		e.Configurations = []dataset.Configuration{c}
		if r.CWE != 0 {
			adapter.SetCWE(&e, "map", []int{r.CWE})
		}
		if r.NotEmitted {
			e.Anomalies = append(e.Anomalies, dataset.Anomaly{
				Code: dataset.CWENotEmitted,
				CWE:  r.CWE,
				Detail: fmt.Sprintf("ruleToCWE maps %s to CWE-%d, but gosec's weakness list lacks it, so findings are reported without a CWE.",
					r.ID, r.CWE),
				Evidence: []string{pin.Permalink(cweTableFile, r.CWELine), pin.Permalink(weaknessFile, src.WeaknessListLine)},
			})
		}
		out.Records = append(out.Records, e)
	}
	return out, nil
}
