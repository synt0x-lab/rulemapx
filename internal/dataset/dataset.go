// Package dataset holds the types of the published files. The contract is
// schema/rulemapx.schema.json; these types follow it.
package dataset

// SchemaVersion is the version of schema/rulemapx.schema.json.
const SchemaVersion = "1.3.0"

// CWENotEmitted is an anomaly code. A published code keeps its meaning and is
// never removed or renamed within a major schema version.
const CWENotEmitted = "cwe-not-emitted"

// Dataset is rulemapx.json.
type Dataset struct {
	SchemaVersion  string     `json:"schemaVersion"`
	DatasetVersion string     `json:"datasetVersion"`
	GeneratedAt    string     `json:"generatedAt"`
	Tools          []Tool     `json:"tools"`
	CWECatalog     CWECatalog `json:"cweCatalog"`
	Records        []Record   `json:"records"`
}

// CWECatalog says how MITRE classifies every CWE the records refer to.
type CWECatalog struct {
	CWEVersion string     `json:"cweVersion"`
	URL        string     `json:"url"`
	SHA256     string     `json:"sha256"`
	Entries    []CWEEntry `json:"entries"`
}

// CWEEntry is one CWE. All its facts are nil if the list does not have it.
type CWEEntry struct {
	ID           int     `json:"id"`
	Kind         *string `json:"kind"`
	Status       *string `json:"status"`
	MappingUsage *string `json:"mappingUsage"`
}

// Tool is one processed tool version.
type Tool struct {
	Tool                 string              `json:"tool"`
	ToolVersion          string              `json:"toolVersion"`
	DefaultConfiguration string              `json:"defaultConfiguration"`
	Configurations       []ToolConfiguration `json:"configurations"`
	Sources              []ToolSource        `json:"sources"`
	RecordCount          int                 `json:"recordCount"`
}

// Gap codes.
const (
	// VersionNotPinned: the tool version does not say which version of the
	// component runs, so there is no reproducible source for its rules. The
	// component is not a source.
	VersionNotPinned = "version-not-pinned"
	// UpdatedAtRuntime: the configuration updates the component before it
	// runs. The component is a source; the records describe that version.
	UpdatedAtRuntime = "updated-at-runtime"
	// NotExtracted: the version of the component is pinned, but its alerts
	// are not extracted. The component is not a source.
	NotExtracted = "not-extracted"
)

// Kinds of a ToolSource.
const (
	KindTool    = "tool"
	KindAddOn   = "add-on"
	KindLibrary = "library"
)

// ToolConfiguration says how complete the dataset is for a configuration.
type ToolConfiguration struct {
	Name string `json:"name"`
	Gaps []Gap  `json:"gaps"`
}

// Gap is a component for which the records may not describe what runs in a
// configuration.
type Gap struct {
	Component string `json:"component"`
	Code      string `json:"code"`
	// AlertIDs are the known alert IDs; only NotExtracted has them.
	AlertIDs []string `json:"alertIds,omitempty"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence"`
}

// ToolSource is a pinned repository the records of a tool version depend on.
// A tool has several when its rules and its engine are released separately.
type ToolSource struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
	License string `json:"license"`
	Repo    string `json:"repo"`
	Ref     string `json:"ref"`
	Commit  string `json:"commit"`
}

// Record is one rule of one tool version.
type Record struct {
	ID             string          `json:"id"`
	Tool           string          `json:"tool"`
	ToolVersion    string          `json:"toolVersion"`
	RuleID         string          `json:"ruleId"`
	RuleName       string          `json:"ruleName"`
	Languages      []string        `json:"languages"`
	CWE            []int           `json:"cwe"`
	CWEOrigin      *string         `json:"cweOrigin"`
	Configurations []Configuration `json:"configurations"`
	Maturity       *string         `json:"maturity"`
	Anomalies      []Anomaly       `json:"anomalies"`
	Source         Source          `json:"source"`
	ExtractedAt    string          `json:"extractedAt"`
	AdapterVersion string          `json:"adapterVersion"`
}

// Configuration says whether a rule runs in a named configuration of its
// tool. Every record lists all configurations of the tool version.
type Configuration struct {
	Name     string `json:"name"`
	Included *bool  `json:"included"`
	// OptIn is the flag or suite that selects the configuration.
	OptIn string `json:"optIn,omitempty"`
	// Reason says why Included is null.
	Reason string `json:"reason,omitempty"`
}

// Anomaly is a place where the source of the tool contradicts itself.
type Anomaly struct {
	Code     string   `json:"code"`
	CWE      int      `json:"cwe"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence"`
}

// Source is where the rule is defined.
type Source struct {
	Repo   string `json:"repo"`
	Ref    string `json:"ref"`
	Commit string `json:"commit"`
	Path   string `json:"path"`
	URL    string `json:"url"`
}
