package zap

import (
	"slices"
	"testing"
)

// TestSigns has one file for every way in which an add-on can hide a rule.
func TestSigns(t *testing.T) {
	dir, core := t.TempDir(), t.TempDir()
	write(t, core, map[string]string{
		"zap/src/main/java/AbstractAppPlugin.java": "public abstract class AbstractAppPlugin extends AbstractPlugin {}",
	})
	write(t, dir, map[string]string{
		"addOns/x/src/main/java/Direct.java":                         "class Direct extends PluginPassiveScanner {}",
		"addOns/x/src/main/java/Indirect.java":                       "class Indirect extends Base {}",
		"addOns/x/src/main/java/Base.java":                           "abstract class Base extends AbstractAppPlugin {}",
		"addOns/x/src/main/java/Nested.java":                         "class Nested { static class Rule extends AbstractAppPlugin {} }",
		"addOns/x/src/main/java/Alert.java":                          "class Alert { void f() { b.setCweId(1).setPluginId(2); } }",
		"addOns/x/src/main/java/Broken.java":                         "class Broken { String s = \"",
		"addOns/x/src/main/java/Plain.java":                          "class Plain {}",
		"addOns/x/src/main/zapHomeFiles/scripts/scripts/active/r.js": "x",
	})
	found, err := signs(dir, "addOns/x/src/main", core, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range found {
		got = append(got, s.What+": "+s.Path[len("addOns/x/src/main/"):])
	}
	want := []string{
		"setCweId: java/Alert.java", "setPluginId: java/Alert.java", "extends a rule base class: java/Base.java",
		"cannot be parsed: java/Broken.java", "rule class: java/Direct.java", "rule class: java/Indirect.java",
		"extends a rule base class: java/Nested.java", "rule script: zapHomeFiles/scripts/scripts/active/r.js",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}
