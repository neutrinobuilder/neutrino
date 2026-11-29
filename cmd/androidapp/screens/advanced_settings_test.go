package screens

import (
	"testing"

	"neutrino/internal/config"
	"neutrino/internal/i18n"
)

func TestAndroidParamsHaveDescriptionsAndSkipHidden(t *testing.T) {
	for _, p := range androidParams() {
		if androidHiddenParams[p.Name] {
			t.Errorf("%s is hidden but listed", p.Name)
		}
		if i18n.T(p.DescKey()) == p.DescKey() {
			t.Errorf("%s has no description", p.Name)
		}
	}
	for name := range androidHiddenParams {
		if _, ok := config.ParamByName(name); !ok {
			t.Errorf("hidden parameter %s is not in config.Params", name)
		}
	}
}
