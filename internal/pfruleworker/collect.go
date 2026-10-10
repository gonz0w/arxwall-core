// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import "github.com/gonz0w/arxwall-core/internal/platform/openbsd"

type ruleReader interface {
	ReadRulesBeforePledge() (openbsd.PFRules, error)
	Close() error
}

// CollectOneShot is a dedicated process entry. Startup must already have fixed
// the jail, dropped IDs, limits, environment and descriptors before Go begins.
// Any returned error requires immediate process exit; do not embed in Core/HTTP.
// The supervising process supplies the deadline and accepts only completed exit.
func CollectOneShot() ([]byte, error) {
	reader, err := openbsd.TakeInheritedPFBeforePledge()
	if err != nil {
		return nil, err
	}
	return collect(reader, func() error {
		if err := openbsd.Unveil("/worker", ""); err != nil {
			return err
		}
		return openbsd.LockUnveil()
	}, func() error { return openbsd.Pledge("stdio", nil) })
}

func collect(reader ruleReader, lockView, pledgeOutput func() error) ([]byte, error) {
	if err := lockView(); err != nil {
		_ = reader.Close()
		return nil, err
	}
	rules, readErr := reader.ReadRulesBeforePledge()
	closeErr := reader.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err := pledgeOutput(); err != nil {
		return nil, err
	}
	return Encode(rules)
}
