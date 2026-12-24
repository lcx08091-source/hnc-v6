package main

import (
	"errors"
	"os"
	"time"
)

// Check the same durable marker as the stop and rollback scripts. Never
// wait for the trial mutex here, it may be held by a slow phone service.
func (c *radioTrialController) recoveryGrace() time.Duration {
	if c != nil {
		if st, err := os.Lstat(c.path()); err == nil && st.Mode().IsRegular() && st.Mode().Perm() == 0600 {
			return modemRecoveryBudget
		}
	}
	return 0
}

// The caller owns httpd.lock. Never create a trial, offer a keep action or
// reset the persisted attempt count while stopping or uninstalling HNC.
func recoverRadioOffline(dir string) error {
	return recoverCardOffline(newRadioTrialController(dir))
}

func recoverCardOffline(c *radioTrialController) error {
	if c.loadFailed {
		return errRadioJournal
	}
	if c.trial != nil {
		if v := c.recover(); v.State != "restored" || c.trial != nil || c.loadFailed {
			return errors.New("蜂窝试用未确认恢复")
		}
	}
	// Verify retirement independently, including a newly created or dangling
	// link. The normal controller alone may consume an owned journal.
	if _, err := os.Lstat(c.path()); !os.IsNotExist(err) {
		return errRadioJournal
	}
	return nil
}
