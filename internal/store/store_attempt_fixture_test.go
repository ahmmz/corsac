package store

import (
	"errors"

	"github.com/ahmmz/corsac/internal/credential"
)

type storeTestAttempt struct {
	address   string
	scope     string
	entry     credential.Entry
	status    credential.AttemptStatus
	level     string
	privilege credential.Privilege
	err       error
}

func (r storeTestAttempt) Addr() string { return r.address }

func (r storeTestAttempt) ProxyScope() string { return r.scope }

func (r storeTestAttempt) Credential() credential.Entry { return r.entry }

func (r storeTestAttempt) Status() credential.AttemptStatus { return r.status }

func (r storeTestAttempt) Access() (string, credential.Privilege, bool) {
	return r.level, r.privilege, r.status == credential.AttemptAccepted
}

func (r storeTestAttempt) Error() error { return r.err }

func newStoreTestSuccess(address, scope string, entry credential.Entry, level string, privilege credential.Privilege) storeTestAttempt {
	return storeTestAttempt{address: address, scope: scope, entry: entry, status: credential.AttemptAccepted, level: level, privilege: privilege}
}

func newStoreTestRejected(address, scope string, entry credential.Entry) storeTestAttempt {
	return storeTestAttempt{address: address, scope: scope, entry: entry, status: credential.AttemptRejected}
}

func newStoreTestError(address, scope string, entry credential.Entry, status credential.AttemptStatus, err error) storeTestAttempt {
	return storeTestAttempt{address: address, scope: scope, entry: entry, status: status, err: err}
}

func newStoreTestUntested(address, scope string, entry credential.Entry) storeTestAttempt {
	return newStoreTestError(address, scope, entry, credential.AttemptUntested, errors.New("host unreachable"))
}
