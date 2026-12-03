package debug

import (
	"github.com/akakou/zk-ban-system/core"
)

func AllOKAuth(t *core.JoinRequest[string]) (string, error) {
	return t.Option, nil
}
