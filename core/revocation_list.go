package core

import (
	zkbanw "github.com/akakou/zk-ban/witness"
)

type RevocationList struct {
	List    *zkbanw.RevocationList
	KeyName string
}

type RevocationListSize = zkbanw.RevocationListSize
