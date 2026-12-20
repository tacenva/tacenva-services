package environmentrecord

import (
	"github.com/tacenva/tacvars-core/environmentkey"
	"github.com/tacenva/tacvars-core/environmentvalue"
)

type EnvironmentID = string
type KeyItem = environmentkey.KeyItem
type ValueItem = environmentvalue.ValueItem

type EnvironmentRecord struct {
	*KeyItem
	ValueItems *map[EnvironmentID]ValueItem
}
