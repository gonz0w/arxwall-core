// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"encoding/json"
	"testing"
)

func oracleRow(number string, label, amount string) object {
	row := object{"number": json.Number(number), "label": label}
	for _, key := range counterKeys {
		row[key] = amount
	}
	return row
}
func TestOracleIntervalsPreservePrecisionAndRefuseWrongRows(t *testing.T) {
	before := []object{oracleRow("1", "same", "9223372036854775809"), oracleRow("3", "same", "0")}
	after := []object{oracleRow("1", "same", "18446744073709551615"), oracleRow("3", "same", "3")}
	actual := []any{oracleRow("1", "same", "18446744073709551614"), oracleRow("3", "same", "2")}
	if !withinOracle(before, actual, after) {
		t.Fatal("precise changing counters refused")
	}
	if !withinOracle(before, []any{before[0], before[1]}, before) {
		t.Fatal("equal/zero interval refused")
	}
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"bytes_in", "9223372036854775808"}, {"evaluations", "18446744073709551616"},
		{"state_creations", nil}, {"packets_in", json.Number("1")},
		{"number", json.Number("2")}, {"label", "different"},
	} {
		row := oracleRow("1", "same", "18446744073709551614")
		row[tc.key] = tc.value
		if withinOracle(before, []any{row, actual[1]}, after) {
			t.Fatal("invalid interval/identity admitted", tc.key)
		}
	}
	if withinOracle(after, actual, before) || withinOracle(before, actual[:1], after) {
		t.Fatal("reset/incomplete oracle admitted")
	}
	row := oracleRow("3", "same", "4")
	if withinOracle(before, []any{actual[0], row}, after) {
		t.Fatal("after upper bound escaped")
	}
}
