// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func TestRulePauseDistinguishesChildrenFromInvalidNativeSnapshots(t *testing.T) {
	for _, data := range []string{"0\n1\n2\n", "  0\n  1\n  2\n"} {
		if clear, valid := rulePauseChildren([]byte(data), 42); !clear || !valid {
			t.Fatal("valid childless snapshot refused")
		}
	}
	if clear, valid := rulePauseChildren([]byte("0\n42\n42\n"), 42); clear || !valid {
		t.Fatal("actual child was called invalid or childless")
	}
	for _, data := range []string{"", "\n", "0\n42", "0\n042\n", "0\n42\nbad\n", "-1\n", "2147483648\n"} {
		if _, valid := rulePauseChildren([]byte(data), 42); valid {
			t.Fatal("invalid/truncated native snapshot accepted")
		}
	}
}

func TestRulePauseWaitsForPreexistingAndRacedChildrenBeforeInstallation(t *testing.T) {
	state := rulePauseRunning
	signals := []syscall.Signal{}
	snapshots := []bool{false, true, false, false, true, true}
	ops := rulePauseOps{
		state: func(context.Context) rulePauseState { return state },
		children: func(context.Context) (bool, bool) {
			if len(snapshots) == 0 {
				t.Fatal("unexpected child observation")
			}
			clear := snapshots[0]
			snapshots = snapshots[1:]
			return clear, true
		},
		signal: func(sig syscall.Signal) bool {
			signals = append(signals, sig)
			if sig == syscall.SIGSTOP {
				state = rulePauseStopped
			} else if sig == syscall.SIGCONT {
				state = rulePauseRunning
			} else {
				t.Fatal("non-owned-lifecycle signal")
			}
			return true
		},
		wait: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
	}
	ctx, cancel := context.WithCancel(context.Background())
	resume, detail, e := acquireRulePause(ctx, ops)
	if e != nil || detail != "" || state != rulePauseStopped || len(snapshots) != 0 || !reflect.DeepEqual(signals, []syscall.Signal{syscall.SIGSTOP, syscall.SIGCONT, syscall.SIGSTOP}) {
		t.Fatal("did not acquire a verified childless stop", e, detail, signals)
	}
	cancel() // Cleanup must still resume the owned Core after owner cancellation.
	if !resume() || !resume() || state != rulePauseRunning || !reflect.DeepEqual(signals, []syscall.Signal{syscall.SIGSTOP, syscall.SIGCONT, syscall.SIGSTOP, syscall.SIGCONT}) {
		t.Fatal("owned resume failed or was not idempotent")
	}
}

func TestRulePauseRefusesInvalidAuthoritySnapshotsAndFailedResume(t *testing.T) {
	for _, mode := range []string{"wrong-authority", "invalid-running-snapshot", "invalid-stopped-snapshot", "failed-stop", "failed-resume", "cancelled-stopped-snapshot"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			state := rulePauseRunning
			signals := []syscall.Signal{}
			if mode == "wrong-authority" {
				state = rulePauseInvalid
			}
			ops := rulePauseOps{
				state: func(context.Context) rulePauseState { return state },
				children: func(context.Context) (bool, bool) {
					if mode == "cancelled-stopped-snapshot" && state == rulePauseStopped {
						cancel()
						return true, true
					}
					if mode == "invalid-running-snapshot" || state == rulePauseStopped {
						return false, false
					}
					return true, true
				},
				signal: func(sig syscall.Signal) bool {
					signals = append(signals, sig)
					if sig == syscall.SIGSTOP {
						if mode == "failed-stop" {
							return false
						}
						state = rulePauseStopped
						return true
					}
					if mode == "failed-resume" {
						return false
					}
					state = rulePauseRunning
					return true
				},
				wait: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
			}
			resume, _, e := acquireRulePause(ctx, ops)
			if e == nil {
				t.Fatal("invalid acquisition qualified")
			}
			if mode == "wrong-authority" || mode == "invalid-running-snapshot" {
				if len(signals) != 0 {
					t.Fatal("signalled before authority/snapshot qualification")
				}
			}
			if (mode == "invalid-stopped-snapshot" || mode == "cancelled-stopped-snapshot") && state != rulePauseRunning {
				t.Fatal("owned Core left stopped after failure")
			}
			if mode == "failed-resume" {
				before := len(signals)
				if resume() == true || len(signals) != before {
					t.Fatal("failed resume lost or repeated")
				}
			}
		})
	}
}

func TestRulePausePersistentChildrenAndCancellationCannotQualify(t *testing.T) {
	for _, raced := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		state := rulePauseRunning
		stops, continues := 0, 0
		ops := rulePauseOps{
			state:    func(context.Context) rulePauseState { return state },
			children: func(context.Context) (bool, bool) { return raced && state == rulePauseRunning, true },
			signal: func(sig syscall.Signal) bool {
				if sig == syscall.SIGSTOP {
					stops++
					state = rulePauseStopped
				} else {
					continues++
					state = rulePauseRunning
				}
				return true
			},
			wait: waitHistoryPause,
		}
		_, _, e := acquireRulePause(ctx, ops)
		cancel()
		if e == nil || state != rulePauseRunning || stops != continues || (!raced && stops != 0) || (raced && stops == 0) {
			t.Fatal("unresolved children qualified or owned Core left stopped", raced, stops, continues)
		}
	}
}
