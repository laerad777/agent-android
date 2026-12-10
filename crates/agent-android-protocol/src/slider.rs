//! Closed-loop proportional-damped slider controller for SeekBar/slider dragging.
//!
//! Computes pixel drag endpoints from a [`SliderGeometry`] track and iteratively steers a
//! slider handle toward a target percentage using observed handle positions.

use serde::{Deserialize, Serialize};

/// Minimum handle movement (percentage points) considered real progress between steps.
const STALL_EPSILON_PCT: f64 = 1e-3;

/// Tuning parameters for [`SliderController`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SliderConfig {
    /// Stop once `|target_pct - current_pct| <= tolerance_pct`.
    pub tolerance_pct: f64,
    /// Proportional gain (`0.0..=1.0` typical) applied to error on normal steps.
    pub kp: f64,
    /// Extra multiplier (`0.0..=1.0`) applied to `kp` when error sign flips (overshoot).
    pub damping: f64,
    /// Maximum drag attempts before returning [`SliderOutcome::MaxSteps`].
    pub max_steps: u32,
    /// Consecutive zero-progress observations before returning [`SliderOutcome::Stalled`].
    pub max_stalls: u32,
}

impl Default for SliderConfig {
    fn default() -> Self {
        Self {
            tolerance_pct: 0.5,
            kp: 0.85,
            damping: 0.5,
            max_steps: 10,
            max_stalls: 3,
        }
    }
}

/// Pixel endpoints of the slider track: `0%` at `track_start`, `100%` at `track_end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliderGeometry {
    pub track_start: (i32, i32),
    pub track_end: (i32, i32),
}

impl SliderGeometry {
    /// Convert a percentage (`0.0..=100.0`) to the closest pixel coordinate along the track.
    pub fn point_at_pct(&self, pct: f64) -> (i32, i32) {
        let clamped = if pct.is_finite() {
            pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let frac = clamped / 100.0;
        let x =
            f64::from(self.track_start.0) + f64::from(self.track_end.0 - self.track_start.0) * frac;
        let y =
            f64::from(self.track_start.1) + f64::from(self.track_end.1 - self.track_start.1) * frac;
        (x.round() as i32, y.round() as i32)
    }
}

/// One planned drag action emitted by [`SliderController::next_step`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SliderStep {
    pub step: u32,
    pub current_pct: f64,
    pub target_pct: f64,
    pub error_pct: f64,
    pub drag_from: (i32, i32),
    pub drag_to: (i32, i32),
    pub overshoot: bool,
    pub stalled: bool,
}

/// Terminal result of a closed-loop slider control run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SliderOutcome {
    Converged {
        steps: u32,
        final_pct: f64,
    },
    Stalled {
        steps: u32,
        final_pct: f64,
        stalls: u32,
    },
    MaxSteps {
        steps: u32,
        final_pct: f64,
    },
    Overshoot {
        steps: u32,
        final_pct: f64,
        error_pct: f64,
    },
}

/// Compute the next commanded slider percentage using proportional control with overshoot damping.
///
/// When `prev_error` is `Some(pe)` and `pe * (target_pct - current_pct) < 0.0` (the handle
/// crossed past the target), the gain is damped by `damping`. Output is clamped to `0.0..=100.0`.
pub fn compute_next_drag_target(
    current_pct: f64,
    target_pct: f64,
    kp: f64,
    damping: f64,
    prev_error: Option<f64>,
) -> f64 {
    let cur = if current_pct.is_finite() {
        current_pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let tgt = if target_pct.is_finite() {
        target_pct.clamp(0.0, 100.0)
    } else {
        cur
    };
    let error = tgt - cur;
    let kp_clean = if kp.is_finite() { kp.max(0.0) } else { 0.0 };
    let damp_clean = if damping.is_finite() {
        damping.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let overshot = prev_error.is_some_and(|pe| pe.is_finite() && pe * error < 0.0);
    let effective_kp = if overshot {
        kp_clean * damp_clean
    } else {
        kp_clean
    };
    (cur + error * effective_kp).clamp(0.0, 100.0)
}

/// Closed-loop proportional-damped controller for dragging a UI slider to a target percentage.
#[derive(Clone, Debug)]
pub struct SliderController {
    config: SliderConfig,
    geometry: SliderGeometry,
    target_pct: f64,
    steps: u32,
    stalls: u32,
    diverging_overshoots: u32,
    prev_pct: Option<f64>,
    prev_error: Option<f64>,
}

impl SliderController {
    /// Create a controller aiming for `target_pct` (clamped to `0.0..=100.0`).
    pub fn new(config: SliderConfig, geometry: SliderGeometry, target_pct: f64) -> Self {
        let clamped_target = if target_pct.is_finite() {
            target_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        Self {
            config,
            geometry,
            target_pct: clamped_target,
            steps: 0,
            stalls: 0,
            diverging_overshoots: 0,
            prev_pct: None,
            prev_error: None,
        }
    }

    pub fn config(&self) -> SliderConfig {
        self.config
    }

    pub fn geometry(&self) -> SliderGeometry {
        self.geometry
    }

    pub fn target_pct(&self) -> f64 {
        self.target_pct
    }

    pub fn steps(&self) -> u32 {
        self.steps
    }

    pub fn stalls(&self) -> u32 {
        self.stalls
    }

    /// Reset internal loop counters for a new `target_pct`.
    pub fn reset(&mut self, target_pct: f64) {
        self.target_pct = if target_pct.is_finite() {
            target_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        self.steps = 0;
        self.stalls = 0;
        self.diverging_overshoots = 0;
        self.prev_pct = None;
        self.prev_error = None;
    }

    /// Evaluate the latest observed `current_pct` and produce the next drag step, or terminate.
    ///
    /// - `Ok(None)`: handle is within `tolerance_pct` of `target_pct` (converged).
    /// - `Ok(Some(step))`: perform the returned pixel drag from `drag_from` to `drag_to`.
    /// - `Err(outcome)`: aborted due to stall, step budget exhaustion, or diverging overshoot.
    pub fn next_step(&mut self, current_pct: f64) -> Result<Option<SliderStep>, SliderOutcome> {
        if !current_pct.is_finite() {
            return Err(SliderOutcome::Stalled {
                steps: self.steps,
                final_pct: self.prev_pct.unwrap_or(0.0),
                stalls: self.stalls,
            });
        }
        let current = current_pct.clamp(0.0, 100.0);
        let error = self.target_pct - current;

        if error.abs() <= self.config.tolerance_pct.max(0.0) {
            return Ok(None);
        }

        let mut stalled_now = false;
        if let Some(prev) = self.prev_pct {
            if (current - prev).abs() < STALL_EPSILON_PCT {
                self.stalls += 1;
                stalled_now = true;
            } else {
                self.stalls = 0;
            }
            if self.stalls >= self.config.max_stalls {
                return Err(SliderOutcome::Stalled {
                    steps: self.steps,
                    final_pct: current,
                    stalls: self.stalls,
                });
            }
        }

        let overshoot = self.prev_error.is_some_and(|pe| pe * error < 0.0);
        if overshoot && self.prev_error.is_some_and(|pe| error.abs() >= pe.abs()) {
            self.diverging_overshoots += 1;
            if self.diverging_overshoots >= self.config.max_stalls.max(1) {
                return Err(SliderOutcome::Overshoot {
                    steps: self.steps,
                    final_pct: current,
                    error_pct: error,
                });
            }
        } else {
            self.diverging_overshoots = 0;
        }

        if self.steps >= self.config.max_steps {
            return Err(SliderOutcome::MaxSteps {
                steps: self.steps,
                final_pct: current,
            });
        }

        let next_target = compute_next_drag_target(
            current,
            self.target_pct,
            self.config.kp,
            self.config.damping,
            self.prev_error,
        );
        let drag_from = self.geometry.point_at_pct(current);
        let drag_to = self.geometry.point_at_pct(next_target);

        self.steps += 1;
        self.prev_pct = Some(current);
        self.prev_error = Some(error);

        Ok(Some(SliderStep {
            step: self.steps,
            current_pct: current,
            target_pct: self.target_pct,
            error_pct: error,
            drag_from,
            drag_to,
            overshoot,
            stalled: stalled_now,
        }))
    }

    /// Execute the closed loop synchronously using `read_pct` and `drag(from, to)`.
    pub fn run_sync(
        &mut self,
        mut read_pct: impl FnMut() -> f64,
        mut drag: impl FnMut((i32, i32), (i32, i32)),
    ) -> SliderOutcome {
        loop {
            let current = read_pct();
            match self.next_step(current) {
                Ok(Some(step)) => drag(step.drag_from, step.drag_to),
                Ok(None) => {
                    return SliderOutcome::Converged {
                        steps: self.steps,
                        final_pct: current.clamp(0.0, 100.0),
                    };
                }
                Err(outcome) => return outcome,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn horizontal_geom() -> SliderGeometry {
        SliderGeometry {
            track_start: (100, 500),
            track_end: (1100, 500), // 1000 px wide -> 10 px per 1%
        }
    }

    #[test]
    fn default_config_matches_spec() {
        let cfg = SliderConfig::default();
        assert_eq!(cfg.tolerance_pct, 0.5);
        assert_eq!(cfg.kp, 0.85);
        assert_eq!(cfg.damping, 0.5);
        assert_eq!(cfg.max_steps, 10);
        assert_eq!(cfg.max_stalls, 3);
    }

    #[test]
    fn geometry_maps_horizontal_vertical_and_reversed_tracks() {
        let h = horizontal_geom();
        assert_eq!(h.point_at_pct(0.0), (100, 500));
        assert_eq!(h.point_at_pct(50.0), (600, 500));
        assert_eq!(h.point_at_pct(100.0), (1100, 500));
        assert_eq!(h.point_at_pct(-10.0), (100, 500));
        assert_eq!(h.point_at_pct(120.0), (1100, 500));

        // Vertical slider (bottom = 0%, top = 100%)
        let v = SliderGeometry {
            track_start: (400, 1600),
            track_end: (400, 600),
        };
        assert_eq!(v.point_at_pct(25.0), (400, 1350));
        assert_eq!(v.point_at_pct(75.0), (400, 850));
    }

    #[test]
    fn compute_next_drag_target_proportional_damping_and_clamp() {
        // Normal proportional step
        let t1 = compute_next_drag_target(20.0, 80.0, 0.85, 0.5, None);
        assert!((t1 - 71.0).abs() < 1e-9);

        // Same-sign previous error: no damping
        let t2 = compute_next_drag_target(71.0, 80.0, 0.85, 0.5, Some(60.0));
        assert!((t2 - (71.0 + 9.0 * 0.85)).abs() < 1e-9);

        // Sign flip (prev_error > 0, current error < 0): damped by 0.5
        let t_damp = compute_next_drag_target(86.0, 80.0, 0.85, 0.5, Some(60.0));
        assert!((t_damp - (86.0 - 6.0 * 0.85 * 0.5)).abs() < 1e-9);

        // Clamping at boundaries
        assert_eq!(compute_next_drag_target(95.0, 100.0, 2.0, 0.5, None), 100.0);
        assert_eq!(compute_next_drag_target(5.0, 0.0, 2.0, 0.5, None), 0.0);
    }

    #[test]
    fn already_within_tolerance_converges_in_zero_steps() {
        let mut ctrl = SliderController::new(SliderConfig::default(), horizontal_geom(), 50.0);
        let mut drags = 0;
        let outcome = ctrl.run_sync(|| 50.3, |_, _| drags += 1);
        assert_eq!(
            outcome,
            SliderOutcome::Converged {
                steps: 0,
                final_pct: 50.3,
            }
        );
        assert_eq!(drags, 0);
    }

    #[test]
    fn simulated_lossy_and_quantized_slider_converges() {
        // Simulated Android SeekBar:
        // - track 100..1100 (1000 px)
        // - 30% drag loss (only 70% of pixel delta transfers due to touch slop / lift)
        // - handle quantized to integer 1% ticks (so error <= 0.5% is always reachable)
        let geom = horizontal_geom();
        let pct = RefCell::new(10.0_f64);
        let mut ctrl = SliderController::new(SliderConfig::default(), geom, 73.0);

        let outcome = ctrl.run_sync(
            || *pct.borrow(),
            |from, to| {
                let delta_px = f64::from(to.0 - from.0) * 0.70;
                let delta_pct = delta_px / 10.0;
                let new_pct = (*pct.borrow() + delta_pct).round().clamp(0.0, 100.0);
                *pct.borrow_mut() = new_pct;
            },
        );

        match outcome {
            SliderOutcome::Converged { steps, final_pct } => {
                assert!(steps > 0 && steps <= 10, "unexpected step count {steps}");
                assert!((final_pct - 73.0).abs() <= 0.5);
            }
            other => panic!("expected Converged, got {other:?}"),
        }
    }

    #[test]
    fn simulated_overshooting_slider_recovers_via_damping() {
        // Slider has 1.4x gain on initial movement, causing step 1 to overshoot past target,
        // then damping pulls it back smoothly inside tolerance.
        let geom = horizontal_geom();
        let mut sim_pct = 20.0_f64;
        let mut ctrl = SliderController::new(SliderConfig::default(), geom, 60.0);
        let mut saw_overshoot = false;

        loop {
            match ctrl.next_step(sim_pct) {
                Ok(Some(step)) => {
                    if step.overshoot {
                        saw_overshoot = true;
                    }
                    let delta_px = f64::from(step.drag_to.0 - step.drag_from.0);
                    // 1.4x gain
                    sim_pct = (sim_pct + (delta_px * 1.4) / 10.0).clamp(0.0, 100.0);
                }
                Ok(None) => break,
                Err(other) => panic!("expected convergence after damping, got {other:?}"),
            }
        }
        assert!(saw_overshoot, "test setup should trigger an overshoot step");
        assert!((sim_pct - 60.0).abs() <= 0.5);
    }

    #[test]
    fn simulated_diverging_oscillation_reports_overshoot_failure() {
        // Pathological 3.5x gain with no damping (damping = 1.0) diverges across target.
        let geom = horizontal_geom();
        let cfg = SliderConfig {
            kp: 0.9,
            damping: 1.0,
            max_steps: 20,
            max_stalls: 3,
            ..SliderConfig::default()
        };
        let pct = RefCell::new(45.0_f64);
        let mut ctrl = SliderController::new(cfg, geom, 50.0);
        let outcome = ctrl.run_sync(
            || *pct.borrow(),
            |from, to| {
                let delta_px = f64::from(to.0 - from.0);
                let cur = *pct.borrow();
                *pct.borrow_mut() = (cur + (delta_px * 3.5) / 10.0).clamp(0.0, 100.0);
            },
        );
        assert!(
            matches!(outcome, SliderOutcome::Overshoot { .. }),
            "expected Overshoot failure, got {outcome:?}"
        );
    }

    #[test]
    fn simulated_stuck_slider_triggers_stalled() {
        let geom = horizontal_geom();
        let mut ctrl = SliderController::new(SliderConfig::default(), geom, 80.0);
        let mut drags = 0u32;
        let outcome = ctrl.run_sync(|| 25.0, |_, _| drags += 1);
        assert_eq!(
            outcome,
            SliderOutcome::Stalled {
                steps: 3,
                final_pct: 25.0,
                stalls: 3,
            }
        );
        assert_eq!(drags, 3);
    }

    #[test]
    fn simulated_crawling_slider_triggers_max_steps() {
        let geom = horizontal_geom();
        let cfg = SliderConfig {
            max_steps: 4,
            ..SliderConfig::default()
        };
        let pct = RefCell::new(0.0_f64);
        let mut ctrl = SliderController::new(cfg, geom, 90.0);
        let outcome = ctrl.run_sync(
            || *pct.borrow(),
            |_, _| {
                // Advances only 2% per drag regardless of command -> never stalls, exhausts max_steps.
                *pct.borrow_mut() += 2.0;
            },
        );
        assert_eq!(
            outcome,
            SliderOutcome::MaxSteps {
                steps: 4,
                final_pct: 8.0,
            }
        );
    }

    #[test]
    fn outcome_and_step_serialize_cleanly() {
        let outcome = SliderOutcome::Converged {
            steps: 3,
            final_pct: 64.5,
        };
        let json = serde_json::to_string(&outcome).unwrap();
        assert!(json.contains("\"outcome\":\"converged\""));
        let back: SliderOutcome = serde_json::from_str(&json).unwrap();
        assert_eq!(outcome, back);

        let step = SliderStep {
            step: 1,
            current_pct: 10.0,
            target_pct: 60.0,
            error_pct: 50.0,
            drag_from: (200, 500),
            drag_to: (625, 500),
            overshoot: false,
            stalled: false,
        };
        let sjson = serde_json::to_string(&step).unwrap();
        let sback: SliderStep = serde_json::from_str(&sjson).unwrap();
        assert_eq!(step, sback);
    }
}
