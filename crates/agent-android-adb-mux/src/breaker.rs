use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

/// Device failure classes tracked by the circuit breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeviceFailure {
    DeviceOffline,
    Unauthorized,
    AdbTimeout,
    UsbDisconnect,
}

impl DeviceFailure {
    /// Uppercase aliases matching the wire/audit failure names.
    pub const DEVICE_OFFLINE: Self = Self::DeviceOffline;
    pub const UNAUTHORIZED: Self = Self::Unauthorized;
    pub const ADB_TIMEOUT: Self = Self::AdbTimeout;
    pub const USB_DISCONNECT: Self = Self::UsbDisconnect;

    pub const ALL: [Self; 4] = [
        Self::DeviceOffline,
        Self::Unauthorized,
        Self::AdbTimeout,
        Self::UsbDisconnect,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceOffline => "DEVICE_OFFLINE",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::AdbTimeout => "ADB_TIMEOUT",
            Self::UsbDisconnect => "USB_DISCONNECT",
        }
    }

    pub fn parse(input: &str) -> Option<Self> {
        let normalized: String = input
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        match normalized.as_str() {
            "DEVICEOFFLINE" => Some(Self::DeviceOffline),
            "UNAUTHORIZED" => Some(Self::Unauthorized),
            "ADBTIMEOUT" => Some(Self::AdbTimeout),
            "USBDISCONNECT" => Some(Self::UsbDisconnect),
            _ => None,
        }
    }
}

impl fmt::Display for DeviceFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Circuit breaker state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitState {
    pub const CLOSED: Self = Self::Closed;
    pub const OPEN: Self = Self::Open;
    pub const HALF_OPEN: Self = Self::HalfOpen;

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

impl fmt::Display for CircuitState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-device breaker configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakerConfig {
    /// Consecutive failures required to open the circuit. Values below 1 are
    /// treated as 1.
    pub failure_threshold: u32,
    /// Minimum isolation time before a half-open probe is permitted.
    pub cooldown: Duration,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown: Duration::from_secs(30),
        }
    }
}

impl BreakerConfig {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold,
            cooldown,
        }
    }

    pub fn with_failure_threshold(mut self, failure_threshold: u32) -> Self {
        self.failure_threshold = failure_threshold;
        self
    }

    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }
}

/// Permission to execute one device action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakerPermit {
    pub serial: String,
    /// True when this permit is the circuit breaker's single half-open probe.
    pub is_probe: bool,
    pub granted_at: Instant,
}

/// Reason a breaker refused a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BreakerRejection {
    CircuitOpen {
        serial: String,
        retry_after: Option<Duration>,
        requires_usb_debug_auth: bool,
    },
    ProbeInFlight {
        serial: String,
    },
}

impl BreakerRejection {
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::CircuitOpen { retry_after, .. } => *retry_after,
            Self::ProbeInFlight { .. } => None,
        }
    }

    pub fn requires_usb_debug_auth(&self) -> bool {
        matches!(
            self,
            Self::CircuitOpen {
                requires_usb_debug_auth: true,
                ..
            }
        )
    }
}

impl fmt::Display for BreakerRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CircuitOpen {
                serial,
                retry_after,
                requires_usb_debug_auth,
            } => {
                if *requires_usb_debug_auth {
                    write!(
                        f,
                        "device {serial:?} is latched UNAUTHORIZED; USB debugging authorization is required"
                    )
                } else if let Some(retry_after) = retry_after {
                    write!(
                        f,
                        "circuit for {serial:?} is open; retry after {}ms",
                        retry_after.as_millis()
                    )
                } else {
                    write!(f, "circuit for {serial:?} is open")
                }
            }
            Self::ProbeInFlight { serial } => {
                write!(f, "half-open probe already in flight for {serial:?}")
            }
        }
    }
}

impl std::error::Error for BreakerRejection {}

/// Observable per-device breaker state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakerSnapshot {
    pub serial: String,
    pub state: CircuitState,
    pub consecutive_failures: u32,
    pub last_failure: Option<DeviceFailure>,
    pub opened_at: Option<Instant>,
    pub open_until: Option<Instant>,
    pub requires_usb_debug_auth: bool,
    pub probe_in_flight: bool,
    pub total_successes: u64,
    pub total_failures: u64,
    pub isolations: u64,
}

#[derive(Clone, Debug)]
struct DeviceCircuit {
    state: CircuitState,
    consecutive_failures: u32,
    last_failure: Option<DeviceFailure>,
    opened_at: Option<Instant>,
    open_until: Option<Instant>,
    requires_usb_debug_auth: bool,
    probe_in_flight: bool,
    total_successes: u64,
    total_failures: u64,
    isolations: u64,
}

impl DeviceCircuit {
    fn new() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            last_failure: None,
            opened_at: None,
            open_until: None,
            requires_usb_debug_auth: false,
            probe_in_flight: false,
            total_successes: 0,
            total_failures: 0,
            isolations: 0,
        }
    }

    fn snapshot(&self, serial: &str) -> BreakerSnapshot {
        BreakerSnapshot {
            serial: serial.to_string(),
            state: self.state,
            consecutive_failures: self.consecutive_failures,
            last_failure: self.last_failure,
            opened_at: self.opened_at,
            open_until: self.open_until,
            requires_usb_debug_auth: self.requires_usb_debug_auth,
            probe_in_flight: self.probe_in_flight,
            total_successes: self.total_successes,
            total_failures: self.total_failures,
            isolations: self.isolations,
        }
    }

    fn open(&mut self, now: Instant, cooldown: Duration) {
        self.state = CircuitState::Open;
        self.opened_at = Some(now);
        self.open_until = Some(now.checked_add(cooldown).unwrap_or(now));
        self.probe_in_flight = false;
        self.isolations = self.isolations.saturating_add(1);
    }
}

/// Per-device health circuit breaker.
///
/// Closed circuits allow execution. Consecutive failures at or above the
/// threshold isolate the device (`OPEN`) until the cooldown elapses; the next
/// request receives a single `HALF_OPEN` probe permit. A successful probe
/// closes the circuit and a failed probe reopens it. `UNAUTHORIZED` latches
/// `OPEN` permanently with `requires_usb_debug_auth = true` until
/// [`approve_usb_debug_auth`](Self::approve_usb_debug_auth) is called manually.
#[derive(Clone, Debug)]
pub struct DeviceHealthBreaker {
    config: BreakerConfig,
    devices: BTreeMap<String, DeviceCircuit>,
}

impl Default for DeviceHealthBreaker {
    fn default() -> Self {
        Self::new(BreakerConfig::default())
    }
}

impl DeviceHealthBreaker {
    pub fn new(config: BreakerConfig) -> Self {
        Self {
            config,
            devices: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &BreakerConfig {
        &self.config
    }

    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    pub fn serials(&self) -> Vec<&str> {
        self.devices.keys().map(String::as_str).collect()
    }

    /// Request permission to run one action on `serial` at `now`.
    ///
    /// While `OPEN` and past cooldown this transitions the device to
    /// `HALF_OPEN` and grants exactly one probe permit until the probe outcome
    /// is recorded.
    pub fn allow_request(
        &mut self,
        serial: &str,
        now: Instant,
    ) -> Result<BreakerPermit, BreakerRejection> {
        let circuit = self
            .devices
            .entry(serial.to_string())
            .or_insert_with(DeviceCircuit::new);
        match circuit.state {
            CircuitState::Closed => Ok(BreakerPermit {
                serial: serial.to_string(),
                is_probe: false,
                granted_at: now,
            }),
            CircuitState::Open => {
                if circuit.requires_usb_debug_auth {
                    return Err(BreakerRejection::CircuitOpen {
                        serial: serial.to_string(),
                        retry_after: None,
                        requires_usb_debug_auth: true,
                    });
                }
                let ready = circuit
                    .open_until
                    .is_none_or(|open_until| now >= open_until);
                if !ready {
                    return Err(BreakerRejection::CircuitOpen {
                        serial: serial.to_string(),
                        retry_after: circuit
                            .open_until
                            .map(|open_until| open_until.saturating_duration_since(now)),
                        requires_usb_debug_auth: false,
                    });
                }
                circuit.state = CircuitState::HalfOpen;
                if circuit.probe_in_flight {
                    return Err(BreakerRejection::ProbeInFlight {
                        serial: serial.to_string(),
                    });
                }
                circuit.probe_in_flight = true;
                Ok(BreakerPermit {
                    serial: serial.to_string(),
                    is_probe: true,
                    granted_at: now,
                })
            }
            CircuitState::HalfOpen => {
                if circuit.probe_in_flight {
                    Err(BreakerRejection::ProbeInFlight {
                        serial: serial.to_string(),
                    })
                } else {
                    circuit.probe_in_flight = true;
                    Ok(BreakerPermit {
                        serial: serial.to_string(),
                        is_probe: true,
                        granted_at: now,
                    })
                }
            }
        }
    }

    /// [`allow_request`](Self::allow_request) with `Instant::now()`.
    pub fn allow_request_now(&mut self, serial: &str) -> Result<BreakerPermit, BreakerRejection> {
        self.allow_request(serial, Instant::now())
    }

    /// Record a successful action, resetting consecutive failures and closing
    /// a `HALF_OPEN` circuit after its probe succeeds.
    pub fn record_success(&mut self, serial: &str, _now: Instant) -> BreakerSnapshot {
        let circuit = self
            .devices
            .entry(serial.to_string())
            .or_insert_with(DeviceCircuit::new);
        circuit.total_successes = circuit.total_successes.saturating_add(1);
        match circuit.state {
            CircuitState::Closed => {
                circuit.consecutive_failures = 0;
            }
            CircuitState::HalfOpen => {
                circuit.state = CircuitState::Closed;
                circuit.consecutive_failures = 0;
                circuit.opened_at = None;
                circuit.open_until = None;
                circuit.probe_in_flight = false;
            }
            CircuitState::Open => {
                // A late success from an earlier in-flight call must not close
                // an isolated or permanently latched circuit.
            }
        }
        circuit.snapshot(serial)
    }

    /// [`record_success`](Self::record_success) with `Instant::now()`.
    pub fn record_success_now(&mut self, serial: &str) -> BreakerSnapshot {
        self.record_success(serial, Instant::now())
    }

    /// Record a device failure at `now` and return the updated snapshot.
    pub fn record_failure(
        &mut self,
        serial: &str,
        failure: DeviceFailure,
        now: Instant,
    ) -> BreakerSnapshot {
        let threshold = self.config.failure_threshold.max(1);
        let cooldown = self.config.cooldown;
        let circuit = self
            .devices
            .entry(serial.to_string())
            .or_insert_with(DeviceCircuit::new);
        circuit.total_failures = circuit.total_failures.saturating_add(1);
        circuit.consecutive_failures = circuit.consecutive_failures.saturating_add(1);
        circuit.last_failure = Some(failure);

        if failure == DeviceFailure::Unauthorized {
            if !(circuit.state == CircuitState::Open && circuit.requires_usb_debug_auth) {
                circuit.isolations = circuit.isolations.saturating_add(1);
            }
            circuit.state = CircuitState::Open;
            circuit.requires_usb_debug_auth = true;
            circuit.opened_at = Some(now);
            circuit.open_until = None;
            circuit.probe_in_flight = false;
            return circuit.snapshot(serial);
        }

        if circuit.requires_usb_debug_auth {
            // Permanent latch: non-auth failures must not start a cooldown or
            // permit an automatic probe until manual approval.
            circuit.state = CircuitState::Open;
            circuit.open_until = None;
            circuit.probe_in_flight = false;
            return circuit.snapshot(serial);
        }

        match circuit.state {
            CircuitState::Closed => {
                if circuit.consecutive_failures >= threshold {
                    circuit.open(now, cooldown);
                }
            }
            CircuitState::HalfOpen => {
                circuit.open(now, cooldown);
            }
            CircuitState::Open => {
                circuit.probe_in_flight = false;
            }
        }
        circuit.snapshot(serial)
    }

    /// [`record_failure`](Self::record_failure) with `Instant::now()`.
    pub fn record_failure_now(&mut self, serial: &str, failure: DeviceFailure) -> BreakerSnapshot {
        self.record_failure(serial, failure, Instant::now())
    }

    /// Manually approve USB debugging authorization on a latched device.
    ///
    /// Clears the `UNAUTHORIZED` latch and returns the device to `CLOSED` with
    /// zeroed consecutive failures. Returns `true` only when a latch was
    /// actually cleared.
    pub fn approve_usb_debug_auth(&mut self, serial: &str, _now: Instant) -> bool {
        let Some(circuit) = self.devices.get_mut(serial) else {
            return false;
        };
        if !circuit.requires_usb_debug_auth {
            return false;
        }
        circuit.requires_usb_debug_auth = false;
        circuit.state = CircuitState::Closed;
        circuit.consecutive_failures = 0;
        circuit.opened_at = None;
        circuit.open_until = None;
        circuit.probe_in_flight = false;
        true
    }

    /// Whether `serial` is latched pending manual USB debugging approval.
    pub fn requires_usb_debug_auth(&self, serial: &str) -> bool {
        self.devices
            .get(serial)
            .is_some_and(|circuit| circuit.requires_usb_debug_auth)
    }

    /// Stored snapshot for `serial` without time-based state projection.
    pub fn snapshot(&self, serial: &str) -> Option<BreakerSnapshot> {
        self.devices.get(serial).map(|c| c.snapshot(serial))
    }

    /// Snapshot projected at `now`: an `OPEN` non-latched circuit whose cooldown
    /// has elapsed is reported as `HALF_OPEN` without consuming its probe.
    pub fn snapshot_at(&self, serial: &str, now: Instant) -> Option<BreakerSnapshot> {
        let circuit = self.devices.get(serial)?;
        let mut snapshot = circuit.snapshot(serial);
        snapshot.state = self.state_at(serial, now)?;
        Some(snapshot)
    }

    /// Effective state at `now` without mutating the breaker.
    pub fn state_at(&self, serial: &str, now: Instant) -> Option<CircuitState> {
        let circuit = self.devices.get(serial)?;
        let state = match circuit.state {
            CircuitState::Open
                if !circuit.requires_usb_debug_auth
                    && circuit
                        .open_until
                        .is_some_and(|open_until| now >= open_until) =>
            {
                CircuitState::HalfOpen
            }
            other => other,
        };
        Some(state)
    }

    /// Snapshot of every known device in deterministic serial order.
    pub fn snapshots(&self) -> Vec<BreakerSnapshot> {
        self.devices
            .iter()
            .map(|(serial, circuit)| circuit.snapshot(serial))
            .collect()
    }

    /// Sum of isolation transitions across all devices.
    pub fn total_isolations(&self) -> u64 {
        self.devices
            .values()
            .map(|circuit| circuit.isolations)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    #[test]
    fn failure_labels_roundtrip() {
        for failure in DeviceFailure::ALL {
            assert_eq!(DeviceFailure::parse(failure.as_str()), Some(failure));
        }
        assert_eq!(
            DeviceFailure::parse("device-offline"),
            Some(DeviceFailure::DeviceOffline)
        );
        assert_eq!(DeviceFailure::parse("nope"), None);
        assert_eq!(CircuitState::HALF_OPEN.as_str(), "half_open");
    }

    #[test]
    fn opens_after_consecutive_threshold_and_rejects() {
        let start = t0();
        let config = BreakerConfig::new(2, Duration::from_millis(100));
        let mut breaker = DeviceHealthBreaker::new(config);

        assert!(!breaker.allow_request("S21", start).unwrap().is_probe);
        breaker.record_failure("S21", DeviceFailure::DEVICE_OFFLINE, start);
        let snap = breaker.snapshot("S21").unwrap();
        assert_eq!(snap.state, CircuitState::Closed);
        assert_eq!(snap.consecutive_failures, 1);

        let snap = breaker.record_failure("S21", DeviceFailure::ADB_TIMEOUT, start);
        assert_eq!(snap.state, CircuitState::Open);
        assert_eq!(snap.consecutive_failures, 2);
        assert_eq!(snap.isolations, 1);
        assert_eq!(snap.last_failure, Some(DeviceFailure::AdbTimeout));
        assert_eq!(snap.open_until, Some(start + Duration::from_millis(100)));

        let rejection = breaker
            .allow_request("S21", start + Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(rejection.retry_after(), Some(Duration::from_millis(50)));
        assert!(!rejection.requires_usb_debug_auth());
    }

    #[test]
    fn success_resets_consecutive_failure_count() {
        let start = t0();
        let mut breaker =
            DeviceHealthBreaker::new(BreakerConfig::new(3, Duration::from_millis(100)));
        breaker.record_failure("S8", DeviceFailure::USB_DISCONNECT, start);
        breaker.record_failure("S8", DeviceFailure::USB_DISCONNECT, start);
        let snap = breaker.record_success("S8", start);
        assert_eq!(snap.consecutive_failures, 0);
        assert_eq!(snap.state, CircuitState::Closed);
        breaker.record_failure("S8", DeviceFailure::USB_DISCONNECT, start);
        breaker.record_failure("S8", DeviceFailure::USB_DISCONNECT, start);
        assert_eq!(breaker.snapshot("S8").unwrap().state, CircuitState::Closed);
        breaker.record_failure("S8", DeviceFailure::USB_DISCONNECT, start);
        assert_eq!(breaker.snapshot("S8").unwrap().state, CircuitState::Open);
    }

    #[test]
    fn cooldown_half_open_single_probe_success_closes() {
        let start = t0();
        let mut breaker =
            DeviceHealthBreaker::new(BreakerConfig::new(1, Duration::from_millis(100)));
        breaker.record_failure("S21", DeviceFailure::DEVICE_OFFLINE, start);
        let after_cooldown = start + Duration::from_millis(100);
        assert_eq!(
            breaker.state_at("S21", after_cooldown),
            Some(CircuitState::HalfOpen)
        );
        assert_eq!(breaker.snapshot("S21").unwrap().state, CircuitState::Open);
        assert_eq!(
            breaker.snapshot_at("S21", after_cooldown).unwrap().state,
            CircuitState::HalfOpen
        );

        let probe = breaker.allow_request("S21", after_cooldown).unwrap();
        assert!(probe.is_probe);
        let snap = breaker.snapshot("S21").unwrap();
        assert_eq!(snap.state, CircuitState::HalfOpen);
        assert!(snap.probe_in_flight);
        let second = breaker.allow_request("S21", after_cooldown).unwrap_err();
        assert_eq!(
            second,
            BreakerRejection::ProbeInFlight {
                serial: "S21".to_string()
            }
        );

        let closed = breaker.record_success("S21", after_cooldown);
        assert_eq!(closed.state, CircuitState::Closed);
        assert!(!closed.probe_in_flight);
        assert_eq!(closed.consecutive_failures, 0);
        assert!(
            !breaker
                .allow_request("S21", after_cooldown)
                .unwrap()
                .is_probe
        );
    }

    #[test]
    fn failed_half_open_probe_reopens_for_full_cooldown() {
        let start = t0();
        let mut breaker =
            DeviceHealthBreaker::new(BreakerConfig::new(1, Duration::from_millis(100)));
        breaker.record_failure("G7", DeviceFailure::ADB_TIMEOUT, start);
        let first_probe_time = start + Duration::from_millis(100);
        let permit = breaker.allow_request("G7", first_probe_time).unwrap();
        assert!(permit.is_probe);
        let reopened = breaker.record_failure("G7", DeviceFailure::ADB_TIMEOUT, first_probe_time);
        assert_eq!(reopened.state, CircuitState::Open);
        assert_eq!(reopened.isolations, 2);
        assert_eq!(
            reopened.open_until,
            Some(first_probe_time + Duration::from_millis(100))
        );
        assert!(breaker
            .allow_request("G7", first_probe_time + Duration::from_millis(50))
            .is_err());
        let second_probe = breaker
            .allow_request("G7", first_probe_time + Duration::from_millis(100))
            .unwrap();
        assert!(second_probe.is_probe);
    }

    #[test]
    fn unauthorized_latches_until_manual_approval() {
        let start = t0();
        let mut breaker =
            DeviceHealthBreaker::new(BreakerConfig::new(3, Duration::from_millis(50)));
        breaker.record_failure("S8", DeviceFailure::UNAUTHORIZED, start);
        let snap = breaker.snapshot("S8").unwrap();
        assert_eq!(snap.state, CircuitState::Open);
        assert!(snap.requires_usb_debug_auth);
        assert_eq!(snap.open_until, None);
        assert_eq!(snap.isolations, 1);
        assert!(breaker.requires_usb_debug_auth("S8"));

        // Non-auth failures do not unlatch or schedule a cooldown.
        breaker.record_failure("S8", DeviceFailure::USB_DISCONNECT, start);
        let snap = breaker.snapshot("S8").unwrap();
        assert!(snap.requires_usb_debug_auth);
        assert_eq!(snap.open_until, None);
        assert_eq!(snap.isolations, 1);

        // Even long after cooldown the latched device rejects with auth flag.
        let later = start + Duration::from_secs(3600);
        let rejection = breaker.allow_request("S8", later).unwrap_err();
        assert!(rejection.requires_usb_debug_auth());
        assert_eq!(rejection.retry_after(), None);
        assert_eq!(breaker.state_at("S8", later), Some(CircuitState::Open));

        assert!(breaker.approve_usb_debug_auth("S8", later));
        assert!(!breaker.approve_usb_debug_auth("S8", later));
        assert!(!breaker.requires_usb_debug_auth("S8"));
        let snap = breaker.snapshot("S8").unwrap();
        assert_eq!(snap.state, CircuitState::Closed);
        assert_eq!(snap.consecutive_failures, 0);
        assert!(!snap.requires_usb_debug_auth);
        assert!(!breaker.allow_request("S8", later).unwrap().is_probe);
    }

    #[test]
    fn devices_are_isolated_independently() {
        let start = t0();
        let mut breaker =
            DeviceHealthBreaker::new(BreakerConfig::new(1, Duration::from_millis(100)));
        breaker.record_failure("S21", DeviceFailure::DEVICE_OFFLINE, start);
        assert!(breaker.allow_request("S21", start).is_err());
        assert!(breaker.allow_request("S8", start).is_ok());
        assert!(breaker.allow_request("G7", start).is_ok());
        assert_eq!(breaker.device_count(), 3);
        assert_eq!(breaker.serials(), vec!["G7", "S21", "S8"]);
        assert_eq!(breaker.total_isolations(), 1);
    }

    #[test]
    fn all_failure_kinds_open_or_latch() {
        let start = t0();
        for failure in DeviceFailure::ALL {
            let mut breaker =
                DeviceHealthBreaker::new(BreakerConfig::new(1, Duration::from_millis(10)));
            let snap = breaker.record_failure("S21", failure, start);
            assert_eq!(snap.state, CircuitState::Open);
            assert_eq!(
                snap.requires_usb_debug_auth,
                failure == DeviceFailure::UNAUTHORIZED
            );
            assert_eq!(snap.last_failure, Some(failure));
        }
    }

    #[test]
    fn zero_threshold_behaves_as_one_and_zero_cooldown_probes_immediately() {
        let start = t0();
        let mut breaker = DeviceHealthBreaker::new(BreakerConfig {
            failure_threshold: 0,
            cooldown: Duration::ZERO,
        });
        breaker.record_failure("S21", DeviceFailure::DEVICE_OFFLINE, start);
        assert_eq!(breaker.snapshot("S21").unwrap().state, CircuitState::Open);
        let permit = breaker.allow_request("S21", start).unwrap();
        assert!(permit.is_probe);
        breaker.record_success("S21", start);
        assert_eq!(breaker.snapshot("S21").unwrap().state, CircuitState::Closed);
    }

    #[test]
    fn unknown_devices_are_closed_and_have_no_snapshot() {
        let start = t0();
        let mut breaker = DeviceHealthBreaker::default();
        assert!(breaker.snapshot("new").is_none());
        assert!(!breaker.requires_usb_debug_auth("new"));
        assert!(!breaker.approve_usb_debug_auth("new", start));
        assert!(!breaker.allow_request("new", start).unwrap().is_probe);
        assert_eq!(breaker.snapshot("new").unwrap().state, CircuitState::Closed);
    }
}
