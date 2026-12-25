use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use android_core_platform::redaction::Redactor;

/// Task priority levels ordered from highest (`EmergencyStop`) to lowest
/// (`BackgroundHealth`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    EmergencyStop = 0,
    InteractiveAct = 1,
    ReadOnlySms = 2,
    BackgroundHealth = 3,
}

impl Priority {
    /// Uppercase aliases matching the wire/audit priority names.
    pub const EMERGENCY_STOP: Self = Self::EmergencyStop;
    pub const INTERACTIVE_ACT: Self = Self::InteractiveAct;
    pub const READ_ONLY_SMS: Self = Self::ReadOnlySms;
    pub const BACKGROUND_HEALTH: Self = Self::BackgroundHealth;

    /// All priorities ordered from highest to lowest.
    pub const ALL: [Self; 4] = [
        Self::EmergencyStop,
        Self::InteractiveAct,
        Self::ReadOnlySms,
        Self::BackgroundHealth,
    ];

    /// Numeric rank: `0` is the highest priority.
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Convert a numeric rank back into a priority.
    pub const fn from_rank(rank: u8) -> Option<Self> {
        match rank {
            0 => Some(Self::EmergencyStop),
            1 => Some(Self::InteractiveAct),
            2 => Some(Self::ReadOnlySms),
            3 => Some(Self::BackgroundHealth),
            _ => None,
        }
    }

    /// Stable uppercase label used in logs and CLI output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmergencyStop => "EMERGENCY_STOP",
            Self::InteractiveAct => "INTERACTIVE_ACT",
            Self::ReadOnlySms => "READ_ONLY_SMS",
            Self::BackgroundHealth => "BACKGROUND_HEALTH",
        }
    }

    /// Parse a priority label (case-insensitive, accepts `-` or space).
    pub fn parse(input: &str) -> Option<Self> {
        let normalized: String = input
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        match normalized.as_str() {
            "EMERGENCYSTOP" => Some(Self::EmergencyStop),
            "INTERACTIVEACT" => Some(Self::InteractiveAct),
            "READONLYSMS" => Some(Self::ReadOnlySms),
            "BACKGROUNDHEALTH" => Some(Self::BackgroundHealth),
            _ => None,
        }
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scheduler aging configuration.
///
/// Every `aging_quantum` a queued task waits, its effective rank improves by
/// one level until `max_aging_steps` is reached or it reaches rank 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerConfig {
    pub aging_quantum: Duration,
    pub max_aging_steps: u8,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            aging_quantum: Duration::from_millis(500),
            max_aging_steps: 3,
        }
    }
}

impl SchedulerConfig {
    pub fn new(aging_quantum: Duration, max_aging_steps: u8) -> Self {
        Self {
            aging_quantum,
            max_aging_steps,
        }
    }

    pub fn with_aging_quantum(mut self, quantum: Duration) -> Self {
        self.aging_quantum = quantum;
        self
    }

    pub fn with_max_aging_steps(mut self, steps: u8) -> Self {
        self.max_aging_steps = steps;
        self
    }
}

/// Stable task identifier assigned by [`DeviceMuxScheduler`].
pub type TaskId = u64;

/// Queued task metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct MuxTask {
    pub id: TaskId,
    pub serial: String,
    pub priority: Priority,
    pub action: String,
    pub enqueued_at: Instant,
    pub sequence: u64,
}

impl fmt::Debug for MuxTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_action = Redactor::new().redact(&self.action);
        f.debug_struct("MuxTask")
            .field("id", &self.id)
            .field("serial", &self.serial)
            .field("priority", &self.priority)
            .field("action", &redacted_action)
            .field("enqueued_at", &self.enqueued_at)
            .field("sequence", &self.sequence)
            .finish()
    }
}

/// Result of dispatching one task; holds the device's exclusive slot until
/// [`DeviceMuxScheduler::complete`] is called.
#[derive(Clone, PartialEq, Eq)]
pub struct DispatchTicket {
    pub task_id: TaskId,
    pub serial: String,
    pub priority: Priority,
    pub effective_priority: Priority,
    pub action: String,
    pub enqueued_at: Instant,
    pub dispatched_at: Instant,
    pub wait_time: Duration,
}

impl fmt::Debug for DispatchTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_action = Redactor::new().redact(&self.action);
        f.debug_struct("DispatchTicket")
            .field("task_id", &self.task_id)
            .field("serial", &self.serial)
            .field("priority", &self.priority)
            .field("effective_priority", &self.effective_priority)
            .field("action", &redacted_action)
            .field("enqueued_at", &self.enqueued_at)
            .field("dispatched_at", &self.dispatched_at)
            .field("wait_time", &self.wait_time)
            .finish()
    }
}

impl DispatchTicket {
    /// True when aging raised this task above its base priority.
    pub fn was_aged(&self) -> bool {
        self.effective_priority != self.priority
    }
}

/// Cumulative scheduler counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchedulerStats {
    pub submitted: u64,
    pub dispatched: u64,
    pub completed: u64,
    pub aged_dispatches: u64,
    pub max_wait: Duration,
    pub submitted_by_priority: [u64; 4],
    pub dispatched_by_priority: [u64; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchedulerError {
    UnknownDevice {
        serial: String,
    },
    TaskNotActive {
        serial: String,
        task_id: TaskId,
        active_task: Option<TaskId>,
    },
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownDevice { serial } => {
                write!(f, "unknown device serial {serial:?}")
            }
            Self::TaskNotActive {
                serial,
                task_id,
                active_task,
            } => match active_task {
                Some(active) => write!(
                    f,
                    "task {task_id} is not active on {serial:?} (active task: {active})"
                ),
                None => write!(f, "task {task_id} is not active on {serial:?}"),
            },
        }
    }
}

impl std::error::Error for SchedulerError {}

#[derive(Clone, Debug)]
struct DeviceQueue {
    lanes: [VecDeque<MuxTask>; 4],
    active: Option<DispatchTicket>,
}

impl DeviceQueue {
    fn new() -> Self {
        Self {
            lanes: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            active: None,
        }
    }

    fn pending_count(&self) -> usize {
        self.lanes.iter().map(VecDeque::len).sum()
    }
}

/// Per-device fair priority scheduler.
///
/// Each serial has independent queues and at most one active dispatch. Tasks
/// for distinct serials dispatch independently and can be drained in a single
/// [`dispatch_ready_at`](Self::dispatch_ready_at) call.
#[derive(Clone, Debug)]
pub struct DeviceMuxScheduler {
    config: SchedulerConfig,
    devices: BTreeMap<String, DeviceQueue>,
    next_task_id: TaskId,
    stats: SchedulerStats,
}

impl Default for DeviceMuxScheduler {
    fn default() -> Self {
        Self::new(SchedulerConfig::default())
    }
}

impl DeviceMuxScheduler {
    pub fn new(config: SchedulerConfig) -> Self {
        Self {
            config,
            devices: BTreeMap::new(),
            next_task_id: 1,
            stats: SchedulerStats::default(),
        }
    }

    pub fn config(&self) -> &SchedulerConfig {
        &self.config
    }

    pub fn stats(&self) -> &SchedulerStats {
        &self.stats
    }

    /// Submit a task stamped with `Instant::now()`.
    pub fn submit(
        &mut self,
        serial: impl Into<String>,
        priority: Priority,
        action: impl Into<String>,
    ) -> TaskId {
        self.submit_at(serial, priority, action, Instant::now())
    }

    /// Submit a task with an explicit enqueue time (for deterministic tests
    /// and simulations).
    pub fn submit_at(
        &mut self,
        serial: impl Into<String>,
        priority: Priority,
        action: impl Into<String>,
        enqueued_at: Instant,
    ) -> TaskId {
        let id = self.next_task_id;
        self.next_task_id = self.next_task_id.saturating_add(1);
        let serial = serial.into();
        let task = MuxTask {
            id,
            serial: serial.clone(),
            priority,
            action: action.into(),
            enqueued_at,
            sequence: id,
        };
        let queue = self.devices.entry(serial).or_insert_with(DeviceQueue::new);
        let lane = &mut queue.lanes[priority.rank() as usize];
        // Keep each priority lane ordered by enqueue time even when callers
        // pass explicit non-monotonic `enqueued_at` values via `submit_at`.
        let mut insert_at = lane.len();
        while insert_at > 0 {
            let previous = &lane[insert_at - 1];
            if (task.enqueued_at, task.sequence) < (previous.enqueued_at, previous.sequence) {
                insert_at -= 1;
            } else {
                break;
            }
        }
        lane.insert(insert_at, task);
        self.stats.submitted = self.stats.submitted.saturating_add(1);
        self.stats.submitted_by_priority[priority.rank() as usize] =
            self.stats.submitted_by_priority[priority.rank() as usize].saturating_add(1);
        id
    }

    /// Number of queued (not yet dispatched) tasks for a serial.
    pub fn pending(&self, serial: &str) -> usize {
        self.devices
            .get(serial)
            .map_or(0, DeviceQueue::pending_count)
    }

    /// Total queued tasks across all devices.
    pub fn pending_total(&self) -> usize {
        self.devices.values().map(DeviceQueue::pending_count).sum()
    }

    /// Number of serials currently holding an active dispatch.
    pub fn active_count(&self) -> usize {
        self.devices
            .values()
            .filter(|queue| queue.active.is_some())
            .count()
    }

    /// Whether a serial has an in-flight dispatch.
    pub fn is_busy(&self, serial: &str) -> bool {
        self.devices
            .get(serial)
            .is_some_and(|queue| queue.active.is_some())
    }

    /// Active dispatch for a serial, if any.
    pub fn active_ticket(&self, serial: &str) -> Option<&DispatchTicket> {
        self.devices
            .get(serial)
            .and_then(|queue| queue.active.as_ref())
    }

    /// Known device serials in deterministic sorted order.
    pub fn device_serials(&self) -> Vec<&str> {
        self.devices.keys().map(String::as_str).collect()
    }

    /// Dispatch the best queued task for `serial` using `Instant::now()`.
    pub fn dispatch_next(&mut self, serial: &str) -> Option<DispatchTicket> {
        self.dispatch_next_at(serial, Instant::now())
    }

    /// Dispatch the best queued task for `serial` at `now`.
    ///
    /// Returns `None` when the serial is already busy or has no queued task.
    pub fn dispatch_next_at(&mut self, serial: &str, now: Instant) -> Option<DispatchTicket> {
        let Self {
            config,
            devices,
            stats,
            ..
        } = self;
        let queue = devices.get_mut(serial)?;
        dispatch_one(queue, config, stats, now)
    }

    /// Dispatch at most one task for every idle serial using `Instant::now()`.
    pub fn dispatch_ready(&mut self) -> Vec<DispatchTicket> {
        self.dispatch_ready_at(Instant::now())
    }

    /// Dispatch at most one task for every idle serial at `now`.
    ///
    /// Iteration follows sorted serial order, so output is deterministic.
    pub fn dispatch_ready_at(&mut self, now: Instant) -> Vec<DispatchTicket> {
        let Self {
            config,
            devices,
            stats,
            ..
        } = self;
        let mut tickets = Vec::new();
        for queue in devices.values_mut() {
            if let Some(ticket) = dispatch_one(queue, config, stats, now) {
                tickets.push(ticket);
            }
        }
        tickets
    }

    /// Release a serial's exclusive slot after finishing `task_id`.
    pub fn complete(
        &mut self,
        serial: &str,
        task_id: TaskId,
    ) -> Result<DispatchTicket, SchedulerError> {
        let queue = self
            .devices
            .get_mut(serial)
            .ok_or_else(|| SchedulerError::UnknownDevice {
                serial: serial.to_string(),
            })?;
        let active_task = queue.active.as_ref().map(|ticket| ticket.task_id);
        if active_task != Some(task_id) {
            return Err(SchedulerError::TaskNotActive {
                serial: serial.to_string(),
                task_id,
                active_task,
            });
        }
        let ticket = queue
            .active
            .take()
            .expect("active task checked immediately above");
        self.stats.completed = self.stats.completed.saturating_add(1);
        Ok(ticket)
    }

    /// Complete the task represented by a [`DispatchTicket`].
    pub fn complete_ticket(
        &mut self,
        ticket: &DispatchTicket,
    ) -> Result<DispatchTicket, SchedulerError> {
        self.complete(&ticket.serial, ticket.task_id)
    }
}

fn effective_rank(task: &MuxTask, config: &SchedulerConfig, now: Instant) -> u8 {
    let base = task.priority.rank();
    if config.max_aging_steps == 0 || config.aging_quantum.is_zero() {
        return base;
    }
    let elapsed = now.saturating_duration_since(task.enqueued_at);
    let quantum_nanos = config.aging_quantum.as_nanos();
    if quantum_nanos == 0 {
        return base;
    }
    let steps = elapsed.as_nanos() / quantum_nanos;
    let steps = steps.min(u128::from(u8::MAX)) as u8;
    let steps = steps.min(config.max_aging_steps);
    base.saturating_sub(steps)
}

fn dispatch_one(
    queue: &mut DeviceQueue,
    config: &SchedulerConfig,
    stats: &mut SchedulerStats,
    now: Instant,
) -> Option<DispatchTicket> {
    if queue.active.is_some() {
        return None;
    }
    let mut best: Option<(u8, Instant, u64, usize)> = None;
    for (lane_index, lane) in queue.lanes.iter().enumerate() {
        if let Some(task) = lane.front() {
            let rank = effective_rank(task, config, now);
            let key = (rank, task.enqueued_at, task.sequence, lane_index);
            if best.is_none_or(|current| key < current) {
                best = Some(key);
            }
        }
    }
    let (_, _, _, lane_index) = best?;
    let task = queue.lanes[lane_index].pop_front()?;
    let effective_priority_rank = effective_rank(&task, config, now);
    let effective_priority = Priority::from_rank(effective_priority_rank).unwrap_or(task.priority);
    let wait_time = now.saturating_duration_since(task.enqueued_at);
    let ticket = DispatchTicket {
        task_id: task.id,
        serial: task.serial,
        priority: task.priority,
        effective_priority,
        action: task.action,
        enqueued_at: task.enqueued_at,
        dispatched_at: now,
        wait_time,
    };
    stats.dispatched = stats.dispatched.saturating_add(1);
    stats.dispatched_by_priority[task.priority.rank() as usize] =
        stats.dispatched_by_priority[task.priority.rank() as usize].saturating_add(1);
    if ticket.was_aged() {
        stats.aged_dispatches = stats.aged_dispatches.saturating_add(1);
    }
    if wait_time > stats.max_wait {
        stats.max_wait = wait_time;
    }
    queue.active = Some(ticket.clone());
    Some(ticket)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Instant {
        Instant::now()
    }

    #[test]
    fn priority_ordering_and_fifo_tie_break() {
        let now = base();
        let mut scheduler = DeviceMuxScheduler::default();
        let bg = scheduler.submit_at("S21", Priority::BackgroundHealth, "health", now);
        let sms = scheduler.submit_at("S21", Priority::ReadOnlySms, "sms", now);
        let act1 = scheduler.submit_at("S21", Priority::InteractiveAct, "tap1", now);
        let act2 = scheduler.submit_at("S21", Priority::InteractiveAct, "tap2", now);
        let estop = scheduler.submit_at("S21", Priority::EmergencyStop, "estop", now);

        let mut order = Vec::new();
        while let Some(ticket) = scheduler.dispatch_next_at("S21", now) {
            order.push(ticket.task_id);
            scheduler.complete_ticket(&ticket).unwrap();
        }
        assert_eq!(order, vec![estop, act1, act2, sms, bg]);
        assert_eq!(scheduler.stats().completed, 5);
    }

    #[test]
    fn aging_prevents_starvation_under_continuous_high_priority_load() {
        let t0 = base();
        let mut scheduler = DeviceMuxScheduler::new(SchedulerConfig::new(
            Duration::from_millis(100),
            Priority::ALL.len() as u8,
        ));
        let health = scheduler.submit_at("S21", Priority::BackgroundHealth, "health", t0);

        // After 3 aging quanta (300ms), BackgroundHealth (rank 3) reaches rank 0
        // with an earlier enqueued_at than freshly submitted EmergencyStop tasks.
        let mut health_dispatched_at = None;
        for step in 0..=4u64 {
            let now = t0 + Duration::from_millis(step * 100);
            let emergency = scheduler.submit_at("S21", Priority::EmergencyStop, "estop", now);
            let ticket = scheduler.dispatch_next_at("S21", now).unwrap();
            scheduler.complete("S21", ticket.task_id).unwrap();
            if ticket.task_id == health {
                health_dispatched_at = Some(step);
                assert_eq!(ticket.effective_priority, Priority::EmergencyStop);
                assert!(ticket.was_aged());
                assert_eq!(ticket.wait_time, Duration::from_millis(300));
                assert!(emergency > 0);
                break;
            }
        }
        assert_eq!(health_dispatched_at, Some(3));
        assert_eq!(scheduler.stats().aged_dispatches, 1);
    }

    #[test]
    fn exclusive_per_serial_parallel_across_serials() {
        let now = base();
        let mut scheduler = DeviceMuxScheduler::default();
        scheduler.submit_at("S21", Priority::InteractiveAct, "a1", now);
        scheduler.submit_at("S8", Priority::InteractiveAct, "b1", now);
        scheduler.submit_at("G7", Priority::InteractiveAct, "c1", now);
        scheduler.submit_at("S21", Priority::ReadOnlySms, "a2", now);

        let tickets = scheduler.dispatch_ready_at(now);
        assert_eq!(
            tickets
                .iter()
                .map(|ticket| ticket.serial.as_str())
                .collect::<Vec<_>>(),
            vec!["G7", "S21", "S8"]
        );
        assert!(scheduler.is_busy("S21"));
        assert_eq!(scheduler.active_count(), 3);
        assert_eq!(scheduler.pending("S21"), 1);

        // No same-serial overlap while active; other serials also occupied.
        assert!(scheduler.dispatch_next_at("S21", now).is_none());
        assert!(scheduler.dispatch_ready_at(now).is_empty());

        let s21_ticket = tickets
            .iter()
            .find(|ticket| ticket.serial == "S21")
            .unwrap();
        scheduler.complete_ticket(s21_ticket).unwrap();
        assert!(!scheduler.is_busy("S21"));
        let next = scheduler.dispatch_next_at("S21", now).unwrap();
        assert_eq!(next.action, "a2");
        assert_eq!(next.priority, Priority::ReadOnlySms);
    }

    #[test]
    fn wrong_completion_is_rejected() {
        let now = base();
        let mut scheduler = DeviceMuxScheduler::default();
        let id = scheduler.submit_at("S21", Priority::InteractiveAct, "tap", now);
        assert_eq!(
            scheduler.complete("S21", id),
            Err(SchedulerError::TaskNotActive {
                serial: "S21".to_string(),
                task_id: id,
                active_task: None,
            })
        );
        let ticket = scheduler.dispatch_next_at("S21", now).unwrap();
        assert_eq!(
            scheduler.complete("S21", ticket.task_id + 1),
            Err(SchedulerError::TaskNotActive {
                serial: "S21".to_string(),
                task_id: ticket.task_id + 1,
                active_task: Some(ticket.task_id),
            })
        );
        assert_eq!(
            scheduler.complete("nope", 1),
            Err(SchedulerError::UnknownDevice {
                serial: "nope".to_string()
            })
        );
    }

    #[test]
    fn zero_aging_quantum_disables_aging() {
        let t0 = base();
        let mut scheduler = DeviceMuxScheduler::new(SchedulerConfig::new(Duration::ZERO, 3));
        scheduler.submit_at("S21", Priority::BackgroundHealth, "health", t0);
        let now = t0 + Duration::from_secs(10);
        scheduler.submit_at("S21", Priority::EmergencyStop, "stop", now);
        let ticket = scheduler.dispatch_next_at("S21", now).unwrap();
        assert_eq!(ticket.priority, Priority::EmergencyStop);
        assert!(!ticket.was_aged());
    }

    #[test]
    fn large_queue_dispatches_deterministically() {
        let t0 = base();
        let mut scheduler = DeviceMuxScheduler::default();
        let mut counts = [0usize; 4];
        for index in 0..1000u64 {
            let serial = match index % 3 {
                0 => "S21",
                1 => "S8",
                _ => "G7",
            };
            let priority = Priority::ALL[(index as usize) % 4];
            scheduler.submit_at(serial, priority, "op", t0);
            counts[priority.rank() as usize] += 1;
        }
        let mut dispatched = 0;
        while scheduler.pending_total() > 0 || scheduler.active_count() > 0 {
            for ticket in scheduler.dispatch_ready_at(t0) {
                scheduler.complete_ticket(&ticket).unwrap();
                dispatched += 1;
            }
        }
        assert_eq!(dispatched, 1000);
        assert_eq!(scheduler.stats().completed, 1000);
        for (index, count) in counts.iter().enumerate() {
            assert_eq!(
                scheduler.stats().submitted_by_priority[index],
                *count as u64
            );
            assert_eq!(
                scheduler.stats().dispatched_by_priority[index],
                *count as u64
            );
        }
    }

    #[test]
    fn debug_redacts_action_secrets() {
        let now = base();
        let mut scheduler = DeviceMuxScheduler::default();
        scheduler.submit_at(
            "S21",
            Priority::InteractiveAct,
            "tap api_key=sk-secret-1234567890abcdef",
            now,
        );
        let ticket = scheduler.dispatch_next_at("S21", now).unwrap();
        let dbg = format!("{ticket:?}");
        assert!(!dbg.contains("sk-secret-1234567890abcdef"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
