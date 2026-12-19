//! Environment-configured runtime facade for `android-ilux-cutover`.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use crate::{
    cutover::{
        AdbLease, AdbLeaseCutoverRouter, AdbLeaseRequest, AuditEvent, CutoverMode, LeaseError,
        LeaseGrant, LeaseWireContract, LocalAdbLeases, PurchaseCutoverRouter, PurchaseDecision,
        PurchaseIntent, PurchaseOutcome, PurchaseProof,
    },
    http_client::{ClientError, IluxClient, RequestId},
};

pub const ENV_ILUX_CORE_MODE: &str = "ILUX_CORE_MODE";
pub const ENV_ILUX_CORE_ADDR: &str = "ILUX_CORE_ADDR";
pub const ENV_ILUX_CORE_TIMEOUT_MS: &str = "ILUX_CORE_TIMEOUT_MS";
pub const ENV_ILUX_CORE_LEASE_CONTRACT: &str = "ILUX_CORE_LEASE_CONTRACT";

pub const DEFAULT_ILUX_CORE_PORT: u16 = 18790;
pub const DEFAULT_ILUX_CORE_ADDR: &str = "127.0.0.1:18790";
pub const DEFAULT_ILUX_CORE_TIMEOUT_MS: u64 = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeConfigError {
    InvalidMode,
    InvalidAddr,
    InvalidTimeout,
    InvalidLeaseContract,
    Client(ClientError),
}

impl From<ClientError> for RuntimeConfigError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl fmt::Display for RuntimeConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMode => write!(
                f,
                "{ENV_ILUX_CORE_MODE} must be one of: off, shadow, primary"
            ),
            Self::InvalidAddr => write!(
                f,
                "{ENV_ILUX_CORE_ADDR} must be a numeric loopback socket address (host:port)"
            ),
            Self::InvalidTimeout => write!(
                f,
                "{ENV_ILUX_CORE_TIMEOUT_MS} must be a positive integer number of milliseconds"
            ),
            Self::InvalidLeaseContract => write!(
                f,
                "{ENV_ILUX_CORE_LEASE_CONTRACT} must be one of: main, specified"
            ),
            Self::Client(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for RuntimeConfigError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IluxRuntimeConfig {
    pub mode: CutoverMode,
    pub addr: SocketAddr,
    pub timeout: Duration,
    pub lease_contract: LeaseWireContract,
}

impl Default for IluxRuntimeConfig {
    fn default() -> Self {
        Self {
            mode: CutoverMode::Off,
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_ILUX_CORE_PORT),
            timeout: Duration::from_millis(DEFAULT_ILUX_CORE_TIMEOUT_MS),
            lease_contract: LeaseWireContract::Main,
        }
    }
}

impl IluxRuntimeConfig {
    pub fn from_env() -> Result<Self, RuntimeConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, RuntimeConfigError> {
        let mode = match lookup(ENV_ILUX_CORE_MODE) {
            None => CutoverMode::Off,
            Some(raw) => parse_mode(&raw)?,
        };
        let addr = match lookup(ENV_ILUX_CORE_ADDR) {
            None => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_ILUX_CORE_PORT),
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_ILUX_CORE_PORT)
                } else {
                    trimmed
                        .parse::<SocketAddr>()
                        .map_err(|_| RuntimeConfigError::InvalidAddr)?
                }
            }
        };
        let timeout_ms = match lookup(ENV_ILUX_CORE_TIMEOUT_MS) {
            None => DEFAULT_ILUX_CORE_TIMEOUT_MS,
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    DEFAULT_ILUX_CORE_TIMEOUT_MS
                } else {
                    let ms = trimmed
                        .parse::<u64>()
                        .map_err(|_| RuntimeConfigError::InvalidTimeout)?;
                    if ms == 0 {
                        return Err(RuntimeConfigError::InvalidTimeout);
                    }
                    ms
                }
            }
        };
        let lease_contract = match lookup(ENV_ILUX_CORE_LEASE_CONTRACT) {
            None => LeaseWireContract::Main,
            Some(raw) => parse_lease_contract(&raw)?,
        };
        let timeout = Duration::from_millis(timeout_ms);
        // Validate loopback-only socket and bounded deadline immediately.
        let _ = IluxClient::new(addr, timeout)?;
        Ok(Self {
            mode,
            addr,
            timeout,
            lease_contract,
        })
    }
}

fn parse_mode(raw: &str) -> Result<CutoverMode, RuntimeConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
        Ok(CutoverMode::Off)
    } else if trimmed.eq_ignore_ascii_case("shadow") {
        Ok(CutoverMode::Shadow)
    } else if trimmed.eq_ignore_ascii_case("primary") {
        Ok(CutoverMode::Primary)
    } else {
        Err(RuntimeConfigError::InvalidMode)
    }
}

fn parse_lease_contract(raw: &str) -> Result<LeaseWireContract, RuntimeConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("main") {
        Ok(LeaseWireContract::Main)
    } else if trimmed.eq_ignore_ascii_case("specified") {
        Ok(LeaseWireContract::Specified)
    } else {
        Err(RuntimeConfigError::InvalidLeaseContract)
    }
}

#[derive(Debug, Clone)]
pub struct IluxRuntime {
    config: IluxRuntimeConfig,
    client: IluxClient,
}

impl IluxRuntime {
    pub fn from_env() -> Result<Self, RuntimeConfigError> {
        Self::from_config(IluxRuntimeConfig::from_env()?)
    }

    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, RuntimeConfigError> {
        Self::from_config(IluxRuntimeConfig::from_lookup(lookup)?)
    }

    pub fn from_config(config: IluxRuntimeConfig) -> Result<Self, RuntimeConfigError> {
        let client = IluxClient::new(config.addr, config.timeout)?;
        Ok(Self { config, client })
    }

    pub const fn config(&self) -> &IluxRuntimeConfig {
        &self.config
    }

    pub const fn mode(&self) -> CutoverMode {
        self.config.mode
    }

    pub const fn addr(&self) -> SocketAddr {
        self.config.addr
    }

    pub const fn timeout(&self) -> Duration {
        self.config.timeout
    }

    pub const fn lease_contract(&self) -> LeaseWireContract {
        self.config.lease_contract
    }

    pub const fn client(&self) -> &IluxClient {
        &self.client
    }

    pub fn health(&self, request_id: Option<&RequestId>) -> Result<(), ClientError> {
        self.client.health(request_id)
    }

    pub const fn purchase_router(&self) -> PurchaseCutoverRouter<'_> {
        PurchaseCutoverRouter::new(self.config.mode, &self.client)
    }

    pub const fn adb_lease_router(&self) -> AdbLeaseCutoverRouter<'_> {
        AdbLeaseCutoverRouter::new(self.config.mode, &self.client)
            .with_lease_contract(self.config.lease_contract)
    }

    pub fn evaluate_purchase(
        &self,
        intent: &PurchaseIntent<'_>,
        proof: &PurchaseProof<'_>,
        request_id: Option<&RequestId>,
        local: impl FnOnce(&PurchaseIntent<'_>, &PurchaseProof<'_>) -> PurchaseDecision,
        audit: impl FnOnce(AuditEvent<'_>),
    ) -> PurchaseOutcome {
        self.purchase_router()
            .evaluate(intent, proof, request_id, local, audit)
    }

    pub fn acquire_adb_lease(
        &self,
        request: AdbLeaseRequest<'_>,
        request_id: Option<&RequestId>,
        local: &mut impl LocalAdbLeases,
        audit: impl FnOnce(AuditEvent<'_>),
    ) -> Result<AdbLease, LeaseError> {
        self.adb_lease_router()
            .acquire(request, request_id, local, audit)
    }

    pub fn release_adb_lease(
        &self,
        lease: &AdbLease,
        now_ms: u64,
        request_id: Option<&RequestId>,
        local: &mut impl LocalAdbLeases,
        audit: impl FnOnce(AuditEvent<'_>),
    ) -> Result<(), LeaseError> {
        self.adb_lease_router()
            .release(lease, now_ms, request_id, local, audit)
    }

    pub fn reconstruct_primary_lease(
        &self,
        serial: &str,
        owner: &str,
        grant: LeaseGrant,
    ) -> Result<AdbLease, LeaseError> {
        if self.config.mode != CutoverMode::Primary {
            return Err(LeaseError::WrongAuthority);
        }
        AdbLease::from_persisted_primary(
            serial,
            owner,
            grant,
            self.config.addr,
            self.config.lease_contract,
        )
    }
}
