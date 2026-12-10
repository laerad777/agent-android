//! Dedicated `agent-android-mcp` stdio & hardened loopback HTTP `/mcp` server binary.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use agent_android_core::{
    AndroidClient, ApprovalPolicyMode, default_ipc_endpoint, register_active_agent_pids_in_dir,
    unregister_active_agent_pids_in_dir,
};
use agent_android_mcp::{
    McpServer, SchemaProfile, ToolProfile, serve_http_mcp_with_options, validate_catalog,
};
use anyhow::Result;
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "agent-android-mcp",
    version,
    about = "Zero-Python Rust MCP stdio & loopback HTTP server for physical Android automation."
)]
struct McpCli {
    /// Explicitly authorize mutating device control (default: read-only).
    #[arg(long, env = "AGENT_ANDROID_ALLOW_CONTROL")]
    allow_control: bool,

    /// Hard-block financial/banking/wallet/crypto packages without confirm_risky override.
    #[arg(long, env = "AGENT_ANDROID_STRICT_BLOCK")]
    strict_block: bool,

    /// Fail closed with OUT_OF_SCOPE_APP outside this Android package.
    #[arg(long)]
    lock_package: Option<String>,

    /// Validate actions without mutating the device.
    #[arg(long)]
    dry_run: bool,

    /// Run against deterministic in-memory mock backend.
    #[arg(long)]
    mock: bool,

    /// Bypass resident daemon IPC socket and open direct ADB sessions.
    #[arg(long)]
    no_daemon: bool,

    /// Use the pure-Rust serverless Direct ADB transport (TLS 1.3 + SPAKE2 + USB) instead of the `adb` binary.
    #[arg(long, env = "AGENT_ANDROID_DIRECT_ADB")]
    direct_adb: bool,

    /// Target Android serial or host:port.
    #[arg(long, env = "AGENT_ANDROID_SERIAL")]
    serial: Option<String>,

    /// Override private 0700 runtime directory.
    #[arg(long, env = "AGENT_ANDROID_RUNTIME_DIR")]
    runtime_dir: Option<PathBuf>,

    /// MCP tool name prefix (default: android_; pass phone_ for single-device parity).
    #[arg(long, default_value = "android_")]
    tool_prefix: String,

    /// Optional comma-separated subset of MCP tools to expose.
    #[arg(long, env = "AGENT_ANDROID_MCP_TOOLS")]
    tools: Option<String>,

    /// JSON Schema profile for tools/list: strict_mcp, gemini (default), openai, openapi.
    #[arg(long, default_value = "gemini", env = "AGENT_ANDROID_SCHEMA_PROFILE")]
    schema_profile: String,

    /// Tool profile for tools/list: full (all 40 tools, default) or compact (5 tools: observe, act, wait, script, status).
    #[arg(long, default_value = "full", env = "AGENT_ANDROID_MCP_PROFILE")]
    profile: String,

    /// Print the validated MCP tools/list catalog as JSON and exit (zero device I/O).
    #[arg(long)]
    print_tools: bool,

    /// Serve hardened loopback-only HTTP /mcp instead of stdio (requires Bearer token).
    #[arg(long)]
    http: bool,

    /// Loopback bind address for --http (default: 127.0.0.1).
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// Port for --http (default: 8765).
    #[arg(long, default_value_t = 8765)]
    port: u16,

    /// Enable opt-in OAuth 2.1 + PKCE S256 endpoints alongside static Bearer auth for --http.
    #[arg(long)]
    enable_oauth: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let args = McpCli::parse();
    let profile = SchemaProfile::parse(&args.schema_profile).map_err(anyhow::Error::msg)?;
    let tool_profile = ToolProfile::parse(&args.profile).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown --profile '{}' (expected full|compact)",
            args.profile
        )
    })?;

    let client = Arc::new(if args.mock || args.print_tools {
        AndroidClient::mock(
            args.allow_control,
            args.strict_block,
            args.dry_run,
            args.lock_package,
            args.runtime_dir.as_deref(),
        )
    } else {
        AndroidClient::adb_with_options(
            args.serial,
            args.allow_control,
            args.strict_block,
            args.dry_run,
            args.lock_package,
            args.runtime_dir.as_deref(),
            args.direct_adb,
        )
    });

    let filter: Option<Vec<String>> = args.tools.map(|s| {
        s.split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    });
    let has_strict_local_override = args.strict_block
        || args.dry_run
        || args.direct_adb
        || client.policy().strict_block
        || client.policy().dry_run
        || client.policy().lock_package.is_some()
        || client.policy().approval_mode != ApprovalPolicyMode::ConfirmFlag;
    let daemon_ep = if args.mock || args.no_daemon || args.print_tools || has_strict_local_override
    {
        None
    } else {
        Some(default_ipc_endpoint(args.runtime_dir.as_deref()))
    };
    let runtime_dir = client.runtime_dir().to_path_buf();
    let server = Arc::new(
        McpServer::new(client, args.tool_prefix, filter.as_deref(), profile)
            .with_tool_profile(tool_profile)
            .with_optional_daemon_endpoint(daemon_ep),
    );

    if args.print_tools {
        let violations = validate_catalog(server.tools(), profile);
        let payload = serde_json::json!({
            "ok": violations.is_empty(),
            "schema_profile": profile.as_str(),
            "tool_profile": tool_profile.as_str(),
            "tool_count": server.tools().len(),
            "violations": violations,
            "tools": server.tools(),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        if !violations.is_empty() {
            anyhow::bail!(
                "schema validation failed with {} violation(s)",
                violations.len()
            );
        }
        return Ok(());
    }

    struct ActiveAgentPidGuard {
        runtime_dir: PathBuf,
        pid: u32,
    }

    impl Drop for ActiveAgentPidGuard {
        fn drop(&mut self) {
            let _ = unregister_active_agent_pids_in_dir(&self.runtime_dir, &[self.pid]);
        }
    }

    let pid = std::process::id();
    let _pid_guard = ActiveAgentPidGuard {
        runtime_dir: runtime_dir.clone(),
        pid,
    };
    if let Err(err) = register_active_agent_pids_in_dir(&runtime_dir, pid) {
        eprintln!("agent-android-mcp: failed to register active agent PID: {err}");
    }

    if args.http {
        serve_http_mcp_with_options(server, &args.host, args.port, args.enable_oauth).await?;
    } else {
        server.run_stdio().await?;
    }
    Ok(())
}
